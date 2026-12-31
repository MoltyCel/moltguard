// Enforces docs/invariants/credential-names-status.md: every credential we sign
// names its position in the published status lists, inside the signature, and
// without a position nothing is signed and nothing is charged.
//
// The real issuers, routes, precheck and x402 middleware with real signatures.
// moltrust-api is a register in memory behind `fetch`; the signing key, the
// database, the score, GitHub, the facilitator and the chain are stubbed.
import { generateKeyPairSync, sign as edSign } from 'node:crypto';
import { join } from 'node:path';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { Hono } from 'hono';
import { privateKeyToAccount } from 'viem/accounts';
import { holderProofText, MOLTRUST_AUDIENCE } from '../lib/holder-proof.js';
import { INTERNAL_API } from '../lib/internal-api.js';
import { readSources, units } from './verdict-revocation.js';

vi.unmock('../services/credential-status.js');

type Body = Record<string, any>;

const stub = vi.hoisted(() => {
  process.env.X402_ENABLED = 'true';
  process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
  process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
  return { priv: '', query: null as any, settle: null as any, files: [] as string[] };
});
vi.mock('../crypto/kms-signer.js', () => ({ getDecryptedSigningKey: async () => stub.priv }));
vi.mock('../services/db.js', () => ({ query: (...a: unknown[]) => stub.query(...a), default: {} }));
vi.mock('../services/x402-facilitator.js', () => ({ settle: (...a: unknown[]) => stub.settle(...a) }));
vi.mock('viem', async (original) => ({
  ...(await original<typeof import('viem')>()),
  createPublicClient: () => ({ getTransactionReceipt: async () => settledReceipt() }),
}));
vi.mock('../services/scoring.js', () => ({
  calculateAgentScore: async () => ({
    score: 50, signals: { sybilScore: 0, erc8004Registered: false, moltrustVerified: false },
  }),
}));
// The harness writes its proofs into the working directory.
vi.mock('node:fs', async (original) => ({
  ...(await original<typeof import('node:fs')>()),
  writeFileSync: (_file: string, text: string) => { stub.files.push(text); },
}));

const { createX402Middleware } = await import('../middleware/x402.js');
const { X402_PRICES } = await import('../middleware/x402-prices.js');
const { issuanceProofPrecheck } = await import('../middleware/issuance-proof.js');
const { walletBeforeSettle } = await import('../middleware/wallet-before-settle.js');
const { statusBeforeSettle, RESERVED_BEFORE_SETTLE } = await import('../middleware/status-before-settle.js');
const { STATUS_CONTEXT } = await import('../services/credential-status.js');
const { predictionWalletMessage } = await import('../services/wallet-proof.js');
const { setSkillTransport } = await import('../services/skillFetch.js');
const { internalError } = await import('../lib/internal-error.js');
const { default: credential } = await import('../routes/credential.js');
const { default: skill } = await import('../routes/skill.js');
const { default: shopping } = await import('../routes/shopping.js');
const { default: travel } = await import('../routes/travel.js');
const { default: salesguard } = await import('../routes/salesguard.js');
const { default: harness } = await import('../routes/harness.js');
const { default: aae } = await import('../routes/aae.js');
const { vcPredictionRoute } = await import('../routes/prediction.js');

// --- moltrust-api: the routes of app/credential_revocation.py -----------------

const register = {
  up: true,
  reserved: [] as Array<{ subject_did: string; credential_type: string; reference?: string; id: string }>,
  revoked: new Set<string>(),
};
const REVOCATION = { at: '2026-12-25T22:00:00Z', reason: 'key leaked' };

async function moltrustApi(url: string, init: RequestInit): Promise<Response> {
  if (!url.startsWith(`${INTERNAL_API}/internal/credential-status/`)) throw new Error('no network in this test');
  if (!register.up) throw new Error('connect ECONNREFUSED 127.0.0.1:8000');
  const body = JSON.parse(String(init.body));
  if (url.endsWith('/reserve')) {
    const idx = String(register.reserved.length);
    const status = ['revocation', 'suspension'].map((statusPurpose) => {
      const statusListCredential = `https://api.moltrust.ch/status-lists/${statusPurpose}/1`;
      return { id: `${statusListCredential}#${idx}`, type: 'BitstringStatusListEntry', statusPurpose,
        statusListIndex: idx, statusListCredential };
    });
    register.reserved.push({ ...body, id: status[0].id });
    return Response.json({ credentialStatus: status });
  }
  const names = [...(body.status_ids ?? []), ...(body.references ?? [])];
  return Response.json({ revoked: Object.fromEntries(names
    .filter((n: string) => register.revoked.has(n)
      || register.reserved.some((r) => r.reference === n && register.revoked.has(r.id)))
    .map((n: string) => [n, REVOCATION])) });
}

// --- payment, holder and requests ----------------------------------------------

const PAY_TO = '0x00000000000000000000000000000000000Ab123';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
// Test-only keys, hold nothing on any chain.
const payer = privateKeyToAccount(`0x${'42'.repeat(32)}`);
const wallet = privateKeyToAccount(`0x${'43'.repeat(32)}`);
let paying = 0;
const units6 = () => String(Math.round(paying * 1_000_000));

function settledReceipt() {
  const topic = (a: string) => '0x' + '0'.repeat(24) + a.slice(2).toLowerCase();
  return {
    status: 'success', blockNumber: 7n,
    logs: [{
      address: USDC,
      topics: ['0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef', topic(payer.address), topic(PAY_TO)],
      data: '0x' + BigInt(units6()).toString(16).padStart(64, '0'),
    }],
  };
}

async function paymentHeader(path: string): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const authorization = {
    from: payer.address, to: PAY_TO, value: units6(), validAfter: String(now - 60), validBefore: String(now + 600),
    nonce: `0x${'a7'.repeat(32)}` as `0x${string}`,
  };
  const signature = await payer.signTypedData({
    domain: { name: 'USD Coin', version: '2', chainId: 8453, verifyingContract: USDC },
    types: { TransferWithAuthorization: [
      { name: 'from', type: 'address' }, { name: 'to', type: 'address' }, { name: 'value', type: 'uint256' },
      { name: 'validAfter', type: 'uint256' }, { name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' },
    ] },
    primaryType: 'TransferWithAuthorization',
    message: {
      from: payer.address, to: PAY_TO.toLowerCase() as `0x${string}`, value: BigInt(units6()),
      validAfter: BigInt(authorization.validAfter), validBefore: BigInt(authorization.validBefore),
      nonce: authorization.nonce,
    },
  });
  return Buffer.from(JSON.stringify({
    x402Version: 2,
    resource: { url: `https://api.moltrust.ch/guard${path}`, mimeType: 'application/json' },
    accepted: { scheme: 'exact', network: 'eip155:8453', asset: USDC, amount: units6(), payTo: PAY_TO,
      maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' } },
    payload: { signature, authorization },
  })).toString('base64');
}

const DID = 'did:moltrust:aaaabbbbccccdddd';
const BRAND = 'did:web:api.moltrust.ch:brands:b1';
const NONCE = 'ab'.repeat(32);
const holder = generateKeyPairSync('ed25519');
const holderHex = (holder.publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(12).toString('hex');
const proof = (purpose: string) => ({
  nonce: NONCE,
  signatureB64url: edSign(null, Buffer.from(holderProofText({ purpose, audience: MOLTRUST_AUDIENCE }, DID, NONCE)),
    holder.privateKey).toString('base64url'),
});

/** In the order of src/index.ts. */
const paidApp = new Hono();
paidApp.use('*', issuanceProofPrecheck());
paidApp.use('*', walletBeforeSettle());
paidApp.use('*', statusBeforeSettle());
paidApp.use('*', createX402Middleware());
const app = new Hono();
for (const a of [paidApp, app]) {
  for (const routes of [credential, skill, shopping, travel, salesguard, harness]) a.route('/', routes);
  a.route('/vc/prediction', vcPredictionRoute);
  a.route('/vc/aae', aae);
  a.onError((err, c) => internalError(c, 'test', err));
}

type Kind = { path: string; type: string; subject: string; body: () => Promise<Body> | Body; paid?: true; read?: (b: Body) => Body };
const inCredential = (b: Body) => b.credential;
const KINDS: Kind[] = [
  { path: '/api/credential/issue', type: 'AgentTrustCredential', subject: `did:pkh:eip155:8453:${payer.address}`, paid: true,
    body: () => ({ address: payer.address }) },
  { path: '/vc/skill/issue', type: 'VerifiedSkillCredential', subject: DID, paid: true,
    body: () => ({ authorDID: DID, repositoryUrl: 'https://github.com/example/skill', proof: proof('/vc/skill/issue') }) },
  { path: '/vc/prediction/issue', type: 'PredictionTrackCredential', subject: DID, paid: true,
    body: async () => ({
      did: DID, address: wallet.address, proof: proof('/vc/prediction/issue'),
      walletSignature: await wallet.signMessage({ message: predictionWalletMessage('issue', wallet.address, DID, NONCE) }),
    }),
    read: (b) => ({ ...b.credential, proof: { jws: b.jws } }) },
  { path: '/vc/buyer-agent/issue', type: 'BuyerAgentCredential', subject: DID, paid: true,
    body: () => ({ agentDID: DID, humanDID: 'did:web:human.example', proof: proof('/vc/buyer-agent/issue') }) },
  { path: '/vc/travel-agent/issue', type: 'TravelAgentCredential', subject: DID, paid: true,
    body: () => ({ agentDID: DID, principalDID: 'did:web:p.example', travelers: [{ name: 'A' }], proof: proof('/vc/travel-agent/issue') }) },
  { path: '/salesguard/product/register', type: 'ProductProvenanceCredential', subject: BRAND, read: inCredential,
    body: () => ({ product_id: 'P-1', name: 'Watch' }) },
  { path: '/salesguard/reseller/authorize', type: 'AuthorizedResellerCredential', subject: DID, read: inCredential,
    body: () => ({ reseller_did: DID, reseller_name: 'Shop', authorized_skus: ['P-1'],
      expires_at: new Date(Date.now() + 86_400_000).toISOString() }) },
  { path: '/internal/harness/publish-proof', type: 'TrustProof', subject: 'did:web:moltrust.ch#moltguard',
    body: () => ({ verticalName: 'x', testsPassed: 1, testsRun: 1 }), read: () => JSON.parse(stub.files.at(-1)!) },
];
const PAID = KINDS.filter((k) => k.paid);

async function issue(kind: Kind, target: Hono): Promise<Response> {
  const headers: Record<string, string> = { 'content-type': 'application/json', authorization: 'Bearer sg_x' };
  if (target === paidApp && kind.paid) {
    paying = X402_PRICES[`POST ${kind.path}`];
    headers['PAYMENT-SIGNATURE'] = await paymentHeader(kind.path);
  }
  return target.request(kind.path, { method: 'POST', headers, body: JSON.stringify(await kind.body()) });
}
/** /api/credential/issue binds its subject to the payer, so it runs paid. */
const appOf = (kind: Kind) => (kind.path === '/api/credential/issue' ? paidApp : app);
const signedPart = (jws: string) => JSON.parse(Buffer.from(jws.split('.')[1], 'base64url').toString());

const PROOF_OF_DOMAIN = {
  proven_domain: 'example.com', domain_proof_method: 'dns-txt',
  domain_proven_at: new Date(Date.now() - 60_000), domain_proof_expires_at: new Date(Date.now() + 86_400_000),
};

/** Rows the routes stored, for the reads that follow. */
let rows: Record<string, Body[]>;
/** One credential per file and hash, so each test has a file of its own. */
let skillVersion = 0;

beforeAll(async () => {
  const signer = generateKeyPairSync('ed25519');
  stub.priv = Buffer.from(signer.privateKey.export({ type: 'pkcs8', format: 'pem' })).toString('base64');
  (await import('../config.js')).CONFIG.publicKey =
    Buffer.from(signer.publicKey.export({ type: 'spki', format: 'pem' })).toString('base64');
  setSkillTransport({
    resolve: async () => [{ address: '140.82.121.3', family: 4 }],
    send: async () => ({
      status: 200, location: null,
      body: ['---', 'name: s', 'description: Adds two numbers.', `version: 1.0.${skillVersion}`, 'license: MIT',
        `author: ${DID}`, '---', '# S', '', 'Adds two numbers.', ''].join('\n'),
    }),
  });
});

beforeEach(() => {
  register.up = true;
  register.reserved = [];
  register.revoked.clear();
  stub.files.length = 0;
  skillVersion += 1;
  rows = { skill_credentials: [], resellers: [], products: [] };
  vi.stubGlobal('fetch', (url: string, init: RequestInit) => moltrustApi(String(url), init));
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
  stub.settle = vi.fn(async () => ({ ok: true, txHash: '0x' + 'cf'.repeat(32), payer: payer.address.toLowerCase() }));
  stub.query = vi.fn(async (text: string, params: any[] = []) => {
    const answer = (r: Body[]) => ({ rows: r, rowCount: r.length });
    if (text.includes('FROM vc_challenges')) {
      return answer([{ id: 1, did: DID, expires_at: new Date(Date.now() + 60_000).toISOString(), used: false }]);
    }
    if (text.includes('public_key_hex FROM agents')) return answer([{ public_key_hex: holderHex }]);
    if (text.includes('FROM prediction_wallets')) {
      return answer([{ address: wallet.address.toLowerCase(), prediction_score: 61, score_breakdown: {}, total_bets: 1,
        total_volume: 1, net_pnl: 1, last_synced: new Date() }]);
    }
    if (text.includes('FROM brands')) return answer([{ id: 'b1', did: BRAND, name: 'Brand', domain: 'example.com' }]);
    if (text.includes('SELECT product_id FROM products')) return answer([{ product_id: 'P-1' }]);
    if (text.includes('INSERT INTO products')) {
      const [, product_id, , credential_hash, , id] = params;
      rows.products.push({ id, product_id, credential_hash, created_at: new Date(), brand_name: 'Brand', brand_did: BRAND,
        brand_domain: 'example.com', ...PROOF_OF_DOMAIN });
      return answer(rows.products);
    }
    if (text.includes('FROM products p')) return answer(rows.products);
    if (text.includes('INSERT INTO resellers')) {
      const [, reseller_did, reseller_name, authorized_skus, , expires_at, id] = params;
      rows.resellers.push({ id, reseller_did, reseller_name, authorized_skus, expires_at, brand_name: 'Brand', brand_did: BRAND });
      return answer(rows.resellers);
    }
    if (text.includes('FROM resellers')) return answer(rows.resellers);
    if (text.includes('INSERT INTO skill_credentials')) {
      rows.skill_credentials.push({ agent_did: params[1], credential: JSON.parse(params.at(-1)) });
      return answer(rows.skill_credentials);
    }
    if (text.includes('FROM skill_credentials')) return answer(rows.skill_credentials);
    return { rows: [], rowCount: 1 };
  });
});

describe('invariant: a credential names its place in the status lists', () => {
  it.each(KINDS.map((k) => [k.type, k] as const))('%s', async (type, kind) => {
    const res = await issue(kind, appOf(kind));
    expect(res.status, await res.clone().text()).toBeLessThan(300);
    const vc = (kind.read ?? ((b: Body) => b))(await res.json() as Body);

    expect(vc.type).toContain(type);
    expect(vc.credentialStatus?.map((e: Body) => e.statusPurpose)).toEqual(['revocation', 'suspension']);
    expect(vc['@context']).toContain(STATUS_CONTEXT);
    // Outside the signature anybody could take it off.
    expect(signedPart(vc.proof.jws).credentialStatus).toEqual(vc.credentialStatus);
    // One position, for this subject: a revoked DID shows in the second list.
    expect(register.reserved).toHaveLength(1);
    expect(register.reserved[0]).toMatchObject({
      id: vc.credentialStatus[0].id, subject_did: kind.subject, credential_type: type });
    expect(vc.credentialSubject.id).toBe(kind.subject);
  });

  it.each(KINDS.map((k) => [k.type, k] as const))('%s: without a position it is not issued', async (_type, kind) => {
    register.up = false;
    const res = await issue(kind, appOf(kind));
    expect(res.status).toBe(503);
    const text = await res.text();
    expect(JSON.parse(text).error).toBe('credential_status_unavailable');
    expect(text).not.toMatch(/eyJ|ECONNREFUSED|127\.0\.0\.1/);
    expect(stub.files).toEqual([]);
    expect(rows).toEqual({ skill_credentials: [], resellers: [], products: [] });
  });
});

describe('a paid request', () => {
  it('every priced issuance route reserves before it settles', () => {
    expect(Object.keys(RESERVED_BEFORE_SETTLE).sort())
      .toEqual(Object.keys(X402_PRICES).filter((k) => k.endsWith('/issue')).sort());
    expect(PAID.map((k) => `POST ${k.path}`).sort()).toEqual(Object.keys(RESERVED_BEFORE_SETTLE).sort());
    for (const k of PAID) expect(RESERVED_BEFORE_SETTLE[`POST ${k.path}`].type).toBe(k.type);
  });

  it.each(PAID.map((k) => [k.path, k] as const))('%s: without a position it is not charged', async (_path, kind) => {
    register.up = false;
    const res = await issue(kind, paidApp);
    expect(res.status).toBe(503);
    expect(res.headers.get('X-MolTrust-Charged')).toBe('no; reason=credential_status_unavailable');
    expect(await res.json()).toMatchObject({ error: 'credential_status_unavailable', charged: false });
    expect(stub.settle).not.toHaveBeenCalled();
    register.up = true;
    // The same payment buys the credential once the register answers.
    expect((await issue(kind, paidApp)).status).toBeLessThan(300);
    expect(stub.settle).toHaveBeenCalledTimes(1);
    expect(register.reserved).toHaveLength(1);
  });
});

describe('our own verdict follows the revocation of the credential', () => {
  const byType = (type: string) => KINDS.find((k) => k.type === type)!;
  const revokeLast = () => register.revoked.add(register.reserved.at(-1)!.id);
  const get = async (path: string) => {
    const r = await app.request(path);
    return { status: r.status, body: await r.json() as Body };
  };

  it.each([['BuyerAgentCredential'], ['PredictionTrackCredential'], ['AgentTrustCredential']])(
    'POST /api/credential/verify, %s', async (type) => {
      const kind = byType(type);
      const vc = (kind.read ?? ((b: Body) => b))(await (await issue(kind, appOf(kind))).json() as Body);
      const verify = async () => {
        const r = await app.request('/api/credential/verify', { method: 'POST', body: JSON.stringify({ jws: vc.proof.jws }) });
        return { status: r.status, body: await r.json() as Body };
      };
      expect((await verify()).body).toMatchObject({ valid: true, credential_revoked: null });
      revokeLast();
      expect((await verify()).body).toMatchObject({ valid: false, reason: 'credential_revoked', credential_revoked: REVOCATION });
      register.up = false;
      expect(await verify()).toMatchObject({ status: 503, body: { valid: null, error: 'revocation_status_unavailable' } });
    });

  it('GET /skill/verify/:skillHash and GET /vc/aae/envelope', async () => {
    const vc = await (await issue(byType('VerifiedSkillCredential'), paidApp)).json() as Body;
    const hash = vc.credentialSubject.skillHash;
    const envelope = `/vc/aae/envelope?credentialId=${hash}&did=${DID}`;
    expect((await get(`/skill/verify/${hash}`)).body).toMatchObject({ verified: true, credentialRevoked: null });
    expect((await get(envelope)).status).toBe(200);
    revokeLast();
    expect((await get(`/skill/verify/${hash}`)).body).toMatchObject({ verified: false, credentialRevoked: REVOCATION });
    expect(await get(envelope)).toMatchObject({ status: 410, body: { error: 'credential_revoked' } });
    register.up = false;
    expect(await get(`/skill/verify/${hash}`)).toMatchObject({ status: 503, body: { verified: null } });
    expect((await get(envelope)).status).toBe(503);
  });

  it('GET /salesguard/reseller/verify/:reseller_did, which keeps no credential', async () => {
    await issue(byType('AuthorizedResellerCredential'), app);
    const path = `/salesguard/reseller/verify/${DID}`;
    expect((await get(path)).body).toMatchObject({ authorized: true, authorizations: [{ credential_revoked: null }] });
    revokeLast();
    expect((await get(path)).body).toMatchObject({
      authorized: false, reseller_revoked: null, authorizations: [{ authorized: false, credential_revoked: REVOCATION }] });
    register.up = false;
    expect(await get(path)).toMatchObject({ status: 503, body: { authorized: null } });
  });

  it('GET /salesguard/verify/:product_id, for a brand that has proven its domain', async () => {
    await issue(byType('ProductProvenanceCredential'), app);
    const named = '/salesguard/verify/P-1?domain=example.com';
    expect((await get(named)).body).toMatchObject({
      verified: true, risk_level: 'LOW', credential_revoked: null, records: [{ credential_revoked: null }] });
    revokeLast();
    const { status, body } = await get(named);
    expect(status).toBe(200);
    expect(body).toMatchObject({
      verified: false, risk_level: 'MEDIUM', brand_verified: true, records: [{ credential_revoked: REVOCATION }] });
    expect(body.message).toMatch(/revoked/);
    expect((await get('/salesguard/verify/P-1')).body.message).toMatch(/revoked/);
    register.up = false;
    expect(await get(named)).toMatchObject({
      status: 503, body: { verified: null, error: 'revocation_status_unavailable' } });
  });
});

/** Signed statements that are no credentials, by file and function or route. */
const NO_CREDENTIAL: Record<string, string> = {
  'src/routes/governance.ts POST /governance/validate-capabilities': 'authorization attestation about one request, valid for minutes',
  'src/routes/radar.ts signPayload': 'JWS over the radar feed, about no holder',
};

/** Every place in the sources that signs, and what is wrong there. */
function unnamed(sources: Map<string, string>): { signing: string[]; without: string[] } {
  const signing = [...sources].flatMap(([file, src]) => units(file, src))
    .filter((u) => u.file !== 'src/services/credential.ts' || u.name === 'issueCredential')
    .filter((u) => /\bcreateJWS\(/.test(u.body));
  const key = (u: { file: string; name: string }) => `${u.file} ${u.name}`;
  return {
    signing: signing.map(key),
    without: signing.filter((u) => !(key(u) in NO_CREDENTIAL)
      && !(/await reserveStatus\(/.test(u.body) && /\bcredentialStatus\b/.test(u.body))).map(key),
  };
}

describe('the sources', () => {
  const sources = readSources(join(__dirname, '../..'));

  it('every function that signs a credential reserves its position', () => {
    const { signing, without } = unnamed(sources);
    expect(without).toEqual([]);
    expect(signing.filter((s) => !(s in NO_CREDENTIAL))).toHaveLength(KINDS.length);
    for (const key of Object.keys(NO_CREDENTIAL)) expect(signing, 'an exception without its place').toContain(key);
  });

  it('a new issuer without a position is found', () => {
    const src = 'export async function issueNew(did: string) {\n  return createJWS({ sub: did });\n}\n';
    expect(unnamed(new Map([['src/services/new.ts', src]])).without).toEqual(['src/services/new.ts issueNew']);
  });
});
