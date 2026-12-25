// Enforces docs/invariants/holder-proof-purpose.md: a signature over a nonce
// from GET /vc/challenge counts for the purpose and the audience the agent
// signed it for, and nowhere else.
//
// The real routes and the real precheck run, with real Ed25519 signatures. The
// database and the signing key are stubbed. The signed text is spelled out here
// and not imported: an agent builds it from the documentation, so a change to it
// has to fail a test.
import { generateKeyPairSync, sign as edSign } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { stripComments } from './verdict-revocation.js';

type Row = Record<string, any>;
const keys = vi.hoisted(() => ({ priv: '' }));
const agent = generateKeyPairSync('ed25519');
const agentHex = (agent.publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(12).toString('hex');
const nonces = new Map<string, Row>();

vi.mock('../crypto/kms-signer.js', () => ({ getDecryptedSigningKey: async () => keys.priv }));
vi.mock('../services/db.js', () => ({
  default: {},
  query: vi.fn(async (sql: string, p: any[] = []) => {
    const rows = (r: Row[]) => ({ rows: r, rowCount: r.length });
    if (sql.startsWith('DELETE FROM vc_challenges')) return rows([]);
    if (sql.startsWith('INSERT INTO vc_challenges')) {
      nonces.set(p[0], { id: nonces.size + 1, did: p[1], expires_at: p[2], used: false });
      return { rows: [], rowCount: 1 };
    }
    if (sql.includes('FROM vc_challenges')) return rows(nonces.has(p[0]) ? [{ ...nonces.get(p[0])! }] : []);
    if (sql.startsWith('UPDATE vc_challenges')) {
      const row = nonces.get(p[0]);
      const free = !!row && !row.used;
      if (free) row.used = true;
      return { rows: [], rowCount: free ? 1 : 0 };
    }
    if (sql.includes('revoked_at')) return rows([]);
    if (sql.includes('FROM agents')) return rows([{ public_key_hex: agentHex }]);
    throw new Error(`unexpected query: ${sql.slice(0, 60)}`);
  }),
}));

const { Hono } = await import('hono');
const { default: challengeRoutes } = await import('../routes/challenge.js');
const { default: shopping } = await import('../routes/shopping.js');
const { default: travel } = await import('../routes/travel.js');
const { issuanceProofPrecheck, ISSUANCE_SUBJECT_FIELD } = await import('../middleware/issuance-proof.js');

const DID = 'did:moltrust:aaaabbbbccccdddd';
const MOLTRUST = 'api.moltrust.ch';
const SHOP_A = 'shop-a.example';
const SHOP_B = 'shop-b.example';
const LAST_DAY = Date.parse('2027-01-31T23:59:59Z');
const AFTER = Date.parse('2027-02-01T00:00:00Z');

const app = new Hono();
app.route('/vc', challengeRoutes);
app.route('/', shopping);
app.route('/', travel);

// The precheck alone, with a handler that says it was reached.
const paidApp = new Hono();
paidApp.use('*', issuanceProofPrecheck());
paidApp.post('*', (c) => c.json({ reached: true }));

const text = (purpose: string, audience: string, nonce: string, did = DID) =>
  `MolTrust holder binding v1\npurpose: ${purpose}\naudience: ${audience}\ndid: ${did}\nnonce: ${nonce}`;
const signed = (bytes: Buffer) => edSign(null, bytes, agent.privateKey).toString('base64url');
const signText = (purpose: string, audience: string, nonce: string) => signed(Buffer.from(text(purpose, audience, nonce), 'utf8'));
const signNonceOnly = (nonce: string) => signed(Buffer.from(nonce, 'hex'));

const send = (target: any, path: string, body: unknown, headers: Row = {}): Promise<Response> =>
  target.request(path, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });

async function challenge(): Promise<string> {
  const res = await app.request(`/vc/challenge?did=${DID}`);
  return ((await res.json()) as Row).nonce;
}
const verify = (nonce: string, signature: string, audience?: unknown) =>
  send(app, '/vc/verify-binding', { did: DID, nonce, signature, ...(audience === undefined ? {} : { audience }) });

const BODY: Record<string, Row> = {
  '/vc/buyer-agent/issue': { agentDID: DID, humanDID: 'did:web:human.example', spendLimit: 300 },
  '/vc/travel-agent/issue': { agentDID: DID, principalDID: 'did:web:company.example', travelers: [{ name: 'A. Traveller' }] },
};
const ISSUE = Object.keys(BODY);
const issue = (path: string, nonce: string, signatureB64url: string) =>
  send(app, path, { ...BODY[path], proof: { nonce, signatureB64url } });

async function expectRefused(res: Response, error: string, nonce: string) {
  const answer = await res.text();
  expect(res.status, answer).toBe(401);
  expect(JSON.parse(answer).error).toBe(error);
  expect(answer).not.toMatch(/"jws"|credentialSubject/);
  expect(nonces.get(nonce)!.used, 'a refused signature leaves the nonce usable').toBe(false);
}

beforeAll(async () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  keys.priv = Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' })).toString('base64');
  (await import('../config.js')).CONFIG.publicKey =
    Buffer.from(publicKey.export({ type: 'spki', format: 'pem' })).toString('base64');
});
beforeEach(() => {
  nonces.clear();
  vi.useFakeTimers({ toFake: ['Date'], now: LAST_DAY });
});
afterEach(() => { vi.useRealTimers(); });

describe('a signature the agent gave to shop A does not work at shop B', () => {
  it('signed for A over a nonce B asked for', async () => {
    const nonce = await challenge();
    await expectRefused(await verify(nonce, signText('authentication', SHOP_A, nonce), SHOP_B), 'invalid_signature', nonce);
  });

  it('over the nonce alone', async () => {
    const nonce = await challenge();
    await expectRefused(await verify(nonce, signNonceOnly(nonce), SHOP_B), 'nonce_only_signature', nonce);
  });

  it('a signature for an issuance route does not log in anywhere', async () => {
    const nonce = await challenge();
    const signature = signText(ISSUE[0], MOLTRUST, nonce);
    await expectRefused(await verify(nonce, signature, SHOP_B), 'invalid_signature', nonce);
    await expectRefused(await verify(nonce, signature, MOLTRUST), 'invalid_signature', nonce);
  });

  it('silence: signed for B, B gets the binding confirmed once', async () => {
    const nonce = await challenge();
    const signature = signText('authentication', SHOP_B, nonce);
    const res = await verify(nonce, signature, SHOP_B);
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ binding_verified: true, did: DID, purpose: 'authentication', audience: SHOP_B });
    expect(res.headers.get('sunset')).toBeNull();
    expect((await verify(nonce, signature, SHOP_B)).status).toBe(409);
  });
});

describe.each(ISSUE)('%s signs nothing for a signature the agent gave elsewhere', (path) => {
  const other = ISSUE.find((p) => p !== path)!;

  it.each([
    ['over the nonce alone', (n: string) => signNonceOnly(n), 'nonce_only_signature'],
    ['to log in at a shop', (n: string) => signText('authentication', SHOP_A, n), 'invalid_signature'],
    ['to log in at MolTrust', (n: string) => signText('authentication', MOLTRUST, n), 'invalid_signature'],
    ['for another issuance route', (n: string) => signText(other, MOLTRUST, n), 'invalid_signature'],
    ['for this route at another service', (n: string) => signText(path, SHOP_A, n), 'invalid_signature'],
  ])('%s', async (_name, sign, error) => {
    const nonce = await challenge();
    await expectRefused(await issue(path, nonce, sign(nonce)), error, nonce);
  });

  it('silence: signed for this route, the credential is issued', async () => {
    const nonce = await challenge();
    const res = await issue(path, nonce, signText(path, MOLTRUST, nonce));
    expect(res.status).toBe(201);
    expect(((await res.json()) as Row).credentialSubject.id).toBe(DID);
  });
});

describe.each(ISSUE)('%s, paid: the same before the payment settles', (path) => {
  const paid = async (sign: (nonce: string) => string) => {
    const nonce = await challenge();
    const body = { ...BODY[path], proof: { nonce, signatureB64url: sign(nonce) } };
    return { nonce, res: await send(paidApp, path, body, { 'PAYMENT-SIGNATURE': 'x' }) };
  };

  it.each([
    ['over the nonce alone', (n: string) => signNonceOnly(n), 'nonce_only_signature'],
    ['to log in at a shop', (n: string) => signText('authentication', SHOP_A, n), 'invalid_signature'],
  ])('%s: refused, not charged', async (_name, sign, error) => {
    const { nonce, res } = await paid(sign);
    expect(res.headers.get('X-MolTrust-Charged')).toBe('no; reason=holder_binding');
    await expectRefused(res, error, nonce);
  });

  it('silence: signed for this route, it goes on to the payment', async () => {
    const { res } = await paid((n) => signText(path, MOLTRUST, n));
    expect(await res.json()).toEqual({ reached: true });
  });
});

describe('agents that still sign the nonce alone', () => {
  it('are told what to sign, and the nonce they hold still works', async () => {
    const nonce = await challenge();
    const refused = (await (await issue(ISSUE[0], nonce, signNonceOnly(nonce))).json()) as Row;
    for (const part of ['MolTrust holder binding v1', `purpose: ${ISSUE[0]}`, `audience: ${MOLTRUST}`]) {
      expect(refused.message).toContain(part);
    }
    expect((await issue(ISSUE[0], nonce, signText(ISSUE[0], MOLTRUST, nonce))).status).toBe(201);
  });

  it('pass POST /vc/verify-binding without `audience` through 31 January 2027, with a warning', async () => {
    const nonce = await challenge();
    const res = await verify(nonce, signNonceOnly(nonce));
    expect(res.status).toBe(200);
    const answer = (await res.json()) as Row;
    expect(answer).toMatchObject({ binding_verified: true, did: DID, purpose: null, audience: null });
    expect(answer.warning).toContain('audience');
    expect(res.headers.get('sunset')).toBe('Mon, 01 Feb 2027 00:00:00 GMT');
  });

  it('do not pass it from 1 February 2027 on', async () => {
    vi.setSystemTime(AFTER);
    const nonce = await challenge();
    const res = await verify(nonce, signNonceOnly(nonce));
    expect(res.status).toBe(422);
    expect(await res.json()).toMatchObject({ binding_verified: false, error: 'audience_required' });
    expect((await verify(nonce, signText('authentication', SHOP_B, nonce), SHOP_B)).status).toBe(200);
  });

  it('a signature with a purpose does not pass without `audience`: nobody compared it', async () => {
    const nonce = await challenge();
    await expectRefused(await verify(nonce, signText('authentication', SHOP_A, nonce)), 'invalid_signature', nonce);
  });
});

describe('what is signed', () => {
  it.each([[''], [' '], ['a b'], ['shop.example\nnonce: x'], ['ü.example'], ['a'.repeat(256)], [7], [null], [[SHOP_B]]])(
    'an audience that does not fit on its line is refused: %j', async (audience) => {
      const nonce = await challenge();
      const res = await verify(nonce, signNonceOnly(nonce), audience);
      expect(res.status).toBe(422);
      expect(nonces.get(nonce)!.used).toBe(false);
    });

  it('GET /vc/challenge names the text and does not ask for a signature over the nonce', async () => {
    const answer = (await (await app.request('/vc/challenge')).json()) as Row;
    expect(answer.format).toBe(text('<purpose>', '<audience>', '<nonce>', '<did>'));
    expect(answer.message).not.toMatch(/sign (this|the) nonce/i);
  });

  it('every route that takes a holder proof names itself as the purpose', () => {
    const dir = join(__dirname, '..', 'routes');
    const calls: string[] = [];
    for (const file of readdirSync(dir).filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))) {
      const src = stripComments(readFileSync(join(dir, file), 'utf8'));
      for (const m of src.matchAll(/requireHolderBinding\(([^;]*)\);/g)) {
        const registered = [...src.slice(0, m.index).matchAll(/\.(?:post|get|put|patch|delete)\(\s*['"]([^'"]+)['"]/g)].at(-1)?.[1];
        const purpose = /,\s*['"]([^'"]+)['"]\s*$/.exec(m[1])?.[1];
        expect(purpose, `${file}: requireHolderBinding(${m[1]}) names no purpose`).toBeTruthy();
        // A router can be mounted below a prefix (/prediction).
        expect(purpose!.endsWith(registered!), `${file}: ${registered} takes signatures for ${purpose}`).toBe(true);
        calls.push(purpose!);
      }
    }
    expect(new Set(calls).size, 'one purpose per route').toBe(calls.length);
    expect(calls).toEqual(expect.arrayContaining(Object.keys(ISSUANCE_SUBJECT_FIELD)));
  });

  it('only POST /vc/verify-binding can ask for a signature without a purpose', () => {
    const src = join(__dirname, '..');
    const callers = readdirSync(src, { recursive: true, encoding: 'utf8' })
      .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
      .filter((f) => /(?<!function )\bverifyBinding\(/.test(stripComments(readFileSync(join(src, f), 'utf8'))));
    expect(callers.sort()).toEqual(['routes/challenge.ts', 'services/challenge.ts']);
  });
});
