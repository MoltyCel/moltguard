// Enforces docs/invariants/issued-envelope-valid.md: every issuer hands out an
// envelope that validate() from @moltrust/aae accepts, valid for as long as the
// credential around it, and the signature covers it.
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';

const keys = vi.hoisted(() => ({ priv: '' }));

vi.mock('../crypto/kms-signer.js', () => ({ getDecryptedSigningKey: async () => keys.priv }));
vi.mock('../services/db.js', () => ({
  default: { connect: vi.fn() },
  query: vi.fn(async () => ({ rows: [] })),
}));
vi.mock('../services/scoring.js', () => ({
  calculateAgentScore: vi.fn(async () => ({
    score: 50, signals: { sybilScore: 0, erc8004Registered: false, moltrustVerified: false },
  })),
}));
vi.mock('../services/salesguard-db.js', () => ({
  createBrand: vi.fn(), getBrandByApiKey: vi.fn(), createProduct: vi.fn(), getProduct: vi.fn(),
  createReseller: vi.fn(), getReseller: vi.fn(),
}));
vi.mock('../services/wallet-proof.js', () => ({
  verifyPredictionWalletSignature: vi.fn(async () => ({ ok: true })),
}));
vi.mock('../services/challenge.js', () => ({ requireHolderBinding: vi.fn(async () => ({ ok: true })) }));
vi.mock('../services/prediction-db.js', () => ({
  getWallet: vi.fn(async (address: string) => ({
    address, platform: 'polymarket', prediction_score: 10, score_breakdown: {}, total_bets: 1,
    total_volume: '1', net_pnl: '1', created_at: '2026-12-01T00:00:00Z', last_synced: new Date(),
  })),
}));

const { validate, defaultAAE } = await import('@moltrust/aae');
const { MAX_TTL, resolveAAE } = (await import('../lib/aae.js')) as any;
const { issueCredential } = await import('../services/credential.js');
const { registerProduct, authorizeReseller } = await import('../services/salesguard.js');
const { issueBuyerAgentVC } = await import('../services/shopping.js');
const { issueTravelAgentVC } = await import('../services/travel.js');
const { issueVerifiedSkillVC } = await import('../services/skill.js');
const { vcPredictionRoute } = await import('../routes/prediction.js');

const ISSUER = 'did:web:moltrust.ch';
const DID = 'did:moltrust:issued0000000001';
const WALLET = '0x' + '1'.repeat(40);
const DAY = 86400;
const brand = { id: '1', did: 'did:web:api.moltrust.ch:brands:1', name: 'Brand', domain: 'example.com' };

type Issued = { envelope: any; days: number; jws: string; holder: string };
/** What the signature covers: the decoded payload of the compact JWS. */
const signed = (jws: string) => JSON.parse(Buffer.from(jws.split('.')[1], 'base64url').toString());
const inDays = (d: number) => new Date(Date.now() + d * DAY * 1000).toISOString();

/** `at` is where the issuer hands the envelope out next to the signature. */
const issued = (days: number, vc: any, holder = DID, at = vc.credentialSubject): Issued =>
  ({ days, holder, envelope: at.authorizationEnvelope, jws: vc.proof.jws });

const buyer = (days: number) => async () => issued(days, await issueBuyerAgentVC({
  agentDID: DID, humanDID: DID, spendLimit: 1, currency: 'USDC', validDays: days, categories: null,
  merchants: null, maxTransactionsPerDay: 1, trustLevel: 'basic',
}));
const travel = (days: number) => async () => {
  const vc: any = await issueTravelAgentVC({
    agentDID: DID, principalDID: DID, spendLimit: 1, currency: 'USDC', validDays: days, segments: null,
    cabinClass: null, travelers: [],
  });
  return issued(days, vc, DID, vc);
};
const reseller = (days: number) => async () =>
  issued(days, (await authorizeReseller(brand, DID, 'Reseller', ['sku'], inDays(days))).credential);

/** One entry per resolveAAE( call in the sources, by file. */
const ISSUERS: Record<string, Array<Record<string, () => Promise<Issued>>>> = {
  'src/services/credential.ts': [{
    'agent trust': async () => issued(7, await issueCredential(WALLET as any), `did:pkh:eip155:8453:${WALLET}`),
  }],
  'src/services/skill.ts': [{
    skill: async () => issued(90, await issueVerifiedSkillVC({
      authorDID: DID, skillName: 's', skillVersion: '1', skillHash: 'sha256:' + 'a'.repeat(64),
      repositoryUrl: 'https://github.com/example/s', audit: { score: 100, findings: [] },
    })),
  }],
  'src/services/salesguard.ts': [{
    'product provenance': async () => issued(365, (await registerProduct(brand, 'p', 'Product')).credential, brand.did),
  }, { 'reseller, 3 days': reseller(3), 'reseller, 3 years': reseller(3 * 365) }],
  'src/services/shopping.ts': [{ 'buyer agent, 7 days': buyer(7), 'buyer agent, 90 days': buyer(90) }],
  'src/services/travel.ts': [{ 'travel agent, 1 day': travel(1), 'travel agent, 90 days': travel(90) }],
  'src/routes/prediction.ts': [{
    'prediction track': async () => {
      const res = await vcPredictionRoute.request('/issue', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ address: WALLET, did: DID }),
      });
      const { credential, jws } = (await res.json()) as any;
      return issued(90, { ...credential, proof: { jws } });
    },
  }],
};

/** Code only, so a mention in a comment does not count. */
const codeOf = (text: string) => text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/.*$/gm, '$1');

/** Calls of resolveAAE( in a source, and whether it builds an envelope around it, which would skip the limit. */
function envelopes(text: string): { resolved: number; around: boolean } {
  const code = codeOf(text);
  return { resolved: code.match(/\bresolveAAE\(/g)?.length ?? 0, around: /\b(defaultAAE|buildDefaultAAE)\(/.test(code) };
}

beforeAll(async () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  keys.priv = Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' })).toString('base64');
  (await import('../config.js')).CONFIG.publicKey =
    Buffer.from(publicKey.export({ type: 'spki', format: 'pem' })).toString('base64');
});

describe('invariant: an issued envelope is valid', () => {
  for (const [file, calls] of Object.entries(ISSUERS)) {
    for (const [name, issue] of calls.flatMap((c) => Object.entries(c))) {
      it(`${name} (${file})`, async () => {
        const { envelope, days } = await issue();
        expect(validate(JSON.parse(JSON.stringify(envelope)))).toEqual({ valid: true, errors: [] });
        // The limit on ttl must not shorten the envelope itself.
        const { issuedAt, expiresAt } = envelope.validity;
        const seconds = (Date.parse(expiresAt) - Date.parse(issuedAt)) / 1000;
        expect(Math.abs(seconds - days * DAY)).toBeLessThanOrEqual(2);
      });

      // @moltrust/sdk takes a presented credential as its JWS and reads the
      // envelope from there. Anything outside the payload is only a claim.
      it(`${name}: the signed payload carries the envelope and its holder (${file})`, async () => {
        const { envelope, jws, holder } = await issue();
        const payload = signed(jws);
        const subject = payload.vc ?? payload.credentialSubject;
        expect(subject.authorizationEnvelope).toEqual(JSON.parse(JSON.stringify(envelope)));
        expect(subject.id).toBe(holder);
        expect(subject.authorizationEnvelope.validity).toMatchObject({ holderBinding: holder, issuer: ISSUER });
        expect(payload.iss ?? payload.issuer).toBe(ISSUER);
        if (payload.vc) expect(payload.sub).toBe(holder);
      });
    }
  }

  it('every lifetime from a second to ten years gives a valid envelope', () => {
    const bad: string[] = [];
    for (const ttl of [1, 60, DAY, 7 * DAY - 1, 7 * DAY, 7 * DAY + 1, 30 * DAY, 90 * DAY, 365 * DAY, 3650 * DAY]) {
      const e = resolveAAE(ISSUER, DID, undefined, ttl);
      if (!validate(e).valid) bad.push(`${ttl}: ${validate(e).errors}`);
      if (e.constraints.duration.ttl !== Math.min(ttl, 7 * DAY)) bad.push(`${ttl}: signed ${e.constraints.duration.ttl}`);
      if (Date.parse(e.validity.expiresAt) - Date.parse(e.validity.issuedAt) !== ttl * 1000) bad.push(`${ttl}: expiresAt moved`);
    }
    expect(bad).toEqual([]);
  });

  it('MAX_TTL is the limit of the installed library', () => {
    const at = (ttl: number) => validate(defaultAAE(ISSUER, DID, 'https://api.moltrust.ch/revocation/aae', ttl)).valid;
    expect([at(MAX_TTL), at(MAX_TTL + 1)]).toEqual([true, false]);
  });

  it('sees a call behind a string that holds a slash and a star', () => {
    const behind = (call: string) => envelopes(`const accept = '*/*';\n${call}\n/** The next function. */`);
    expect(behind('resolveAAE(issuer, did);')).toEqual({ resolved: 1, around: false });
    expect(behind('defaultAAE(issuer, did);')).toEqual({ resolved: 0, around: true });
    expect(behind('// resolveAAE(a); defaultAAE(b)')).toEqual({ resolved: 0, around: false });
  });

  it('every resolveAAE( call in the sources has an issuer above', () => {
    const root = join(__dirname, '..', '..');
    const files = (dir: string): string[] => readdirSync(dir).flatMap((n) => {
      const p = join(dir, n);
      return statSync(p).isDirectory() ? files(p) : p.endsWith('.ts') && !p.endsWith('.test.ts') ? [p] : [];
    });
    const found: Record<string, number> = {};
    for (const p of files(join(root, 'src'))) {
      const rel = relative(root, p).split('\\').join('/');
      if (rel === 'src/lib/aae.ts') continue;
      const { resolved, around } = envelopes(readFileSync(p, 'utf8'));
      if (resolved) found[rel] = resolved;
      expect(around, `${rel} builds an envelope without resolveAAE()`).toBe(false);
    }
    expect(found).toEqual(Object.fromEntries(Object.entries(ISSUERS).map(([f, c]) => [f, c.length])));
  });
});
