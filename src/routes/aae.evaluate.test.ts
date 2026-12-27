// GET /vc/aae/evaluate: credential id + DID + action -> a verdict over the envelope
// the issuer signed.
//
// Until 2026-12-23 the route read `authorization_envelope` in two tables. No code
// fills that column, so a row number answered 404 for every credential, and a
// skill hash or UUID answered 500 because credentials.id is an integer.
// Local only: db mocked, signatures from a key made for this run.
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { generateKeyPairSync } from 'node:crypto';

const keys = vi.hoisted(() => ({ priv: '', pub: '' }));
const db = vi.hoisted(() => ({
  skills: [] as any[],
  revokedDids: {} as Record<string, string>,
  down: false,
}));

const ROW_ID = '0b6f3f0e-7f3a-4c86-9a55-0d8a3f1c2b4d';
const DID = 'did:moltrust:holder0000000001';
const OTHER = 'did:moltrust:other00000000001';

vi.mock('../config.js', async (orig) => {
  const real = await orig<typeof import('../config.js')>();
  return {
    ...real,
    CONFIG: new Proxy(real.CONFIG, { get: (t: any, k) => (k === 'publicKey' ? keys.pub : t[k]) }),
  };
});
vi.mock('../crypto/kms-signer.js', () => ({ getDecryptedSigningKey: async () => keys.priv }));
// Rows as the writers leave them: authorization_envelope exists and is null.
vi.mock('../services/db.js', () => ({
  default: { connect: vi.fn() },
  query: vi.fn(async (sql: string, params: any[]) => {
    if (db.down) throw new Error('connection refused');
    if (/FROM credentials /.test(sql)) {
      // An integer column: Postgres refuses any other text.
      if (!/^[0-9]{1,9}$/.test(String(params[0]))) throw new Error('invalid input syntax for type integer');
      const row = { subject_did: DID, revoked: false, expires_at: new Date(Date.now() + 3600e3), authorization_envelope: null };
      return { rows: String(params[0]) === '7' ? [row] : [] };
    }
    if (/^INSERT INTO skill_credentials /.test(sql)) {
      const [skill_hash, agent_did, , , , , , credential] = params;
      db.skills.push({ id: ROW_ID, skill_hash, agent_did, credential: JSON.parse(credential), authorization_envelope: null });
      return { rows: [] };
    }
    if (/FROM skill_credentials /.test(sql)) {
      const col = /WHERE skill_hash/.test(sql) ? 'skill_hash' : 'id';
      return { rows: db.skills.filter((s) => s[col] === params[0]) };
    }
    if (/FROM agents /.test(sql)) return { rows: [{ revoked_at: db.revokedDids[params[0]] ?? null }] };
    throw new Error('unexpected query: ' + sql);
  }),
}));

const { issueVerifiedSkillVC, storeVC } = await import('../services/skill.js');
const routes = (await import('./aae.js')).default;

const HASH = 'sha256:' + 'd'.repeat(64);
const BY_ID: Array<[string, string]> = [['skill hash', HASH], ['row id', ROW_ID]];

async function issue(authorizationEnvelope?: unknown) {
  await storeVC(await issueVerifiedSkillVC({
    authorDID: DID, skillName: 'probe', skillVersion: '1.0.0', skillHash: HASH,
    repositoryUrl: 'https://github.com/example/probe', audit: { score: 100, findings: [] },
    authorizationEnvelope,
  }));
}

async function evaluate(params: Record<string, string>) {
  const res = await routes.request('/evaluate?' + new URLSearchParams(params));
  const text = await res.text();
  let body: any = {};
  try { body = JSON.parse(text); } catch { /* plain-text 500 */ }
  return { status: res.status, body };
}

beforeAll(() => {
  const kp = generateKeyPairSync('ed25519');
  const b64 = (pem: string | Buffer) => Buffer.from(pem).toString('base64');
  keys.priv = b64(kp.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  keys.pub = b64(kp.publicKey.export({ type: 'spki', format: 'pem' }));
});
beforeEach(() => {
  db.skills = [];
  db.revokedDids = {};
  db.down = false;
});

describe('GET /vc/aae/evaluate applies the envelope the issuer signed', () => {
  it.each(BY_ID)('by %s: an allowed action is permitted, a denied one is not', async (_label, credentialId) => {
    await issue({ mandate: { deniedActions: ['transfer'] } });
    const allowed = await evaluate({ credentialId, did: DID, action: 'purchase', amount: '1' });
    expect(allowed).toMatchObject({ status: 200, body: { allowed: true } });
    const denied = await evaluate({ credentialId, did: DID, action: 'transfer' });
    expect(denied).toMatchObject({ status: 200, body: { allowed: false } });
  });

  it('a widened copy next to the signed payload changes nothing', async () => {
    await issue({ mandate: { deniedActions: ['transfer'] } });
    db.skills[0].credential.credentialSubject.authorizationEnvelope.mandate.deniedActions = [];
    const r = await evaluate({ credentialId: HASH, did: DID, action: 'transfer' });
    expect(r).toMatchObject({ status: 200, body: { allowed: false } });
  });
});

describe('GET /vc/aae/evaluate refuses with a status and a reason', () => {
  const refused = async (params: Record<string, string>, status: number, error: string) => {
    const r = await evaluate({ action: 'purchase', ...params });
    expect({ status: r.status, error: r.body.error }).toEqual({ status, error });
    expect(r.body).not.toHaveProperty('allowed');
  };

  it.each([
    '8', '99999999999', '0', '-1', 'none', '7 OR 1=1', 'sha256:' + 'b'.repeat(64),
    '11111111-1111-4111-8111-111111111111',
  ])('unknown credential %j is a 404', async (credentialId) => {
    await refused({ credentialId, did: DID }, 404, 'credential_not_found');
  });

  it('a credential without an envelope is a 404', async () => {
    await refused({ credentialId: '7', did: DID }, 404, 'no_envelope');
  });

  it.each(BY_ID)('the credential of another DID, by %s', async (_label, credentialId) => {
    await issue();
    await refused({ credentialId, did: OTHER }, 403, 'holder_mismatch');
  });

  it('a revoked holder', async () => {
    await issue();
    db.revokedDids[DID] = '2026-12-01T00:00:00Z';
    await refused({ credentialId: HASH, did: DID }, 410, 'holder_revoked');
  });

  it('missing parameters, the DID among them', async () => {
    await issue();
    await refused({ did: DID }, 400, 'missing_param');
    await refused({ credentialId: HASH }, 400, 'missing_param');
    await refused({ credentialId: HASH, did: DID, action: '' }, 400, 'missing_param');
  });

  it.each([
    ['amount', 'abc'], ['amount', 'NaN'], ['amount', '$5000'], ['amount', '-1'], ['amount', ''],
    ['counterpartyScore', 'abc'], ['counterpartyScore', '101'], ['counterpartyScore', ''],
  ])('%s=%j, which no limit could be compared with', async (name, value) => {
    await issue();
    await refused({ credentialId: HASH, did: DID, [name]: value }, 400, 'invalid_param');
  });

  it('database unavailable', async () => {
    db.down = true;
    await refused({ credentialId: HASH, did: DID }, 503, 'lookup_unavailable');
  });
});
