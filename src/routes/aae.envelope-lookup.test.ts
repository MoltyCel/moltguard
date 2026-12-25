// GET /vc/aae/envelope: credential id + DID -> the envelope bound to that DID.
//
// Until 2026-12-23 no route served this. @moltrust/sdk (evaluateAction,
// requireAAE) needs the envelope of the credential an agent names in its
// request, and refused every agent without it.
// Local only: db mocked, signatures from a key made for this run.
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { generateKeyPairSync } from 'node:crypto';

const keys = vi.hoisted(() => ({ priv: '', pub: '' }));
const db = vi.hoisted(() => ({
  credentials: {} as Record<number, any>,
  skills: [] as any[],
  revokedDids: {} as Record<string, string>,
  down: false,
}));

vi.mock('../config.js', async (orig) => {
  const real = await orig<typeof import('../config.js')>();
  return {
    ...real,
    CONFIG: new Proxy(real.CONFIG, { get: (t: any, k) => (k === 'publicKey' ? keys.pub : t[k]) }),
  };
});
vi.mock('../crypto/kms-signer.js', () => ({ getDecryptedSigningKey: async () => keys.priv }));
vi.mock('../services/db.js', () => ({
  default: { connect: vi.fn() },
  query: vi.fn(async (sql: string, params: any[]) => {
    if (db.down) throw new Error('connection refused');
    if (/FROM credentials /.test(sql)) {
      // The column is an integer; Postgres refuses anything else.
      if (typeof params[0] !== 'number') throw new Error('invalid input syntax for type integer');
      const row = db.credentials[params[0]];
      return { rows: row ? [row] : [] };
    }
    if (/FROM skill_credentials /.test(sql)) {
      const col = /WHERE skill_hash/.test(sql) ? 'skill_hash' : 'id';
      return { rows: db.skills.filter((s) => s[col] === params[0]) };
    }
    if (/^INSERT INTO skill_credentials /.test(sql)) {
      const [skill_hash, agent_did, , , , , , credential] = params;
      if (!db.skills.some((s) => s.skill_hash === skill_hash)) {
        db.skills.push({ id: 'new-row', skill_hash, agent_did, credential: JSON.parse(credential) });
      }
      return { rows: [] };
    }
    if (/FROM agents /.test(sql)) {
      return { rows: [{ revoked_at: db.revokedDids[params[0]] ?? null }] };
    }
    throw new Error('unexpected query: ' + sql);
  }),
}));

const { createJWS } = await import('../services/credential.js');
const { resolveAAE } = await import('../lib/aae.js');
const { issueVerifiedSkillVC, storeVC } = await import('../services/skill.js');
const routes = (await import('./aae.js')).default;

const ISSUER = 'did:web:moltrust.ch';
const DID = 'did:moltrust:holder0000000001';
const OTHER = 'did:moltrust:other00000000001';
const HASH = 'sha256:' + 'a'.repeat(64);
const ROW_ID = '0b6f3f0e-7f3a-4c86-9a55-0d8a3f1c2b4d';
const BY_ID: Array<[string, string]> = [['skill hash', HASH], ['skill row id', ROW_ID]];
const ANY_ID: Array<[string, string]> = [['row number', '7'], ...BY_ID];

const envelopeFor = (did: string) =>
  JSON.parse(JSON.stringify(resolveAAE(ISSUER, did, undefined, 3600)));

async function skillRow(did: string, envelope: unknown, over: Record<string, unknown> = {}) {
  const vc = { id: did, skillHash: HASH, authorizationEnvelope: envelope };
  const now = Math.floor(Date.now() / 1000);
  const jws = await createJWS({ sub: did, iss: ISSUER, iat: now, exp: now + 3600, vc, ...over });
  return { id: ROW_ID, skill_hash: HASH, agent_did: did, credential: { credentialSubject: vc, proof: { jws } } };
}

function get(credentialId?: string, did?: string) {
  const q = new URLSearchParams();
  if (credentialId !== undefined) q.set('credentialId', credentialId);
  if (did !== undefined) q.set('did', did);
  return routes.request('/envelope?' + q.toString());
}

async function refused(res: Response, status: number, error: string) {
  const text = await res.text();
  let body: any = {};
  try { body = JSON.parse(text); } catch { /* plain-text 404 of a missing route */ }
  expect({ status: res.status, error: body.error }).toEqual({ status, error });
  expect(typeof body.message).toBe('string');
  expect(body).not.toHaveProperty('authorizationEnvelope');
  expect(text).not.toMatch(/allowedActions|holderBinding/);
}

beforeAll(() => {
  const kp = generateKeyPairSync('ed25519');
  const b64 = (pem: string | Buffer) => Buffer.from(pem).toString('base64');
  keys.priv = b64(kp.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  keys.pub = b64(kp.publicKey.export({ type: 'spki', format: 'pem' }));
});

beforeEach(async () => {
  db.down = false;
  db.revokedDids = {};
  db.credentials = {
    7: {
      subject_did: DID,
      revoked: false,
      expires_at: new Date(Date.now() + 3600e3),
    },
  };
  db.skills = [await skillRow(DID, envelopeFor(DID))];
});

describe('GET /vc/aae/envelope answers the holder', () => {
  it.each(BY_ID)('by %s', async (_label, id) => {
    const res = await get(id, DID);
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const body = (await res.json()) as any;
    expect(body).toMatchObject({ credentialId: id, did: DID, holderBinding: DID });
    expect(body.authorizationEnvelope.validity.holderBinding).toBe(DID);
    expect(body.authorizationEnvelope.mandate.allowedActions).toEqual(['*']);
  });
});

describe('GET /vc/aae/envelope refuses with a reason and without the envelope', () => {
  it.each(ANY_ID)('credential of another DID, by %s', async (_label, id) => {
    await refused(await get(id, OTHER), 403, 'holder_mismatch');
  });

  it.each([
    '8', '99999999999', '0', '-1', '7 ', '7.0', 'none', '__proto__', '7 OR 1=1',
    'a'.repeat(64), 'sha256:' + 'b'.repeat(64), '11111111-1111-4111-8111-111111111111',
  ])('unknown credential %j', async (id) => {
    await refused(await get(id, DID), 404, 'credential_not_found');
  });

  it('revoked credential', async () => {
    db.credentials[7].revoked = true;
    await refused(await get('7', DID), 410, 'credential_revoked');
  });

  it('a row without a stated revocation status counts as revoked', async () => {
    db.credentials[7].revoked = null;
    await refused(await get('7', DID), 410, 'credential_revoked');
  });

  it.each(ANY_ID)('revoked holder DID, by %s', async (_label, id) => {
    db.revokedDids[DID] = '2026-12-01T00:00:00Z';
    await refused(await get(id, DID), 410, 'holder_revoked');
  });

  it('expired credential', async () => {
    db.credentials[7].expires_at = new Date(Date.now() - 1000);
    await refused(await get('7', DID), 410, 'credential_expired');
    db.skills = [await skillRow(DID, envelopeFor(DID), { exp: Math.floor(Date.now() / 1000) - 1 })];
    await refused(await get(HASH, DID), 410, 'credential_expired');
  });

  it('row re-pointed at another DID: the signed subject decides', async () => {
    db.skills[0].agent_did = OTHER;
    await refused(await get(HASH, OTHER), 422, 'credential_unverifiable');
  });

  it('broken or missing signature', async () => {
    const jws: string = db.skills[0].credential.proof.jws;
    db.skills[0].credential.proof.jws = jws.slice(0, jws.lastIndexOf('.') + 1) + 'A'.repeat(86);
    await refused(await get(HASH, DID), 422, 'credential_unverifiable');
    db.skills[0].credential = {};
    await refused(await get(HASH, DID), 422, 'credential_unverifiable');
  });

  it('envelope bound to another holder inside a credential of this DID', async () => {
    db.skills = [await skillRow(DID, envelopeFor(OTHER))];
    await refused(await get(HASH, DID), 403, 'holder_mismatch');
  });

  // Nothing fills credentials.authorization_envelope, so a value in it was not
  // put there by an issuer.
  it('no envelope: a row of `credentials`, whatever its column holds', async () => {
    await refused(await get('7', DID), 404, 'no_envelope');
    db.credentials[7].authorization_envelope = envelopeFor(DID);
    await refused(await get('7', DID), 404, 'no_envelope');
  });

  it('no envelope: a skill credential signed without one', async () => {
    db.skills = [await skillRow(DID, undefined)];
    await refused(await get(HASH, DID), 404, 'no_envelope');
  });

  it('malformed envelope', async () => {
    db.skills = [await skillRow(DID, { validity: { holderBinding: DID } })];
    await refused(await get(HASH, DID), 422, 'invalid_envelope');
  });

  it('envelope not yet valid', async () => {
    const env = envelopeFor(DID);
    env.validity.issuedAt = new Date(Date.now() + 3600e3).toISOString();
    env.validity.expiresAt = new Date(Date.now() + 7200e3).toISOString();
    db.skills = [await skillRow(DID, env)];
    await refused(await get(HASH, DID), 410, 'inactive_envelope');
  });

  it('missing parameters', async () => {
    await refused(await get(undefined, DID), 400, 'missing_param');
    await refused(await get('7', undefined), 400, 'missing_param');
    await refused(await get('7', ''), 400, 'missing_param');
  });

  it('database unavailable', async () => {
    db.down = true;
    await refused(await get('7', DID), 503, 'lookup_unavailable');
  });
});

describe('GET /vc/aae/envelope reads the signed envelope', () => {
  it('a wider envelope in the stored JSON is not returned', async () => {
    db.skills[0].credential.credentialSubject.authorizationEnvelope.mandate.allowedActions = ['**'];
    const body = (await (await get(HASH, DID)).json()) as any;
    expect(body.authorizationEnvelope.mandate.allowedActions).toEqual(['*']);
  });
});

// Until 2026-12-23 every envelope in this file was built here, with a ttl of one
// hour. The issuer writes 90 days, @moltrust/aae accepts 7, and the route
// refused every skill credential in production while these tests were green.
describe('GET /vc/aae/envelope serves what the issuer signs', () => {
  const ISSUED = 'sha256:' + 'd'.repeat(64);
  const issue = async (authorizationEnvelope?: unknown) => {
    const vc = await issueVerifiedSkillVC({
      authorDID: DID, skillName: 'probe', skillVersion: '1.0.0', skillHash: ISSUED,
      repositoryUrl: 'https://github.com/example/probe', audit: { score: 100, findings: [] },
      authorizationEnvelope,
    });
    await storeVC(vc);
    return vc;
  };

  it('a skill credential from issueVerifiedSkillVC() and storeVC()', async () => {
    const vc = await issue();
    const res = await get(ISSUED, DID);
    const body = (await res.json()) as any;
    expect({ status: res.status, error: body.error }).toEqual({ status: 200, error: undefined });
    expect(body.authorizationEnvelope).toEqual((vc.credentialSubject as any).authorizationEnvelope);
    await refused(await get(ISSUED, OTHER), 403, 'holder_mismatch');
  });

  it('also when the caller stated a ttl of its own, above or below the limit', async () => {
    for (const [ttl, signed] of [[30 * 86400, 7 * 86400], [600, 600]]) {
      db.skills = [];
      await issue({ constraints: { duration: { ttl } } });
      const res = await get(ISSUED, DID);
      const body = (await res.json()) as any;
      expect({ ttl, status: res.status, error: body.error }).toEqual({ ttl, status: 200, error: undefined });
      expect(body.authorizationEnvelope.constraints.duration.ttl).toBe(signed);
    }
  });
});
