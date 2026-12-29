// Enforces docs/invariants/envelope-lookup-bound.md: GET /vc/aae/envelope and
// GET /vc/aae/evaluate answer 200 only over an envelope of the requested DID,
// from a credential of that DID, nothing about it revoked, expired or unsigned.
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';

const keys = vi.hoisted(() => ({ priv: '', pub: '' }));
const db = vi.hoisted(() => ({ credential: null as any, skill: null as any, revokedAt: null as string | null }));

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
  query: vi.fn(async (sql: string) => {
    if (/FROM credentials /.test(sql)) return { rows: db.credential ? [db.credential] : [] };
    if (/FROM skill_credentials /.test(sql)) return { rows: db.skill ? [db.skill] : [] };
    if (/FROM agents /.test(sql)) return { rows: [{ revoked_at: db.revokedAt }] };
    throw new Error('unexpected query: ' + sql);
  }),
}));

const { createJWS } = await import('../services/credential.js');
const { resolveAAE } = await import('../lib/aae.js');
const routes = (await import('../routes/aae.js')).default;

const DID = 'did:moltrust:invholder0000001';
const OTHER = 'did:moltrust:invother00000001';
const HASH = 'sha256:' + 'c'.repeat(64);
const HOUR = 3600e3;

function envelope(holder: string, from = -HOUR, to = HOUR) {
  const e = JSON.parse(JSON.stringify(resolveAAE('did:web:moltrust.ch', holder, undefined, 3600)));
  e.validity.issuedAt = new Date(Date.now() + from).toISOString();
  e.validity.expiresAt = new Date(Date.now() + to).toISOString();
  return e;
}

const ENVELOPES: Record<string, () => unknown> = {
  good: () => envelope(DID),
  otherHolder: () => envelope(OTHER),
  expired: () => envelope(DID, -2 * HOUR, -HOUR),
  notYet: () => envelope(DID, HOUR, 2 * HOUR),
  malformed: () => ({ validity: { holderBinding: DID } }),
  text: () => 'permit-all',
  none: () => null,
};

interface Case {
  store: 'credentials' | 'skill';
  subject: string;
  env: string;
  revoked: boolean;
  didRevoked: boolean;
  expired: boolean;
  signed: boolean;
}

const cases: Case[] = [];
for (const store of ['credentials', 'skill'] as const)
  for (const subject of [DID, OTHER])
    for (const env of Object.keys(ENVELOPES))
      for (const revoked of store === 'credentials' ? [false, true] : [false])
        for (const didRevoked of [false, true])
          for (const expired of [false, true])
            for (const signed of store === 'skill' ? [true, false] : [true])
              cases.push({ store, subject, env, revoked, didRevoked, expired, signed });

type Route = 'envelope' | 'evaluate';

async function ask(c: Case, route: Route) {
  const until = Date.now() + (c.expired ? -HOUR : HOUR);
  const env = ENVELOPES[c.env]();
  db.credential = null;
  db.skill = null;
  db.revokedAt = c.didRevoked ? '2026-12-01T00:00:00Z' : null;
  if (c.store === 'credentials') {
    // The column exists and no code fills it. A value in it was signed by nobody.
    db.credential = {
      subject_did: c.subject, revoked: c.revoked, expires_at: new Date(until), authorization_envelope: env,
    };
  } else {
    let jws = await createJWS({
      sub: c.subject, iss: 'did:web:moltrust.ch', exp: Math.floor(until / 1000),
      vc: { id: c.subject, authorizationEnvelope: env },
    });
    if (!c.signed) jws = jws.slice(0, jws.lastIndexOf('.') + 1) + 'A'.repeat(86);
    db.skill = { agent_did: c.subject, credential: { proof: { jws } } };
  }
  const id = c.store === 'credentials' ? '7' : HASH;
  const res = await routes.request('/' + route + '?action=purchase&credentialId=' + encodeURIComponent(id)
    + '&did=' + encodeURIComponent(DID));
  const text = await res.text();
  let body: any = {};
  try { body = JSON.parse(text); } catch { /* plain-text 404 of a missing route */ }
  return { status: res.status, body, text };
}

beforeAll(() => {
  const kp = generateKeyPairSync('ed25519');
  const b64 = (pem: string | Buffer) => Buffer.from(pem).toString('base64');
  keys.priv = b64(kp.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  keys.pub = b64(kp.publicKey.export({ type: 'spki', format: 'pem' }));
});

describe('envelope lookup is bound to the requested DID', () => {
  it.each<Route>(['envelope', 'evaluate'])('rule 1, /%s: 200 exactly when credential, holder, status, signature and window all hold', async (route) => {
    const wrong: string[] = [];
    let served = 0;
    for (const c of cases) {
      const { status, body, text } = await ask(c, route);
      const may = c.store === 'skill' && c.subject === DID && c.env === 'good' && !c.revoked && !c.didRevoked && !c.expired && c.signed;
      const label = JSON.stringify(c);
      if ((status === 200) !== may) wrong.push(label + ' -> ' + status);
      if (status === 200) {
        served++;
        if (route === 'evaluate') {
          if (body.allowed !== true) wrong.push(label + ' evaluated something else');
        } else if (body.holderBinding !== DID || body.authorizationEnvelope?.validity?.holderBinding !== DID) {
          wrong.push(label + ' served without the binding');
        }
      } else if (typeof body.error !== 'string' || /allowedActions|holderBinding|"allowed"/.test(text)) {
        wrong.push(label + ' refused without a reason, or with parts of the envelope');
      }
    }
    expect(cases.length).toBe(224);
    expect(wrong).toEqual([]);
    expect(served).toBe(1); // the rule must not hold by refusing everything
  });

  it('rule 2: the routes answer through lookupEnvelope(), which has one success result', () => {
    const src = join(__dirname, '..');
    const route = readFileSync(join(src, 'routes', 'aae.ts'), 'utf8');
    for (const path of ['/envelope', '/evaluate']) {
      const start = route.indexOf(`app.get('${path}'`);
      expect(start).toBeGreaterThan(-1);
      const handler = route.slice(start, route.indexOf('\n});', start));
      expect(handler).toContain('lookupEnvelope(');
      expect(handler).not.toMatch(/(?<!req\.)\bquery\(/);
    }
    const service = readFileSync(join(src, 'services', 'envelope-lookup.ts'), 'utf8');
    expect(service.match(/return \{ ok: true/g)?.length).toBe(1);
  });
});
