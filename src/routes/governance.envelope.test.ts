// POST /governance/validate-capabilities against the envelope it reads.
//
// The route is switched off in production (OFF, since 2026-10-05). These tests
// switch it on to exercise the body that would run once it is restored, so the
// envelope is read where resolveAAE() puts it before anybody turns it back on.
//
// Until 2026-12-21 the route read `aae.constraints.autonomousThreshold` and
// `aae.constraints.deniedActions`. Neither exists in the envelope resolveAAE()
// builds: the threshold sits under `constraints.limits`, the denials under
// `mandate`. Both reads came back undefined, so the spend limit fell back to
// the score-based default (10000 from score 75) and the denials were skipped.
//
// Until 2026-12-23 the envelope came from `credentials.authorization_envelope`,
// which no code fills: every agent was judged on its score alone, and these
// tests put the envelope into that column themselves. It now comes from the
// issuer, through the store the issuer writes to.
import { describe, it, expect, vi, beforeAll, beforeEach, afterEach } from 'vitest';
import { generateKeyPairSync } from 'node:crypto';

const keys = vi.hoisted(() => ({ priv: '', pub: '' }));
const db = vi.hoisted(() => {
  const state = { skills: [] as any[], revokedAt: null as string | null };
  const query = async (sql: string, params: any[] = []) => {
    if (/^INSERT INTO skill_credentials /.test(sql)) {
      const [skill_hash, agent_did, , , , , , credential] = params;
      state.skills.unshift({ skill_hash, agent_did, credential: JSON.parse(credential) });
      return { rows: [] };
    }
    if (/FROM skill_credentials /.test(sql)) {
      const col = /WHERE skill_hash/.test(sql) ? 'skill_hash' : 'agent_did';
      return { rows: state.skills.filter((s) => s[col] === params[0]) }; // newest first
    }
    if (/SELECT revoked_at FROM agents /.test(sql)) return { rows: [{ revoked_at: state.revokedAt }] };
    // credentials: rows exist, none with an envelope
    return { rows: [] };
  };
  return { state, query };
});

vi.mock('../lib/disabled.js', async (orig) => ({
  ...(await orig<typeof import('../lib/disabled.js')>()),
  OFF: false,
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
  default: { connect: vi.fn(async () => ({ query: db.query, release: vi.fn() })) },
  query: db.query,
}));

const { default: app } = await import('./governance.js');
const { resolveAAE } = await import('../lib/aae.js');
const { createJWS } = await import('../services/credential.js');
const { issueVerifiedSkillVC, storeVC } = await import('../services/skill.js');

const ISSUER = 'did:web:moltrust.ch';
const AGENT = 'did:moltrust:envelopetest01';

let issued = 0;
const nextHash = () => 'sha256:' + String(++issued).padStart(64, '0');

/** The agent gets a skill credential the way POST /vc/skill/issue hands it out. */
async function hold(override?: Parameters<typeof resolveAAE>[2]) {
  const vc = await issueVerifiedSkillVC({
    authorDID: AGENT, skillName: 'probe', skillVersion: '1.0.0', skillHash: nextHash(),
    repositoryUrl: 'https://github.com/example/probe', audit: { score: 100, findings: [] },
    authorizationEnvelope: override,
  });
  await storeVC(vc);
  return (vc.credentialSubject as any).authorizationEnvelope;
}

/** A stored credential the issuer would not write today. */
async function holdSigned(edit: (envelope: any, payload: any) => void) {
  const skillHash = nextHash();
  const now = Math.floor(Date.now() / 1000);
  const envelope = JSON.parse(JSON.stringify(resolveAAE(ISSUER, AGENT, undefined, 3600)));
  const payload: any = {
    sub: AGENT, iss: ISSUER, iat: now, exp: now + 3600,
    vc: { id: AGENT, skillHash, authorizationEnvelope: envelope },
  };
  edit(envelope, payload);
  db.state.skills.unshift({
    skill_hash: skillHash, agent_did: AGENT, credential: { proof: { jws: await createJWS(payload) } },
  });
}

beforeAll(() => {
  const kp = generateKeyPairSync('ed25519');
  const b64 = (pem: string | Buffer) => Buffer.from(pem).toString('base64');
  keys.priv = b64(kp.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  keys.pub = b64(kp.publicKey.export({ type: 'spki', format: 'pem' }));
});

async function ask(body: Record<string, unknown>) {
  const res = await app.request('/governance/validate-capabilities', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ agent_did: AGENT, ...body }),
  });
  expect(res.status).toBe(200);
  return (await res.json()) as any;
}

beforeEach(() => {
  db.state.skills = [];
  db.state.revokedAt = null;
  vi.stubGlobal('fetch', vi.fn(async () => ({
    ok: true,
    status: 200,
    json: async () => ({ trust_score: 85, breakdown: {} }),
  })));
});
afterEach(() => vi.unstubAllGlobals());

describe('spend limit comes from the envelope when there is one', () => {
  it('uses constraints.limits.autonomousThreshold, not the score default', async () => {
    expect(await hold()).toMatchObject({ constraints: { limits: { autonomousThreshold: 100 } } });
    const r = await ask({ requested_capabilities: [{ scope: 'payments' }] });
    expect(r.active_constraints.spend_limit).toBe(100);
  });

  it('an amount above the envelope threshold is capped to conditional', async () => {
    await hold();
    const r = await ask({ requested_capabilities: [{ scope: 'payments' }], max_amount_usd: 5000 });
    expect(r.decision).toBe('conditional');
    expect(r.spend_limit_capped).toBe(true);
  });

  it('a narrowed threshold of 0 is a limit of 0, not a missing value', async () => {
    await hold({ constraints: { limits: { autonomousThreshold: 0 } } } as any);
    const r = await ask({ requested_capabilities: [{ scope: 'payments' }], max_amount_usd: 1 });
    expect(r.active_constraints.spend_limit).toBe(0);
    expect(r.decision).toBe('conditional');
  });

  it('an envelope whose threshold is not a number grants nothing', async () => {
    await holdSigned((env) => { env.constraints.limits.autonomousThreshold = 'lots'; });
    const r = await ask({ requested_capabilities: [{ scope: 'payments' }] });
    expect(r.active_constraints.spend_limit).toBe(0);
  });

  it('without an envelope the score default still applies', async () => {
    const r = await ask({ requested_capabilities: [{ scope: 'payments' }] });
    expect(r.active_constraints.spend_limit).toBe(10000);
    expect(r.decision).toBe('permit');
  });
});

describe('denied actions come from the mandate', () => {
  it('mandate.deniedActions removes the scope it names', async () => {
    const env = await hold({ mandate: { deniedActions: ['payments'] } } as any);
    expect(env.mandate.deniedActions).toEqual(['payments']);
    const r = await ask({ requested_capabilities: [{ scope: 'payments' }, { scope: 'reports' }] });
    expect(r.active_constraints.scope).toEqual(['reports']);
    expect(r.decision).toBe('conditional');
  });

  it('every requested scope denied is a deny', async () => {
    await hold({ mandate: { deniedActions: ['payments'] } } as any);
    const r = await ask({ requested_capabilities: [{ scope: 'payments' }] });
    expect(r.active_constraints.scope).toEqual([]);
    expect(r.decision).toBe('deny');
  });
});

describe('which envelope applies', () => {
  const payments = { requested_capabilities: [{ scope: 'payments' }] };
  const grantsNothing = { decision: 'deny', active_constraints: { scope: [], spend_limit: 0 } };

  it('the newest credential that is in force', async () => {
    await hold({ constraints: { limits: { autonomousThreshold: 5 } } } as any);
    await hold({ constraints: { limits: { autonomousThreshold: 7 } } } as any);
    expect((await ask(payments)).active_constraints.spend_limit).toBe(7);
  });

  it('an expired credential, or one without an envelope, is passed over', async () => {
    await hold({ constraints: { limits: { autonomousThreshold: 5 } } } as any);
    await holdSigned((_env, payload) => { payload.exp = payload.iat - 1; });
    await holdSigned((_env, payload) => { delete payload.vc.authorizationEnvelope; });
    expect((await ask(payments)).active_constraints.spend_limit).toBe(5);
  });

  it('with nothing but expired credentials the score decides, as without any', async () => {
    await holdSigned((_env, payload) => { payload.exp = payload.iat - 1; });
    const r = await ask(payments);
    expect(r).toMatchObject({ decision: 'permit', active_constraints: { spend_limit: 10000 } });
  });

  it('an envelope in force that cannot be used grants nothing, whatever the score', async () => {
    await hold();
    await holdSigned((env) => { env.constraints.duration.ttl = 90 * 86400; });
    expect(await ask(payments)).toMatchObject(grantsNothing);
  });

  it('a credential whose signature does not verify grants nothing', async () => {
    await hold();
    const { proof } = db.state.skills[0].credential;
    proof.jws = proof.jws.slice(0, proof.jws.lastIndexOf('.') + 1) + 'A'.repeat(86);
    expect(await ask(payments)).toMatchObject(grantsNothing);
  });

  it('a revoked agent with an envelope gets nothing', async () => {
    await hold();
    db.state.revokedAt = '2026-12-01T00:00:00Z';
    expect(await ask(payments)).toMatchObject(grantsNothing);
  });
});
