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
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

const db = vi.hoisted(() => ({ envelope: null as any }));

vi.mock('../lib/disabled.js', async (orig) => ({
  ...(await orig<typeof import('../lib/disabled.js')>()),
  OFF: false,
}));
vi.mock('../services/db.js', () => ({
  default: {
    connect: vi.fn(async () => ({
      query: vi.fn(async (sql: string) => {
        if (sql.includes('authorization_envelope')) {
          return { rows: db.envelope ? [{ authorization_envelope: db.envelope }] : [] };
        }
        return { rows: [] };
      }),
      release: vi.fn(),
    })),
  },
}));
vi.mock('../services/credential.js', () => ({ createJWS: vi.fn(async () => 'jws') }));

const { default: app } = await import('./governance.js');
const { resolveAAE } = await import('../lib/aae.js');

const ISSUER = 'did:web:moltrust.ch';
const AGENT = 'did:moltrust:envelopetest01';

function envelope(override?: Parameters<typeof resolveAAE>[2]) {
  // Stored as JSON in credentials.authorization_envelope; round-trip it so the
  // route sees what the database hands back.
  return JSON.parse(JSON.stringify(resolveAAE(ISSUER, AGENT, override)));
}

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
  db.envelope = null;
  vi.stubGlobal('fetch', vi.fn(async () => ({
    ok: true,
    status: 200,
    json: async () => ({ trust_score: 85, breakdown: {} }),
  })));
});
afterEach(() => vi.unstubAllGlobals());

describe('spend limit comes from the envelope when there is one', () => {
  it('uses constraints.limits.autonomousThreshold, not the score default', async () => {
    db.envelope = envelope();
    expect(db.envelope).toMatchObject({ constraints: { limits: { autonomousThreshold: 100 } } });
    const r = await ask({ requested_capabilities: [{ scope: 'payments' }] });
    expect(r.active_constraints.spend_limit).toBe(100);
  });

  it('an amount above the envelope threshold is capped to conditional', async () => {
    db.envelope = envelope();
    const r = await ask({ requested_capabilities: [{ scope: 'payments' }], max_amount_usd: 5000 });
    expect(r.decision).toBe('conditional');
    expect(r.spend_limit_capped).toBe(true);
  });

  it('a narrowed threshold of 0 is a limit of 0, not a missing value', async () => {
    db.envelope = envelope({ constraints: { limits: { autonomousThreshold: 0 } } } as any);
    const r = await ask({ requested_capabilities: [{ scope: 'payments' }], max_amount_usd: 1 });
    expect(r.active_constraints.spend_limit).toBe(0);
    expect(r.decision).toBe('conditional');
  });

  it('an envelope whose threshold is not a number grants nothing', async () => {
    const env = envelope();
    env.constraints.limits.autonomousThreshold = 'lots';
    db.envelope = env;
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
    db.envelope = envelope({ mandate: { deniedActions: ['payments'] } } as any);
    expect(db.envelope.mandate.deniedActions).toEqual(['payments']);
    const r = await ask({ requested_capabilities: [{ scope: 'payments' }, { scope: 'reports' }] });
    expect(r.active_constraints.scope).toEqual(['reports']);
    expect(r.decision).toBe('conditional');
  });

  it('every requested scope denied is a deny', async () => {
    db.envelope = envelope({ mandate: { deniedActions: ['payments'] } } as any);
    const r = await ask({ requested_capabilities: [{ scope: 'payments' }] });
    expect(r.active_constraints.scope).toEqual([]);
    expect(r.decision).toBe('deny');
  });
});
