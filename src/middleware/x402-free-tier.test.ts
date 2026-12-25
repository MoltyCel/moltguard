// ops ADOPT-2-FREETIER: ten free calls per proven identity and month on the
// priced read routes, capped per network and day.
//
// The real middleware and the real signature checks run; the database is an
// in-memory stand-in for x402_free_calls. Wallets are throwaway keys generated
// in this process and never written anywhere.
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { Hono } from 'hono';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';

const TARGET = '0x1111111111111111111111111111111111111111';

vi.hoisted(() => {
  process.env.X402_ENABLED = 'true';
  process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
  process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
  process.env.MOLTRUST_GATE_OPERATOR_DID = 'did:moltrust:214298170282752d';
});

// --- the database ---------------------------------------------------------
type Row = { id: number; ts: Date; identity: string; net: string; proof_sha256: string | null };
let rows: Row[] = [];
let nextId = 1;
let dbDown = false;
let apiKeys: Record<string, string> = {};
const queryMock = vi.fn();
const connectMock = vi.fn();

function counterQuery(text: string, params: unknown[] = []) {
  if (dbDown) throw new Error('connection refused');
  if (text.includes('CREATE TABLE IF NOT EXISTS x402_free_calls')) return { rows: [] };
  if (text.includes('FROM api_keys')) {
    const did = (params[0] as string[]).map((form) => apiKeys[form]).find(Boolean);
    return { rows: did ? [{ owner_did: did }] : [] };
  }
  if (/^(BEGIN|COMMIT|ROLLBACK)$/.test(text.trim()) || text.includes('pg_advisory_xact_lock')) return { rows: [] };
  if (text.includes('AS month_used')) {
    const [identity, net, proof] = params as [string, string, string | null];
    const now = new Date();
    const month = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1);
    const day = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    return {
      rows: [{
        month_used: String(rows.filter((r) => r.identity === identity && r.ts.getTime() >= month).length),
        day_used: String(rows.filter((r) => r.net === net && r.ts.getTime() >= day).length),
        replays: String(proof ? rows.filter((r) => r.proof_sha256 === proof).length : 0),
      }],
    };
  }
  if (text.includes('INSERT INTO x402_free_calls')) {
    const p = params as unknown[];
    const row = { id: nextId++, ts: new Date(), identity: String(p[1]), net: String(p[3]), proof_sha256: (p[7] as string) ?? null };
    rows.push(row);
    return { rows: [{ id: row.id }] };
  }
  if (text.includes('DELETE FROM x402_free_calls')) {
    rows = rows.filter((r) => String(r.id) !== String(params[0]));
    return { rows: [] };
  }
  return { rows: [], rowCount: 0 };
}

vi.mock('../services/db.js', () => ({
  query: async (text: string, params?: unknown[]) => { queryMock(text, params); return counterQuery(text, params); },
  default: {
    connect: async () => {
      connectMock();
      if (dbDown) throw new Error('connection refused');
      return { query: async (text: string, params?: unknown[]) => counterQuery(text, params), release: () => undefined };
    },
  },
}));

let clientIp = '203.0.113.7';
vi.mock('./clientIp.js', () => ({ getClientIp: () => clientIp }));

const { createX402Middleware } = await import('./x402.js');
const { walletBinding, FREE_CALLS_PER_MONTH, NET_DAILY_CAP } = await import('../services/free-tier.js');

let handlerStatus = 200;
let tick = 0;
const app = new Hono();
app.use('*', createX402Middleware());
app.get('/api/agent/score/:address', (c) => c.json({ score: 1 }, handlerStatus as 200));
app.post('/vc/skill/issue', (c) => c.json({ issued: true }));

async function walletHeaders(account = privateKeyToAccount(generatePrivateKey()), path = `/api/agent/score/${TARGET}`) {
  const ts = (Date.now() / 1000).toFixed(3) + String(++tick % 1000).padStart(3, '0');
  const signature = await account.signMessage({ message: walletBinding('GET', path, account.address, ts) });
  return {
    'x-moltrust-wallet': account.address,
    'x-moltrust-wallet-timestamp': ts,
    'x-moltrust-wallet-signature': signature,
  };
}

const score = (headers: Record<string, string> = {}) => app.request(`/api/agent/score/${TARGET}`, { headers });

beforeEach(() => {
  rows = [];
  nextId = 1;
  dbDown = false;
  apiKeys = {};
  handlerStatus = 200;
  clientIp = '203.0.113.7';
  queryMock.mockReset();
  connectMock.mockReset();
});

describe('silence probe: anonymous callers (indexers, monitors) see no change', () => {
  it('402, the x402 header untouched, and no lookup or write at all', async () => {
    const res = await score({ 'User-Agent': 'uptime-monitor/1.0' });
    expect(res.status).toBe(402);
    const header = JSON.parse(Buffer.from(res.headers.get('PAYMENT-REQUIRED')!, 'base64').toString());
    expect(Object.keys(header).sort()).toEqual(['accepts', 'extensions', 'resource', 'x402Version']);
    expect(header.accepts[0].amount).toBe('10000');
    expect(queryMock).not.toHaveBeenCalled();
    expect(connectMock).not.toHaveBeenCalled();
    const body = await res.json();
    expect(body.freeTier).toMatchObject({ remaining_free: 0, status: 'anonymous' });
    expect(body.freeTier.attestation_url).toBe('https://api.moltrust.ch/skill/trust-score/{did}');
  });

  it('the header is byte-identical whatever the free-tier state of the caller', async () => {
    const anon = await score();
    const account = privateKeyToAccount(generatePrivateKey());
    for (let i = 0; i < FREE_CALLS_PER_MONTH; i++) await score(await walletHeaders(account));
    const exhausted = await score(await walletHeaders(account));
    expect(exhausted.status).toBe(402);
    expect(exhausted.headers.get('PAYMENT-REQUIRED')).toBe(anon.headers.get('PAYMENT-REQUIRED'));
  });
});

describe('a signed wallet request', () => {
  it('gets ten free calls, then the 402 names remaining_free 0 and the reset', async () => {
    const account = privateKeyToAccount(generatePrivateKey());
    for (let i = 0; i < FREE_CALLS_PER_MONTH; i++) {
      const res = await score(await walletHeaders(account));
      expect(res.status, `call ${i + 1}`).toBe(200);
      expect(res.headers.get('X-MolTrust-Charged')).toBe('no; reason=free_tier');
      expect(res.headers.get('X-MolTrust-Free-Tier')).toContain(`remaining=${FREE_CALLS_PER_MONTH - 1 - i}`);
    }
    const res = await score(await walletHeaders(account));
    expect(res.status).toBe(402);
    const body = await res.json();
    expect(body.freeTier).toMatchObject({ remaining_free: 0, status: 'exhausted' });
    const now = new Date();
    expect(body.freeTier.reset_at).toBe(new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1)).toISOString());
    expect(body.freeTier.attestation_url).toMatch(/^https:\/\/api\.moltrust\.ch\/skill\/trust-score\//);
  });

  it('a replayed signature is not a second free call', async () => {
    const headers = await walletHeaders();
    expect((await score(headers)).status).toBe(200);
    const again = await score(headers);
    expect(again.status).toBe(402);
    expect((await again.json()).freeTier.status).toBe('replayed');
  });

  it('a signature by another key is refused and says what to sign', async () => {
    const headers = await walletHeaders();
    headers['x-moltrust-wallet'] = privateKeyToAccount(generatePrivateKey()).address;
    const res = await score(headers);
    expect(res.status).toBe(402);
    const body = await res.json();
    expect(body.freeTier.status).toBe('invalid_proof');
    expect(body.freeTier.remaining_free).toBeNull();
    expect(body.freeTier.detail).toContain('moltrust-free/v1');
    expect(rows).toHaveLength(0);
  });

  it('a signature over the public /guard path is accepted too', async () => {
    const res = await score(await walletHeaders(undefined, `/guard/api/agent/score/${TARGET}`));
    expect(res.status).toBe(200);
  });

  it('a handler refusal gives the free call back', async () => {
    handlerStatus = 404;
    const res = await score(await walletHeaders());
    expect(res.status).toBe(404);
    expect(rows).toHaveLength(0);
  });
});

describe('an API key of a registered agent', () => {
  it('counts against the DID and names its attestation', async () => {
    apiKeys = { mt_live_test_key: 'did:moltrust:0123456789abcdef' };
    const ok = await score({ 'X-API-Key': 'mt_live_test_key' });
    expect(ok.status).toBe(200);
    expect(rows[0].identity).toBe('did:moltrust:0123456789abcdef');
    for (let i = 1; i < FREE_CALLS_PER_MONTH; i++) await score({ 'X-API-Key': 'mt_live_test_key' });
    const res = await score({ 'X-API-Key': 'mt_live_test_key' });
    expect(res.status).toBe(402);
    expect((await res.json()).freeTier.attestation_url)
      .toBe('https://api.moltrust.ch/skill/trust-score/did%3Amoltrust%3A0123456789abcdef');
  });

  it('an unknown key is anonymous', async () => {
    const res = await score({ 'X-API-Key': 'mt_live_unknown' });
    expect(res.status).toBe(402);
    expect((await res.json()).freeTier.status).toBe('anonymous');
  });
});

describe('Sybil cap per network and day', () => {
  it(`stops at ${NET_DAILY_CAP} free calls from one /24 across fresh wallets`, async () => {
    let granted = 0;
    for (let i = 0; i < NET_DAILY_CAP + 3; i++) {
      clientIp = `203.0.113.${10 + i}`;
      const res = await score(await walletHeaders());
      if (res.status === 200) granted += 1;
      else expect((await res.json()).freeTier).toMatchObject({ status: 'network_cap', remaining_free: FREE_CALLS_PER_MONTH });
    }
    expect(granted).toBe(NET_DAILY_CAP);
    clientIp = '198.51.100.9';
    expect((await score(await walletHeaders())).status).toBe(200);
  });
});

describe('counter failure is a 402, never a free call', () => {
  it('database down: 402 as before, remaining_free null', async () => {
    dbDown = true;
    const res = await score(await walletHeaders());
    expect(res.status).toBe(402);
    const body = await res.json();
    expect(body.freeTier).toMatchObject({ status: 'unavailable', remaining_free: null });
    expect(body.accepts[0].amount).toBe('10000');
  });

  it('API key lookup down: 402, not free', async () => {
    dbDown = true;
    const res = await score({ 'X-API-Key': 'mt_live_test_key' });
    expect(res.status).toBe(402);
    expect((await res.json()).freeTier.status).toBe('unavailable');
  });

  it('no caller network: 402, not free', async () => {
    clientIp = 'unknown';
    const res = await score(await walletHeaders());
    expect(res.status).toBe(402);
    expect((await res.json()).freeTier.status).toBe('unavailable');
  });
});

describe('what the free tier does not cover', () => {
  it('credential issuance stays priced for a proven wallet', async () => {
    const account = privateKeyToAccount(generatePrivateKey());
    const ts = String(Math.floor(Date.now() / 1000));
    const signature = await account.signMessage({ message: walletBinding('POST', '/vc/skill/issue', account.address, ts) });
    const res = await app.request('/vc/skill/issue', {
      method: 'POST',
      headers: { 'x-moltrust-wallet': account.address, 'x-moltrust-wallet-timestamp': ts, 'x-moltrust-wallet-signature': signature },
    });
    expect(res.status).toBe(402);
    expect((await res.json()).freeTier.status).toBe('not_covered');
    expect(rows).toHaveLength(0);
  });
});
