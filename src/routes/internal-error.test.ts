// A dependency fails with a text that names internals. The caller gets
// {"error":"internal_error","id":...} and nothing of that text; the log line
// carries the same id and the text (ops FIX-ASVS-13, ASVS V16.5.1).
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { Hono } from 'hono';

const LEAK = 'relation "vc_challenges_internal" does not exist';
const URL_WITH_KEY = 'https://rpc.example/v2/kkkkkkkkkkkkkkkk';
const boom = () => { throw new Error(`${LEAK} (URL: ${URL_WITH_KEY})`); };

vi.mock('../services/db.js', () => ({
  query: vi.fn(async () => boom()),
  default: { connect: async () => ({ query: async () => boom(), release: () => undefined }) },
}));
// Some of the routes are for internal callers; who may call is not the question here.
vi.mock('../middleware/auth.js', async (original) => ({
  ...(await original<typeof import('../middleware/auth.js')>()),
  authMiddleware: async (_c: unknown, next: () => Promise<void>) => next(),
}));
vi.mock('../services/wallet-proof.js', () => ({
  verifyPredictionWalletSignature: async () => ({ ok: true }),
}));
vi.mock('../services/challenge.js', async (original) => ({
  ...(await original<typeof import('../services/challenge.js')>()),
  requireHolderBinding: async () => ({ ok: true }),
}));
vi.mock('../services/prediction-db.js', () => ({
  getWallet: async (address: string) => ({
    address, platform: 'polymarket', prediction_score: 10, score_breakdown: {}, total_bets: 1,
    total_volume: 1, net_pnl: 1, created_at: '2026-12-01T00:00:00Z', last_synced: new Date(),
  }),
}));
vi.mock('../services/credential.js', async (original) => ({
  ...(await original<typeof import('../services/credential.js')>()),
  createJWS: async () => boom(),
}));
vi.mock('../services/skill.js', async (original) => ({
  ...(await original<typeof import('../services/skill.js')>()),
  fetchSkillMd: async () => boom(),
}));

const DID = 'did:moltrust:0123456789abcdef';
const WALLET = '0x' + 'ab'.repeat(20);
const REPO = 'https://github.com/example/skill';

const app = new Hono();
app.route('/vc', (await import('./challenge.js')).default);
app.route('/', (await import('./flags.js')).default);
app.route('/', (await import('./wallet.js')).default);
app.route('/', (await import('./salesguard.js')).default);
app.route('/', (await import('./skill.js')).default);
app.route('/', (await import('./harness.js')).default);
app.route('/vc/prediction', (await import('./prediction.js')).vcPredictionRoute);

const CASES: [string, string, unknown?][] = [
  ['GET', '/vc/challenge'],
  ['POST', '/vc/verify-binding', { did: DID, nonce: 'ab'.repeat(32), signature: 'AA' }],
  ['POST', '/api/flags/record', { market_id: '5765055', anomaly_score: 5 }],
  ['POST', '/api/wallet/attest', { wallet: WALLET, did: DID, proof: { nonce: 'ab' } }],
  ['POST', '/salesguard/brand/register', { name: 'Brand', domain: 'brand.example' }],
  ['GET', `/skill/audit?url=${encodeURIComponent(REPO)}`],
  ['POST', '/vc/skill/issue', { authorDID: DID, repositoryUrl: REPO, proof: { nonce: 'ab' } }],
  ['POST', '/vc/prediction/issue', { address: WALLET, did: DID, proof: { nonce: 'ab' } }],
  ['POST', '/internal/harness/run', { systemPrompt: 's', inputs: { a: 'b' } }],
  ['POST', '/internal/harness/generate-case', { inputSchema: [{ key: 'a' }] }],
];

describe('a route whose dependency throws', () => {
  let logged: string[];
  beforeEach(() => {
    logged = [];
    vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => { logged.push(args.join(' ')); });
    // The chains answer /api/wallet/attest, so that its database is what fails.
    // A chain that fails is a 503: docs/invariants/wallet-balance-read.md.
    vi.stubGlobal('fetch', async (url: unknown, init?: RequestInit) => {
      if (!String(url).startsWith('https://1rpc.io/')) return boom();
      const { id } = JSON.parse(String(init?.body));
      return new Response(JSON.stringify({ jsonrpc: '2.0', id, result: `0x${'0'.repeat(64)}` }), { headers: { 'content-type': 'application/json' } });
    });
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it.each(CASES)('%s %s answers with an id and not with the text', async (method, path, body) => {
    const res = await app.request(path, {
      method,
      headers: { 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    expect(res.status).toBe(500);
    const text = await res.text();
    expect(text).not.toContain('vc_challenges_internal');
    expect(text).not.toContain('rpc.example');
    const answer = JSON.parse(text);
    expect(answer).toEqual({ error: 'internal_error', id: expect.stringMatching(/^err_[0-9a-f]{16}$/) });

    const line = logged.find((l) => l.includes(answer.id));
    expect(line).toContain(LEAK);
    expect(line).not.toContain('\n');
    // An RPC provider carries its key in the URL path; the log keeps the host.
    expect(line).toContain('https://rpc.example/');
    expect(line).not.toContain('kkkkkkkk');
  });
});
