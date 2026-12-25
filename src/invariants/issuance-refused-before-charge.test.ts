// Enforces docs/invariants/issuance-refused-before-charge.md: a paid issuance
// request whose body the route refuses is refused before the payment is settled.
//
// The real routes, precheck and x402 middleware run in the order of
// src/index.ts, with real signatures. The signing key, the database, the score,
// the SKILL.md on GitHub, the facilitator and the chain client are stubbed.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { generateKeyPairSync, sign as edSign } from 'node:crypto';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { Hono } from 'hono';
import { privateKeyToAccount } from 'viem/accounts';
import { holderProofText, MOLTRUST_AUDIENCE } from '../lib/holder-proof.js';
import { scanWriteRoutes } from './write-routes.js';

type Body = Record<string, unknown>;

const stub = vi.hoisted(() => {
  process.env.X402_ENABLED = 'true';
  process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
  process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
  return { priv: '', query: null as any, settle: null as any, receipt: null as any };
});
vi.mock('../crypto/kms-signer.js', () => ({ getDecryptedSigningKey: async () => stub.priv }));
vi.mock('../services/db.js', () => ({ query: (...a: unknown[]) => stub.query(...a), default: {} }));
vi.mock('../services/x402-facilitator.js', () => ({ settle: (...a: unknown[]) => stub.settle(...a) }));
vi.mock('viem', async (importOriginal) => ({
  ...(await importOriginal<typeof import('viem')>()),
  createPublicClient: () => ({ getTransactionReceipt: () => stub.receipt() }),
}));
vi.mock('../services/scoring.js', () => ({
  calculateAgentScore: async () => ({
    score: 50, signals: { sybilScore: 0, erc8004Registered: false, moltrustVerified: false },
  }),
}));
vi.mock('../services/skill.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../services/skill.js')>()),
  getVCByHash: async () => null, storeVC: async () => undefined, anchorSkillVC: async () => ({ status: 'stub' }),
}));

const { createX402Middleware } = await import('../middleware/x402.js');
const { X402_PRICES } = await import('../middleware/x402-prices.js');
const { issuanceProofPrecheck } = await import('../middleware/issuance-proof.js');
const { predictionWalletMessage } = await import('../services/wallet-proof.js');
const { setSkillTransport } = await import('../services/skillFetch.js');
const { default: credential } = await import('../routes/credential.js');
const { default: skill } = await import('../routes/skill.js');
const { default: shopping } = await import('../routes/shopping.js');
const { default: travel } = await import('../routes/travel.js');
const { vcPredictionRoute } = await import('../routes/prediction.js');

// --- a signed payment --------------------------------------------------------

const PAY_TO = '0x00000000000000000000000000000000000Ab123';
const SETTLED_TX = '0x' + 'cf'.repeat(32);
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
// Test-only key, holds nothing on any chain.
const payer = privateKeyToAccount(('0x' + '42'.repeat(32)) as `0x${string}`);

const baseUnits = (price: number) => String(Math.round(price * 1_000_000));

/** The PAYMENT-SIGNATURE header for `price` USDC: an EIP-3009 authorization signed by `payer`. */
async function paymentHeader(path: string, price: number): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const value = baseUnits(price);
  const authorization = {
    from: payer.address, to: PAY_TO, value, validAfter: String(now - 60), validBefore: String(now + 600),
    nonce: ('0x' + 'a7'.repeat(32)) as `0x${string}`,
  };
  const signature = await payer.signTypedData({
    domain: { name: 'USD Coin', version: '2', chainId: 8453, verifyingContract: USDC },
    types: {
      TransferWithAuthorization: [
        { name: 'from', type: 'address' }, { name: 'to', type: 'address' },
        { name: 'value', type: 'uint256' }, { name: 'validAfter', type: 'uint256' },
        { name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' },
      ],
    },
    primaryType: 'TransferWithAuthorization',
    message: {
      from: payer.address, to: PAY_TO.toLowerCase() as `0x${string}`, value: BigInt(value),
      validAfter: BigInt(authorization.validAfter), validBefore: BigInt(authorization.validBefore),
      nonce: authorization.nonce,
    },
  });
  return Buffer.from(JSON.stringify({
    x402Version: 2,
    resource: { url: `https://api.moltrust.ch/guard${path}`, mimeType: 'application/json' },
    accepted: {
      scheme: 'exact', network: 'eip155:8453', asset: USDC, amount: value, payTo: PAY_TO,
      maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' },
    },
    payload: { signature, authorization },
  })).toString('base64');
}

/** The receipt of the settled payment, as the chain client returns it. */
function settledReceipt(price: number) {
  const topic = (address: string) => '0x' + '0'.repeat(24) + address.slice(2).toLowerCase();
  return {
    status: 'success',
    blockNumber: 7n,
    logs: [{
      address: USDC,
      topics: [TRANSFER_TOPIC, topic(payer.address), topic(PAY_TO)],
      data: '0x' + BigInt(baseUnits(price)).toString(16).padStart(64, '0'),
    }],
  };
}

// --- the app ------------------------------------------------------------------

function mount(app: Hono): Hono {
  for (const routes of [credential, skill, shopping, travel]) app.route('/', routes);
  app.route('/vc/prediction', vcPredictionRoute);
  app.onError((e, c) => c.json({ error: `internal_error (${e.name})` }, 500));
  return app;
}
const paidApp = new Hono();
paidApp.use('*', issuanceProofPrecheck());
paidApp.use('*', createX402Middleware());
mount(paidApp);
/** The handlers alone: what each route itself says to a body. */
const handlers = mount(new Hono());

const DID = 'did:moltrust:aaaabbbbccccdddd';
const NONCE = 'ab'.repeat(32);
const holder = generateKeyPairSync('ed25519');
const holderHex = (holder.publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(12).toString('hex');
const wallet = privateKeyToAccount(('0x' + '43'.repeat(32)) as `0x${string}`);
const proof = (purpose: string) => ({
  nonce: NONCE,
  signatureB64url: edSign(null, Buffer.from(holderProofText({ purpose, audience: MOLTRUST_AUDIENCE }, DID, NONCE)),
    holder.privateKey).toString('base64url'),
});
const walletSignature = await wallet.signMessage({
  message: predictionWalletMessage('issue', wallet.address, DID, NONCE),
});

/** Per route a body it accepts with every field it reads, and the fields it cannot do without. */
const ROUTES: Record<string, { body: Body; required: string[] }> = {
  '/api/credential/issue': { body: { address: payer.address }, required: ['address'] },
  '/vc/skill/issue': {
    body: {
      authorDID: DID, repositoryUrl: 'https://github.com/example/skill', authorizationEnvelope: {},
      proof: proof('/vc/skill/issue'),
    },
    required: ['authorDID', 'repositoryUrl', 'proof'],
  },
  '/vc/prediction/issue': {
    body: {
      did: DID, address: wallet.address, platform: 'polymarket', authorizationEnvelope: {}, walletSignature,
      proof: proof('/vc/prediction/issue'),
    },
    required: ['did', 'address', 'walletSignature', 'proof'],
  },
  '/vc/buyer-agent/issue': {
    body: {
      agentDID: DID, humanDID: 'did:web:human.example', spendLimit: 300, currency: 'USDC', validDays: 7,
      categories: null, merchants: null, maxTransactionsPerDay: 5, trustLevel: 'basic', authorizationEnvelope: {},
      proof: proof('/vc/buyer-agent/issue'),
    },
    required: ['agentDID', 'humanDID', 'proof'],
  },
  '/vc/travel-agent/issue': {
    body: {
      agentDID: DID, principalDID: 'did:web:principal.example', delegationChain: [], spendLimit: 5000,
      currency: 'USDC', validDays: 30, segments: null, cabinClass: null, travelers: [{ name: 'A' }],
      hotelMaxStarRating: 5, advanceBookingDays: 90, allowedMerchants: null, allowedDestinations: null,
      maxTransactionsPerDay: 10, trustLevel: 'verified', authorizationEnvelope: {},
      proof: proof('/vc/travel-agent/issue'),
    },
    required: ['agentDID', 'principalDID', 'travelers', 'proof'],
  },
};
const PATHS = Object.keys(ROUTES);
/** Without the payer check of /api/credential/issue, which needs a payment to run. */
const HOLDER_PATHS = PATHS.filter((p) => p !== '/api/credential/issue');

const post = (app: Hono, path: string, body: string, headers: Record<string, string> = {}) =>
  app.request(path, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body });
const pay = async (path: string, body: string) => {
  stub.receipt = async () => settledReceipt(X402_PRICES[`POST ${path}`]);
  return post(paidApp, path, body, { 'PAYMENT-SIGNATURE': await paymentHeader(path, X402_PRICES[`POST ${path}`]) });
};
const claimedNonces = () => stub.query.mock.calls.filter(([t]: [string]) => t.includes('INSERT INTO x402_')).length;

async function expectUncharged(res: Response) {
  expect(stub.settle).not.toHaveBeenCalled();
  expect(claimedNonces()).toBe(0);
  expect(res.headers.get('X-MolTrust-Charged')).toMatch(/^no; reason=/);
  const answer = await res.json() as Body;
  expect(answer.charged).toBe(false);
  return answer;
}

beforeAll(async () => {
  const signer = generateKeyPairSync('ed25519');
  stub.priv = Buffer.from(signer.privateKey.export({ type: 'pkcs8', format: 'pem' })).toString('base64');
  (await import('../config.js')).CONFIG.publicKey =
    Buffer.from(signer.publicKey.export({ type: 'spki', format: 'pem' })).toString('base64');
  setSkillTransport({
    resolve: async () => [{ address: '140.82.121.3', family: 4 }],
    send: async () => ({
      status: 200, location: null,
      body: ['---', 'name: s', 'description: Adds two numbers.', 'version: 1.0.0', 'license: MIT',
        `author: ${DID}`, '---', '# S', '', 'Adds two numbers.', ''].join('\n'),
    }),
  });
});

beforeEach(() => {
  vi.stubGlobal('fetch', async () => { throw new Error('no network in this test'); });
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
  stub.settle = vi.fn(async () => ({ ok: true, txHash: SETTLED_TX, payer: payer.address.toLowerCase() }));
  stub.query = vi.fn(async (text: string) => {
    const rows = (r: Body[]) => ({ rows: r, rowCount: r.length });
    if (text.includes('FROM vc_challenges')) {
      return rows([{ id: 1, did: DID, expires_at: new Date(Date.now() + 60_000).toISOString(), used: false }]);
    }
    if (text.includes('public_key_hex FROM agents')) return rows([{ public_key_hex: holderHex }]);
    if (text.includes('FROM prediction_wallets')) {
      return rows([{
        address: wallet.address.toLowerCase(), prediction_score: 61, score_breakdown: {}, total_bets: 1,
        total_volume: 1, net_pnl: 1, last_synced: new Date(),
      }]);
    }
    return { rows: [], rowCount: 1 };
  });
});

describe('invariant: an issuance request with a body the route refuses is not charged', () => {
  it('every priced issuance route is checked', () => {
    expect(Object.keys(X402_PRICES).filter((k) => k.endsWith('/issue')).sort())
      .toEqual(PATHS.map((p) => `POST ${p}`).sort());
  });

  it.each(PATHS)('%s: the complete body is charged once and answered with a credential', async (path) => {
    const res = await pay(path, JSON.stringify(ROUTES[path].body));
    expect(res.status, await res.clone().text()).toBeLessThan(300);
    expect(stub.settle).toHaveBeenCalledTimes(1);
  });

  describe.each(PATHS)('%s', (path) => {
    it.each(ROUTES[path].required)('paid without %s: refused, the facilitator is not called', async (field) => {
      const res = await pay(path, JSON.stringify({ ...ROUTES[path].body, [field]: undefined }));
      await expectUncharged(res);
      expect([400, 401]).toContain(res.status);
    });

    it.each([['no body', ''], ['no JSON', '{'], ['null', 'null'], ['a list', '[]'], ['a number', '1']])(
      'paid with %s: 400, the facilitator is not called', async (_name, body) => {
        const res = await pay(path, body);
        await expectUncharged(res);
        expect(res.status).toBe(400);
      });

    it('unpaid: 402 with the same offer, whatever the body', async () => {
      const offers = await Promise.all(['', '{}', JSON.stringify(ROUTES[path].body)].map(async (body) => {
        const res = await post(paidApp, path, body);
        expect(res.status).toBe(402);
        return res.headers.get('PAYMENT-REQUIRED');
      }));
      expect(offers[0]).toBeTruthy();
      expect(new Set(offers).size).toBe(1);
    });
  });

  it.each<[string, Body, string]>([
    ['/vc/buyer-agent/issue', { validDays: 365 }, 'invalid_field'],
    ['/vc/buyer-agent/issue', { spendLimit: '300' }, 'invalid_field'],
    ['/vc/travel-agent/issue', { travelers: [] }, 'missing_field'],
    ['/vc/travel-agent/issue', { hotelMaxStarRating: 7 }, 'invalid_field'],
    ['/vc/skill/issue', { repositoryUrl: 'https://example.com/a/b' }, 'invalid_url'],
    ['/vc/skill/issue', { repositoryUrl: 'https://github.com/example' }, 'invalid_url'],
    ['/vc/prediction/issue', { platform: 'kalshi' }, 'unsupported_platform'],
    ...HOLDER_PATHS.map((p): [string, Body, string] =>
      [p, { authorizationEnvelope: { mandate: { allowedActions: ['**'] } } }, 'envelope_refused']),
  ])('%s, paid with %j: 400 %s, not charged', async (path, change, error) => {
    const res = await pay(path, JSON.stringify({ ...ROUTES[path].body, ...change }));
    expect((await expectUncharged(res)).error).toBe(error);
    expect(res.status).toBe(400);
  });
});

// The handler alone and the route behind the payment have to agree on every
// body: whatever the handler refuses may not have been charged.
describe('the precheck knows every refusal of the handler', () => {
  const VALUES: unknown[] = [
    undefined, null, '', 'x', 0, -1, 1.5, 100_000, true, {}, [], [null],
    { mandate: { allowedActions: ['**'] } }, { constraints: { duration: { ttl: 90 * 86_400 + 1 } } },
  ];

  describe.each(HOLDER_PATHS)('%s', (path) => {
    it.each(Object.keys(ROUTES[path].body))('%s', async (field) => {
      for (const value of VALUES) {
        const body = JSON.stringify({ ...ROUTES[path].body, [field]: value });
        const own = await post(handlers, path, body);
        stub.settle.mockClear();
        const paid = await pay(path, body);
        const at = `${field} = ${JSON.stringify(value)}: the handler says ${own.status}, the paid route ${paid.status}`;
        expect(paid.status < 300, at).toBe(own.status < 300);
        expect(stub.settle.mock.calls.length, at).toBe(own.status < 300 ? 1 : 0);
      }
    }, 30_000);
  });
});

// A field the handler reads for itself would not be in ROUTES above. So the
// handlers read the request once, through the function the precheck uses.
describe('the handler reads the body only through the shared function', () => {
  const SRC = join(__dirname, '..');
  const scanned = scanWriteRoutes(
    readFileSync(join(SRC, 'index.ts'), 'utf8'),
    (name) => readFileSync(join(SRC, 'routes', `${name}.ts`), 'utf8'),
  );
  /** What is wrong with the handler, or null. */
  const ownCheck = (handler: string): string | null => {
    const reads = handler.match(/c\.req\.\w+/g) ?? [];
    if (reads.join() !== 'c.req.json') return `reads the request itself: ${reads.join(', ')}`;
    if (!/IssueRequest\(await c\.req\.json\(\)/.test(handler)) return 'does not read the body through *IssueRequest()';
    const before = handler.slice(0, handler.indexOf('requireHolderBinding('));
    const refusals = before.match(/c\.json\(/g) ?? [];
    return refusals.length === 1 ? null : `${refusals.length} refusals before the holder proof, one is the shared function's`;
  };

  // routes/prediction.ts has its own checks; the comparison above covers its fields.
  it.each(['/vc/skill/issue', '/vc/buyer-agent/issue', '/vc/travel-agent/issue'])('%s', (path) => {
    expect(ownCheck(scanned.find((r) => r.path === path)!.handler)).toBeNull();
  });

  it('a check of its own is found', () => {
    const good = `app.post('/x', async (c) => {
      const request = xIssueRequest(await c.req.json().catch(() => null));
      if (!request.ok) return c.json(request.problem, 400);
      const pop = await requireHolderBinding(a, proof, '/x'); });`;
    expect(ownCheck(good)).toBeNull();
    expect(ownCheck(good.replace('const pop', "if (!request.value.b) return c.json({ error: 'b' }, 400);\n const pop")))
      .toMatch(/2 refusals/);
    expect(ownCheck(good.replace('const pop', "const b = await c.req.json();\n const pop"))).toMatch(/reads the request itself/);
  });
});
