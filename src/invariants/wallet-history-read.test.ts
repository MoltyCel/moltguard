// Enforces docs/invariants/wallet-history-read.md: a wallet is rated only when it
// was read. A read that fails is a 503 without a charge, and it is not remembered.
//
// The real service from src/index.ts with real payments. Stubbed are the network
// (the Base node, moltrust-api, the facilitator), the database and the signing key.
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { generatePrivateKey, privateKeyToAccount, type PrivateKeyAccount } from 'viem/accounts';
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';

const PAY_TO = '0x00000000000000000000000000000000000Ab123';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const REGISTRY = '0x8004A169FB4a3325136EB29fA0ceB6D2e539a432';
const TRANSFER = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const RPC = 'https://rpc.test.example';
const HISTORY = 'http://127.0.0.1:8000/internal/base/';
const NOW = Math.floor(Date.now() / 1000);
const DAY = 86_400;

const ed25519 = generateKeyPairSync('ed25519');
const pem = (k: { export(o: object): string | Buffer }, type: string) =>
  Buffer.from(k.export({ type, format: 'pem' })).toString('base64');
Object.assign(process.env, {
  X402_ENABLED: 'true', BASE_ADDR: PAY_TO, BASE_RPC_URL: RPC, ERC8004_REGISTRY: REGISTRY,
  MOLTRUST_JWKS_PATH: '/nonexistent/jwks.json', RATE_LIMIT_MAX_FREE: '100000',
  JWT_SECRET: 'test-secret-value-32-bytes-or-more', HARNESS_PASSWORD_HASH: 'unused-here',
  MOLTGUARD_PUBLIC_KEY: pem(ed25519.publicKey, 'spki'),
});

const server = vi.hoisted(() => ({ fetch: null as null | ((r: Request) => Response | Promise<Response>) }));
vi.mock('@hono/node-server', () => ({ serve: (o: { fetch: typeof server.fetch }) => { server.fetch = o.fetch; return {}; } }));
const signing = vi.hoisted(() => ({ key: '' }));
vi.mock('../crypto/kms-signer.js', () => ({ getDecryptedSigningKey: async () => signing.key }));
signing.key = pem(ed25519.privateKey, 'pkcs8');

/** What the payment tables hold. */
const held = { nonces: new Set<string>(), hashes: new Set<string>() };
const query = async (text: string, params: any[] = []) => {
  const add = (set: Set<string>) => {
    const fresh = !set.has(params[0]);
    set.add(params[0]);
    return { rows: [], rowCount: fresh ? 1 : 0 };
  };
  if (text.includes('INSERT INTO x402_authorizations')) return add(held.nonces);
  if (text.includes('INSERT INTO x402_receipts')) return text.includes('DO UPDATE') ? { rows: [], rowCount: 1 } : add(held.hashes);
  if (text.includes('DELETE FROM x402_authorizations')) held.nonces.delete(params[0]);
  if (text.includes('DELETE FROM x402_receipts')) held.hashes.delete(params[0]);
  return { rows: [], rowCount: 1 };
};
vi.mock('../services/db.js', () => ({ query: (t: string, p?: any[]) => query(t, p), default: { query } }));
const settle = vi.fn();
vi.mock('../services/x402-facilitator.js', () => ({ settle: (...a: unknown[]) => settle(...a) }));

// --- the wallets --------------------------------------------------------------
type Tx = { hash: string; from: string; to: string | null; value: string; timestamp: number };
/** `txs` newest first, as the source has them. */
type Wallet = { txs: Tx[]; nonce: number; code: string; usdc: bigint; tokens: string[]; registered: bigint };
const wallets = new Map<string, Wallet>();
const newAddress = () => `0x${randomBytes(20).toString('hex')}`;
const hash = () => `0x${randomBytes(32).toString('hex')}`;
const FUNDER = newAddress();

/** `sent` transactions to as many addresses, one a day, after one payment from FUNDER. */
function active(address: string, sent: number, more: Partial<Wallet> = {}): string {
  const at = (daysAgo: number) => NOW - daysAgo * DAY - 60;
  const txs = Array.from({ length: sent }, (_, i): Tx => ({
    hash: hash(), from: address.toLowerCase(), to: newAddress(), value: '0', timestamp: at(i),
  }));
  txs.push({ hash: hash(), from: FUNDER, to: address.toLowerCase(), value: '1000000000000000000', timestamp: at(sent) });
  wallets.set(address.toLowerCase(), { txs, nonce: sent, code: '0x', usdc: 500_000_000n, tokens: [], registered: 0n, ...more });
  return address;
}
const unused = (): string => active(newAddress(), 0, { txs: [], usdc: 0n });

// --- the network ----------------------------------------------------------------
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
type Service = (request: URL, init?: RequestInit) => Response;
const BROWSER_CHECK = () => new Response('<html>Just a moment...</html>', { status: 403 });

const history: Service = (url) => {
  const [kind, address] = url.pathname.split('/').slice(-2);
  const w = wallets.get(address.toLowerCase());
  if (kind === 'tokens') {
    expect(url.searchParams.get('contract')).toBe(REGISTRY);
    return json({ complete: true, token_ids: w?.tokens ?? [] });
  }
  const limit = Number(url.searchParams.get('limit'));
  const all = w?.txs ?? [];
  const sorted = url.searchParams.get('order') === 'asc' ? [...all].reverse() : all;
  return json({ complete: all.length <= limit, transactions: sorted.slice(0, limit) });
};

const quantity = (n: number | bigint) => `0x${BigInt(n).toString(16)}`;
const word = (n: bigint) => `0x${n.toString(16).padStart(64, '0')}`;
const pad = (a: string) => `0x${'0'.repeat(24)}${a.slice(2).toLowerCase()}`;
/** The transfer every payment of a test comes down to. */
let paid = { tx: '', from: '', value: 0n };
function answer(method: string, params: any[]): unknown {
  const wallet = (a: string) => wallets.get(a.toLowerCase());
  switch (method) {
    case 'eth_chainId': return '0x2105';
    case 'eth_blockNumber': return quantity(70_000_000);
    case 'eth_getBalance': return '0x0';
    case 'eth_getTransactionCount': return quantity(wallet(params[0])?.nonce ?? 0);
    case 'eth_getCode': return wallet(params[0])?.code ?? '0x';
    case 'eth_getBlockByNumber': return { number: params[0], timestamp: quantity(NOW), transactions: [] };
    case 'eth_getTransactionReceipt': return {
      transactionHash: paid.tx, status: '0x1', blockNumber: quantity(70_000_000), blockHash: hash(), transactionIndex: '0x0',
      from: paid.from, to: USDC, cumulativeGasUsed: '0x1', gasUsed: '0x1', effectiveGasPrice: '0x1', type: '0x2',
      logsBloom: `0x${'0'.repeat(512)}`, contractAddress: null,
      logs: [{
        address: USDC, topics: [TRANSFER, pad(paid.from), pad(PAY_TO)], data: word(paid.value), logIndex: '0x0',
        blockNumber: quantity(70_000_000), blockHash: hash(), transactionHash: paid.tx, transactionIndex: '0x0', removed: false,
      }],
    };
    case 'eth_call': {
      const [{ to, data }] = params;
      const owner = wallet(`0x${data.slice(34, 74)}`);
      if (!data.startsWith('0x70a08231')) throw Object.assign(new Error('execution reverted'), { code: 3 });
      return word((to.toLowerCase() === USDC.toLowerCase() ? owner?.usdc : owner?.registered) ?? 0n);
    }
    default: throw new Error(`not stubbed: ${method}`);
  }
}
const node: Service = (_url, init) => {
  const { id, method, params } = JSON.parse(String(init?.body));
  try {
    return json({ jsonrpc: '2.0', id, result: answer(method, params) });
  } catch (err: any) {
    return json({ jsonrpc: '2.0', id, error: { code: err.code ?? -32000, message: err.message } });
  }
};

const services = { history, node };
vi.stubGlobal('fetch', async (input: string | URL, init?: RequestInit) => {
  const url = new URL(input);
  if (url.href.startsWith(HISTORY)) return services.history(url, init);
  if (url.href.startsWith(RPC)) return services.node(url, init);
  // What the service asked until 2026-12-25, as it answers.
  if (url.host === 'base.blockscout.com') return BROWSER_CHECK();
  if (url.pathname.startsWith('/resolve/erc8004/')) return json({ moltrust_did: null });
  throw new Error(`unexpected request: ${url}`);
});
for (const m of ['log', 'error', 'warn'] as const) vi.spyOn(console, m).mockImplementation(() => {});
afterAll(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

await import('../index.js');
const send = async (path: string, init: RequestInit = {}) => {
  const res = await server.fetch!(new Request(`http://localhost${path}`, init));
  return { status: res.status, charged: res.headers.get('X-MolTrust-Charged'), body: (await res.json()) as any };
};

// --- the buyer --------------------------------------------------------------------
const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64');
async function authorization(buyer: PrivateKeyAccount, usdc: number): Promise<string> {
  const value = BigInt(Math.round(usdc * 1e6));
  const nonce = hash() as `0x${string}`;
  const [validAfter, validBefore] = [BigInt(NOW - 60), BigInt(NOW + 3600)];
  paid = { tx: hash(), from: buyer.address, value };
  const signature = await buyer.signTypedData({
    domain: { name: 'USD Coin', version: '2', chainId: 8453, verifyingContract: USDC },
    types: {
      TransferWithAuthorization: [
        { name: 'from', type: 'address' }, { name: 'to', type: 'address' }, { name: 'value', type: 'uint256' },
        { name: 'validAfter', type: 'uint256' }, { name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' },
      ],
    },
    primaryType: 'TransferWithAuthorization',
    message: { from: buyer.address, to: PAY_TO.toLowerCase() as `0x${string}`, value, validAfter, validBefore, nonce },
  });
  return b64({
    x402Version: 2, accepted: { scheme: 'exact', network: 'eip155:8453', asset: USDC },
    payload: {
      signature,
      authorization: {
        from: buyer.address, to: PAY_TO, value: String(value), validAfter: String(validAfter), validBefore: String(validBefore), nonce,
      },
    },
  });
}

/** Every priced route that rates a wallet. The credential goes to the wallet that pays. */
const PAID: Record<string, number> = {
  'GET /api/agent/score': 0.01, 'GET /api/agent/detail': 0.01, 'GET /api/sybil/scan': 0.02, 'POST /api/credential/issue': 0.02,
};
const buy = (route: string, address: string, payment: string) => {
  const [method, path] = route.split(' ');
  const headers = { 'PAYMENT-SIGNATURE': payment, 'content-type': 'application/json' };
  return method === 'GET'
    ? send(`${path}/${address}`, { headers })
    : send(path, { method, headers, body: JSON.stringify({ address }) });
};

const refused = { error: 'wallet_data_unavailable', message: expect.stringMatching(/ Reference: err_[0-9a-f]{16}$/) };
/** No score, no finding: what a failed read must not contain, wherever it stands. */
const RATED = /"(score|sybilScore|trustScore|recommendation|breakdown|jws)"/;

const down: Record<string, () => void> = {
  'the history: no connection': () => { services.history = () => { throw new TypeError('fetch failed'); }; },
  'the history: 503': () => { services.history = () => json({ error: 'history_unavailable', reason: 'HTTP 403' }, 503); },
  'the history: a browser check': () => { services.history = BROWSER_CHECK; },
  'the history: 200 without the list': () => { services.history = () => json({ complete: true }); },
  'the node: no connection': () => { services.node = () => { throw new TypeError('fetch failed'); }; },
  'the node: rate limit': () => { services.node = () => new Response('', { status: 429 }); },
};

beforeEach(() => {
  Object.assign(services, { history, node });
  held.nonces.clear();
  held.hashes.clear();
  settle.mockReset().mockImplementation(async () => ({ ok: true, txHash: paid.tx, payer: paid.from.toLowerCase() }));
});

describe('invariant: a wallet is rated only when it was read', () => {
  const cases = Object.keys(down).flatMap((outage) => Object.keys(PAID).map((route) => ({ outage, route })));
  it.each(cases)('$outage, $route: 503, nothing charged, and the same payment buys the answer later', async ({ outage, route }) => {
    const buyer = privateKeyToAccount(generatePrivateKey());
    const address = active(route.startsWith('POST') ? buyer.address : newAddress(), 30);
    const payment = await authorization(buyer, PAID[route]);

    down[outage]();
    const failed = await buy(route, address, payment);
    expect({ status: failed.status, body: failed.body }).toMatchObject({ status: 503, body: refused });
    expect(JSON.stringify(failed.body)).not.toMatch(RATED);
    expect(failed.charged).toMatch(/^no; reason=/);
    expect(settle).not.toHaveBeenCalled();
    expect([...held.nonces]).toEqual([]);

    Object.assign(services, { history, node });
    const answered = await buy(route, address, payment);
    expect(answered.status).toBe(200);
    expect(JSON.stringify(answered.body)).toMatch(RATED);
    expect(settle).toHaveBeenCalledTimes(1);
  }, 30_000);

  it.each(Object.keys(down))('%s, the free score: 503, and the next call is answered', async (outage) => {
    const address = active(newAddress(), 30);
    down[outage]();
    const failed = await send(`/api/agent/score-free/${address}`);
    expect(failed).toMatchObject({ status: 503, body: refused });
    Object.assign(services, { history, node });
    const answered = await send(`/api/agent/score-free/${address}`);
    expect(answered.status).toBe(200);
    expect(answered.body.score).toBeGreaterThan(0);
  }, 30_000);

  it('a direct transfer is not used up by a failed read', async () => {
    const buyer = privateKeyToAccount(generatePrivateKey());
    paid = { tx: hash(), from: buyer.address, value: 20_000n };
    const transfer = b64({ txHash: paid.tx, network: 8453 });
    const address = active(newAddress(), 30);
    down['the history: 503']();
    expect((await buy('GET /api/sybil/scan', address, transfer)).status).toBe(503);
    expect([...held.hashes]).toEqual([]);
    services.history = history;
    expect((await buy('GET /api/sybil/scan', address, transfer)).status).toBe(200);
  });

  it('a transfer from another wallet still buys nobody a credential, and stays usable for its sender', async () => {
    const [sender, other] = [active(newAddress(), 30), active(newAddress(), 30)];
    paid = { tx: hash(), from: sender, value: 20_000n };
    const transfer = b64({ txHash: paid.tx, network: 8453 });
    const issue = 'POST /api/credential/issue';
    expect(await buy(issue, other, transfer)).toMatchObject({ status: 402, body: { paymentError: 'payer_mismatch' } });
    expect([...held.hashes]).toEqual([]);
    expect((await buy(issue, sender, transfer)).status).toBe(200);
  });

  it('a made-up payment does not cause a read', async () => {
    const asked = vi.fn(history);
    services.history = asked;
    const real = await authorization(privateKeyToAccount(generatePrivateKey()), 0.02);
    const forged = JSON.parse(Buffer.from(real, 'base64').toString());
    forged.payload.authorization.from = newAddress();
    for (const header of [b64(forged), 'nonsense']) {
      expect((await buy('GET /api/sybil/scan', active(newAddress(), 3), header)).status).toBe(402);
    }
    expect(asked).not.toHaveBeenCalled();
  });

  it.each(Object.keys(PAID))('%s: what was read before the settlement is the answer, an outage after it costs nobody', async (route) => {
    const buyer = privateKeyToAccount(generatePrivateKey());
    const address = active(route.startsWith('POST') ? buyer.address : newAddress(), 30);
    const payment = await authorization(buyer, PAID[route]);
    settle.mockImplementation(async () => {
      services.history = () => { throw new TypeError('fetch failed'); };
      return { ok: true, txHash: paid.tx, payer: paid.from.toLowerCase() };
    });
    expect((await buy(route, address, payment)).status).toBe(200);
  });
});

describe('what counts as read', () => {
  const free = (address: string) => send(`/api/agent/score-free/${address}`);
  const scan = async (address: string) =>
    buy('GET /api/sybil/scan', address, await authorization(privateKeyToAccount(generatePrivateKey()), 0.02));

  it('a wallet that was never used is an answer: score 0, zero_transactions', async () => {
    const address = unused();
    expect((await free(address)).body.score).toBe(0);
    const { status, body } = await scan(address);
    expect(status).toBe(200);
    expect(body.indicators.patternMatch).toContain('zero_transactions');
  });

  it('an address in a spelling with a wrong checksum is read like any other', async () => {
    const address = `0x${'aBcD'.repeat(10)}`;
    active(address, 90, { registered: 1n, tokens: ['7'] });
    const { status, body } = await buy('GET /api/agent/detail', address,
      await authorization(privateKeyToAccount(generatePrivateKey()), 0.01));
    expect(status).toBe(200);
    expect(body).toMatchObject({ wallet: address, usdcBalance: '500.00', walletData: { txCount: 91 }, erc8004: { agentId: '7' } });
  });

  it('an index without the transactions the chain has counted is a failed read', async () => {
    const address = active(newAddress(), 70);
    wallets.get(address)!.txs = [];
    expect(await free(address)).toMatchObject({ status: 503, body: refused });
  });

  it.each([['a contract', '0x6001'], ['an account that delegates to one', `0xef0100${'5a'.repeat(20)}`]])(
    '%s may have a nonce and no transaction of its own', async (_name, code) => {
      const address = unused();
      Object.assign(wallets.get(address)!, { nonce: 1, code });
      expect((await free(address)).status).toBe(200);
    });

  it('the transactions of the wallet and of its funder make the finding', async () => {
    const address = active(newAddress(), 40);
    active(FUNDER, 0, {
      txs: Array.from({ length: 12 }, () => ({ hash: hash(), from: FUNDER, to: newAddress(), value: '5', timestamp: NOW })),
    });
    const { body } = await scan(address);
    expect(body.indicators).toMatchObject({ txCount: 41, uniqueCounterparties: 41, walletAgeDays: 40, patternMatch: ['funder_mass_distribution'] });
    expect(body.cluster).toMatchObject({ detected: true, fundingSource: FUNDER, fundingAmountEth: '1.000000', siblingWallets: 12 });
  });

  it('a funder nobody can read is a failed read', async () => {
    const address = active(newAddress(), 40);
    const funder = newAddress();
    wallets.get(address)!.txs.at(-1)!.from = funder;
    services.history = (url, init) => (url.pathname.endsWith(funder) ? json({}, 503) : history(url, init));
    expect(await scan(address)).toMatchObject({ status: 503, body: refused, charged: 'no; reason=wallet_data_unavailable' });
  });

  it('past the counted transactions the nonce counts, and the age still comes from the first one', async () => {
    const address = active(newAddress(), 1500);
    const { body } = await scan(address);
    expect(body.indicators).toMatchObject({ txCount: 1500, walletAgeDays: 1500 });
  });

  it('a registered agent is rated with its id, and not without a look', async () => {
    const registered = { registered: 1n, tokens: ['21023'] };
    const buyDetail = async (address: string) =>
      buy('GET /api/agent/detail', address, await authorization(privateKeyToAccount(generatePrivateKey()), 0.01));
    expect((await buyDetail(active(newAddress(), 30, registered))).body.erc8004).toMatchObject({ registered: true, agentId: '21023' });
    services.history = (url, init) => (url.pathname.includes('/tokens/') ? json({}, 503) : history(url, init));
    expect(await buyDetail(active(newAddress(), 30, registered))).toMatchObject({ status: 503, body: refused });
  });
});

describe('the rule in the code', () => {
  const files = (readdirSync(join(import.meta.dirname, '..'), { recursive: true }) as string[])
    .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
    .map((f) => [f, readFileSync(join(import.meta.dirname, '..', f), 'utf8')] as const);

  it('nobody asks Blockscout or Basescan any more', () => {
    expect(files.filter(([, t]) => /['"`]https?:\/\/[^'"`]*(blockscout|basescan)[^'"`]*\/api/i.test(t)).map(([f]) => f)).toEqual([]);
  });

  it('every priced route with a wallet reads it before it settles, or settles after its answer', async () => {
    const { X402_PRICES, ADDRESS_PARAM_ROUTES } = await import('../middleware/x402-prices.js');
    const { SETTLE_AFTER_ANSWER } = await import('../services/x402-receipt.js');
    // Named by a variable, so that this file also compiles where the module is missing.
    const reads: string = '../middleware/wallet-before-settle.js';
    const { WALLET_READS } = await import(/* @vite-ignore */ reads);
    expect(Object.keys(PAID).sort()).toEqual([...ADDRESS_PARAM_ROUTES, 'POST /api/credential/issue'].sort());
    for (const [route, price] of Object.entries(PAID)) {
      expect(X402_PRICES[route], route).toBe(price);
      expect(SETTLE_AFTER_ANSWER.has(route) || route in WALLET_READS, route).toBe(true);
    }
  });

  it('a purchase is not approved on a score nobody could read', async () => {
    const { verifyShoppingTransaction } = await import('../services/shopping.js');
    const { verifyTravelTransaction } = await import('../services/travel.js');
    down['the history: 503']();
    const agentDID = `did:pkh:eip155:8453:${active(newAddress(), 30)}`;
    const authorizationOf = { validFrom: '2026-01-01T00:00:00Z', validUntil: '2099-01-01T00:00:00Z', spendLimit: 100, currency: 'USDC' };
    const request = (type: string): any => ({
      agentDID, merchant: 'shop.example', amount: 1, currency: 'USDC', segment: 'hotel',
      vc: { type: [type], credentialSubject: { authorization: authorizationOf } },
    });
    await expect(verifyShoppingTransaction(request('BuyerAgentCredential'))).rejects.toThrow('not readable');
    await expect(verifyTravelTransaction(request('TravelAgentCredential'))).rejects.toThrow('not readable');
  });

  it('the OpenAPI document names the 503 on every route that rates a wallet', async () => {
    const { body: doc } = await send('/openapi.json');
    for (const route of [...Object.keys(PAID), 'GET /api/agent/score-free']) {
      const [method, path] = route.split(' ');
      const operation = (doc.paths[path] ?? doc.paths[`${path}/{address}`])[method.toLowerCase()];
      expect(operation.responses['503']?.description, route).toContain('wallet_data_unavailable');
    }
  });
});
