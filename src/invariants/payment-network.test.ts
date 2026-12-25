// Invariant (docs/invariants/payment-network.md): offer, check, settlement and
// receipt name the same network and the same USDC contract, on Base and on
// Base Sepolia, and both come from src/network.ts.
//
// The offer had mainnet constants of its own while the check read CONFIG
// (ops X402-CONF-FIX-1213). A payer here signs what the 402 offers, with a
// real key, and the real middleware and verifier have to accept it. Database,
// facilitator and chain client are stubbed. The expected values are written
// out below, not imported, so a wrong entry in network.ts fails here.
import { describe, it, expect, beforeEach, afterAll, vi } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import { Hono } from 'hono';
import { privateKeyToAccount } from 'viem/accounts';

const WALLET = '0x00000000000000000000000000000000000Ab123';
const TARGET = '0x1111111111111111111111111111111111111111';
const TX = '0x' + 'ee'.repeat(32);
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
// Test-only key, holds nothing on any chain.
const payer = privateKeyToAccount(('0x' + '42'.repeat(32)) as `0x${string}`);

type Terms = { chainId: number; network: string; asset: string; name: string };
const MAINNET: Terms = {
  chainId: 8453, network: 'eip155:8453', asset: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', name: 'USD Coin',
};
const SEPOLIA: Terms = {
  chainId: 84532, network: 'eip155:84532', asset: '0x036CbD53842c5426634e7929541eC2318f3dCF7e', name: 'USDC',
};

const settle = vi.fn();
const getTransactionReceipt = vi.fn();
vi.mock('../services/db.js', () => ({
  query: async (text: string) => ({ rows: [], rowCount: /^\s*(INSERT|UPDATE)/.test(text) ? 1 : 0 }),
  default: {},
}));
vi.mock('../services/x402-facilitator.js', () => ({ settle: (...args: unknown[]) => settle(...args) }));
vi.mock('viem', async (importOriginal) => {
  const actual = await importOriginal<typeof import('viem')>();
  return { ...actual, createPublicClient: () => ({ getTransactionReceipt }) };
});

const ENV = ['X402_ENABLED', 'BASE_ADDR', 'MOLTRUST_JWKS_PATH', 'MOLTGUARD_NETWORK', 'MOLTRUST_SECRETS_FILE'];
const saved = Object.fromEntries(ENV.map((k) => [k, process.env[k]]));
afterAll(() => {
  for (const [k, v] of Object.entries(saved)) {
    if (v === undefined) delete process.env[k]; else process.env[k] = v;
  }
});

/** The service as it starts with this MOLTGUARD_NETWORK (undefined: unset). */
async function start(network: string | undefined) {
  vi.resetModules();
  process.env.X402_ENABLED = 'true';
  process.env.BASE_ADDR = WALLET;
  process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
  if (network === undefined) delete process.env.MOLTGUARD_NETWORK; else process.env.MOLTGUARD_NETWORK = network;
  const { createX402Middleware } = await import('../middleware/x402.js');
  const { default: health } = await import('../routes/health.js');
  const { CONFIG } = await import('../config.js');
  const app = new Hono();
  app.use('*', createX402Middleware());
  app.route('/', health);
  app.get('/api/agent/score/:address', (c) => c.json({
    wallet: TARGET, score: 37, breakdown: { walletAge: 15 },
    _meta: { service: 'moltguard', version: '1.1.0', chain: 'base-23456700', timestamp: '2026-12-01T12:00:00.000Z' },
  }));
  app.get('/api/agent/detail/:address', (c) => c.json({ detail: true }));
  return { app, CONFIG };
}

const decode = (v: string | null) => JSON.parse(Buffer.from(v ?? '', 'base64').toString('utf-8'));
const pad = (a: string) => '0x' + '0'.repeat(24) + a.slice(2).toLowerCase();

/** Signs an offer as a client does: every field of the domain from the offer. */
async function pay(offer: any, nonceByte: string): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const message = {
    from: payer.address, to: offer.payTo, value: offer.amount,
    validAfter: String(now - 60), validBefore: String(now + 600),
    nonce: ('0x' + nonceByte.repeat(32)) as `0x${string}`,
  };
  const signature = await payer.signTypedData({
    domain: {
      name: offer.extra.name, version: offer.extra.version,
      chainId: Number(offer.network.split(':')[1]), verifyingContract: offer.asset,
    },
    types: {
      TransferWithAuthorization: [
        { name: 'from', type: 'address' }, { name: 'to', type: 'address' },
        { name: 'value', type: 'uint256' }, { name: 'validAfter', type: 'uint256' },
        { name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' },
      ],
    },
    primaryType: 'TransferWithAuthorization',
    message: {
      ...message, to: offer.payTo.toLowerCase(), value: BigInt(message.value),
      validAfter: BigInt(message.validAfter), validBefore: BigInt(message.validBefore),
    },
  });
  return Buffer.from(JSON.stringify({
    x402Version: 2, accepted: offer, payload: { signature, authorization: message },
  })).toString('base64');
}

/** The chain shows a transfer of this token to the wallet. */
function onChain(token: string) {
  getTransactionReceipt.mockResolvedValue({
    status: 'success',
    blockNumber: 23_456_789n,
    logs: [{
      address: token,
      topics: [TRANSFER_TOPIC, pad(payer.address), pad(WALLET)],
      data: '0x' + (10_000n).toString(16).padStart(64, '0'),
    }],
  });
}

beforeEach(() => {
  settle.mockReset();
  getTransactionReceipt.mockReset();
  settle.mockResolvedValue({ ok: true, txHash: TX, payer: payer.address.toLowerCase() });
});

describe.each([
  ['unset', undefined, MAINNET, SEPOLIA],
  ['eip155:8453', 'eip155:8453', MAINNET, SEPOLIA],
  ['eip155:84532', 'eip155:84532', SEPOLIA, MAINNET],
])('MOLTGUARD_NETWORK %s', (_label, value, own, other) => {
  it('the 402 offers this network, its USDC contract and its signing domain', async () => {
    const { app, CONFIG } = await start(value);
    const res = await app.request(`/api/agent/score/${TARGET}`);
    expect(res.status).toBe(402);
    expect(decode(res.headers.get('PAYMENT-REQUIRED')).accepts).toEqual([
      expect.objectContaining({
        scheme: 'exact', network: own.network, asset: own.asset, payTo: WALLET,
        extra: { name: own.name, version: '2' },
      }),
    ]);
    expect(CONFIG).toMatchObject({ network: own.network, chainId: own.chainId });
  });

  // score settles after the answer and checks the signature here; detail
  // settles first and leaves the signature to the facilitator.
  it.each([['score', 'a1'], ['detail', 'a2']])('a payment signed from the offer pays for %s', async (route, nonce) => {
    const { app } = await start(value);
    onChain(own.asset);
    const path = `/api/agent/${route}/${TARGET}`;
    const offer = decode((await app.request(path)).headers.get('PAYMENT-REQUIRED')).accepts[0];
    const res = await app.request(path, { headers: { 'PAYMENT-SIGNATURE': await pay(offer, nonce) } });
    expect(res.status).toBe(200);
    expect(settle).toHaveBeenCalledTimes(1);
    expect(settle.mock.calls[0][1]).toEqual(offer);
    expect(decode(res.headers.get('PAYMENT-RESPONSE'))).toMatchObject({ transaction: TX, network: own.network });
    if (route === 'score') expect((await res.json()).receipt.settlement.network).toBe(own.network);
  });

  it('a payment on the other network is refused before settlement', async () => {
    const { app } = await start(value);
    const path = `/api/agent/score/${TARGET}`;
    const offer = decode((await app.request(path)).headers.get('PAYMENT-REQUIRED')).accepts[0];
    const foreign = {
      ...offer, network: other.network, asset: other.asset, extra: { name: other.name, version: '2' },
    };
    const res = await app.request(path, { headers: { 'PAYMENT-SIGNATURE': await pay(foreign, 'a3') } });
    expect(res.status).toBe(402);
    expect((await res.json()).paymentError).toBe('wrong_network');
    expect(settle).not.toHaveBeenCalled();
  });

  // x402-conformance R11b: recipient, asset and network must match the offer.
  it.each([['score', 'b1'], ['detail', 'b2']])('a payment naming another token is refused before settlement: %s', async (route, nonce) => {
    const { app } = await start(value);
    const path = `/api/agent/${route}/${TARGET}`;
    const offer = decode((await app.request(path)).headers.get('PAYMENT-REQUIRED')).accepts[0];
    const altered = { ...offer, asset: other.asset };
    const res = await app.request(path, { headers: { 'PAYMENT-SIGNATURE': await pay(altered, nonce) } });
    expect(res.status).toBe(402);
    expect((await res.json()).paymentError).toBe('wrong_asset');
    expect(settle).not.toHaveBeenCalled();
  });

  it('the token of the offer is accepted in lower case', async () => {
    const { app } = await start(value);
    onChain(own.asset);
    const path = `/api/agent/score/${TARGET}`;
    const offer = decode((await app.request(path)).headers.get('PAYMENT-REQUIRED')).accepts[0];
    const lower = { ...offer, asset: offer.asset.toLowerCase() };
    const res = await app.request(path, { headers: { 'PAYMENT-SIGNATURE': await pay(lower, 'b3') } });
    expect(res.status).toBe(200);
  });

  it('a transfer of the other contract does not count, whatever the facilitator says', async () => {
    const { app } = await start(value);
    onChain(other.asset);
    const path = `/api/agent/detail/${TARGET}`;
    const offer = decode((await app.request(path)).headers.get('PAYMENT-REQUIRED')).accepts[0];
    const res = await app.request(path, { headers: { 'PAYMENT-SIGNATURE': await pay(offer, 'a4') } });
    expect(res.status).toBe(402);
    expect((await res.json()).paymentError).toBe('insufficient_payment');
  });

  it('a direct transfer names this chain', async () => {
    const { app } = await start(value);
    onChain(own.asset);
    const send = (network: number) => app.request(`/api/agent/detail/${TARGET}`, {
      headers: { 'PAYMENT-SIGNATURE': Buffer.from(JSON.stringify({ txHash: TX, network })).toString('base64') },
    });
    const refused = await send(other.chainId);
    expect(refused.status).toBe(402);
    expect((await refused.json()).paymentError).toBe('wrong_network');
    expect((await send(own.chainId)).status).not.toBe(500);
  });

  it('/api/info states the same chain and contract', async () => {
    const { app } = await start(value);
    const info = await (await app.request('/api/info')).json();
    expect(info.network).toBe(own.network);
    expect(info.payment).toMatchObject({ chain_id: own.chainId, token_contract: own.asset });
  });
});

describe('choosing the network', () => {
  it('an unknown network stops the start', async () => {
    for (const bad of ['base', '84532', 'eip155:1', 'eip155:8453,eip155:84532']) {
      await expect(start(bad)).rejects.toThrow(/payment network/i);
    }
  });

  it('a missing BASE_ADDR leaves the chain on mainnet', async () => {
    vi.resetModules();
    delete process.env.BASE_ADDR;
    delete process.env.MOLTGUARD_NETWORK;
    process.env.MOLTRUST_SECRETS_FILE = '/nonexistent/secrets';
    const { CONFIG } = await import('../config.js');
    expect(CONFIG).toMatchObject({ network: 'eip155:8453', chainId: 8453, isTestnet: false });
  });
});

// --- one source --------------------------------------------------------------

const SRC = join(__dirname, '..');

/** Files that may name a chain id or a USDC contract, each with its reason. */
const ALLOWED: Record<string, string> = {
  'network.ts': 'the source',
  'openapi/spec.ts': 'the published document describes production, which is Base mainnet',
  'services/credential.ts': 'did:pkh of the subject wallet, not the payment network',
};

/** Code lines (comments left out) that name a payment chain or a USDC contract. */
function constants(source: string): string[] {
  return source.split('\n').filter((line) => {
    if (/^\s*(\/\/|\*|\/\*)/.test(line)) return false;
    return /\b(8453|84532|8_453|84_532)\b|0x833589fcd6edb6e08f4c7c32d4f71b54bda02913|0x036cbd53842c5426634e7929541ec2318f3dcf7e/i
      .test(line);
  });
}

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name);
    if (e.isDirectory()) return sources(path);
    return e.name.endsWith('.ts') && !e.name.endsWith('.test.ts') ? [path] : [];
  });
}

describe('chain id and USDC contract stand in network.ts only', () => {
  it('no other file names them', () => {
    const found = sources(SRC)
      .map((path) => [relative(SRC, path), constants(readFileSync(path, 'utf8'))] as const)
      .filter(([file, lines]) => lines.length > 0 && !(file in ALLOWED));
    expect(found).toEqual([]);
  });

  it('every exception is still needed', () => {
    for (const file of Object.keys(ALLOWED)) {
      expect([file, constants(readFileSync(join(SRC, file), 'utf8')).length > 0]).toEqual([file, true]);
    }
  });

  it('the scan sees a constant in each spelling, and leaves comments alone', () => {
    for (const line of [
      'const BASE_CHAIN_ID = 8453;', 'network: `eip155:84532`,', "x('0x833589FCD6EDB6E08F4C7C32D4F71B54BDA02913')",
      'const id = 8_453;',
    ]) expect(constants(line)).toHaveLength(1);
    expect(constants('// settles on eip155:8453\n * chain 8453\nconst port = 84530;')).toEqual([]);
  });
});
