// X402-SETTLE-RACE: a call the facilitator has settled gets its answer, even
// when our RPC node does not know the block yet.
//
// 2026-12-14 23:18:49Z, GET /api/agent/score: the facilitator settled (block
// 70499771), our node answered the receipt lookup with
// TransactionReceiptNotFoundError, and the paid call got 402 tx_not_settled.
//
// The real middleware and verifier run against an in-memory stand-in for the
// two replay tables, so a nonce bound by one request is still bound for the
// next. Facilitator and chain client are stubbed; authorizations are signed
// with a throwaway key so the local EIP-712 check runs for real.
import { describe, it, expect, beforeEach, afterAll, vi } from 'vitest';
import { Hono } from 'hono';
import { privateKeyToAccount } from 'viem/accounts';

const WALLET = '0x00000000000000000000000000000000000Ab123';
const TARGET = '0x1111111111111111111111111111111111111111';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const SETTLED_TX = '0x' + 'e1'.repeat(32);
const SETTLE_BLOCK = 70_499_771n;
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
// Test-only keys, hold nothing on any chain.
const payer = privateKeyToAccount(('0x' + '42'.repeat(32)) as `0x${string}`);
const stranger = privateKeyToAccount(('0x' + '43'.repeat(32)) as `0x${string}`);

vi.hoisted(() => {
  process.env.X402_ENABLED = 'true';
  process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
  process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
  process.env.MOLTRUST_GATE_OPERATOR_DID = 'did:moltrust:214298170282752d';
});

// --- in-memory x402_authorizations / x402_receipts ---------------------------
type AuthRow = {
  nonce: string; payer: string | null; path: string; tx_hash: string | null; fingerprint: string;
  leased: boolean; answer: string | null;
};
const authorizations = new Map<string, AuthRow>();
const receipts = new Map<string, { path: string }>();

async function fakeQuery(text: string, params: any[] = []) {
  const sql = text.replace(/\s+/g, ' ');
  if (sql.includes('CREATE TABLE')) return { rows: [], rowCount: 0 };
  if (sql.startsWith('INSERT INTO x402_authorizations')) {
    const [nonce, path, , payerAddress, , , , fingerprint] = params;
    if (authorizations.has(nonce)) return { rows: [], rowCount: 0 };
    authorizations.set(nonce, { nonce, path, payer: payerAddress, tx_hash: null, fingerprint, leased: true, answer: null });
    return { rows: [], rowCount: 1 };
  }
  if (sql.startsWith('UPDATE x402_authorizations')) {
    const row = authorizations.get(params[0]);
    if (!row) return { rows: [], rowCount: 0 };
    if (sql.includes('answer = $2')) Object.assign(row, { answer: params[1], leased: false });
    else if (sql.includes('tx_hash = $3')) row.tx_hash = params[2];
    else if (sql.includes('SET lease_until = NOW() WHERE')) row.leased = false;
    else if (sql.includes('SET lease_until')) {
      if (row.leased) return { rows: [], rowCount: 0 };
      row.leased = true;
    }
    return { rows: [], rowCount: 1 };
  }
  if (sql.startsWith('DELETE FROM x402_authorizations')) {
    const row = authorizations.get(params[0]);
    if (!row) return { rows: [], rowCount: 0 };
    if (sql.includes('tx_hash IS NULL') && row.tx_hash !== null) return { rows: [], rowCount: 0 };
    authorizations.delete(params[0]);
    return { rows: [], rowCount: 1 };
  }
  if (sql.startsWith('SELECT a.tx_hash')) {
    const row = authorizations.get(params[0]);
    if (!row) return { rows: [], rowCount: 0 };
    return { rows: [{ ...row, amount_usdc: '0.01', submitted_at: '1', collectable: row.tx_hash !== null }], rowCount: 1 };
  }
  if (sql.startsWith('INSERT INTO x402_receipts')) {
    const [hash, path] = params;
    const existing = receipts.get(hash);
    if (!existing) {
      receipts.set(hash, { path });
      return { rows: [], rowCount: 1 };
    }
    if (sql.includes('DO UPDATE') && existing.path.startsWith('pending:')) {
      existing.path = path;
      return { rows: [], rowCount: 1 };
    }
    return { rows: [], rowCount: 0 };
  }
  if (sql.startsWith('DELETE FROM x402_receipts')) {
    return { rows: [], rowCount: receipts.delete(params[0]) ? 1 : 0 };
  }
  // payment_events, gate log, free tier: not under test.
  return { rows: [], rowCount: 0 };
}

const queryMock = vi.fn(fakeQuery);
vi.mock('../services/db.js', () => ({
  query: (text: string, params?: unknown[]) => queryMock(text, params as any[]),
  default: {},
}));
const settleMock = vi.fn();
vi.mock('../services/x402-facilitator.js', () => ({
  settle: (payload: unknown, requirements: unknown) => settleMock(payload, requirements),
}));
const getTransactionReceipt = vi.fn();
vi.mock('viem', async (importOriginal) => {
  const actual = await importOriginal<typeof import('viem')>();
  return { ...actual, createPublicClient: () => ({ getTransactionReceipt }) };
});

const { createX402Middleware } = await import('./x402.js');
const { __testing } = await import('../services/x402-verify.js');

const SCORE_BODY = {
  wallet: TARGET,
  score: 37,
  breakdown: {
    walletAge: 15, txCount: 2, counterparties: 3, usdcBalance: 0,
    erc8004Registration: 15, erc8004Reputation: 0, sybilPenalty: -6, credentialBonus: 8,
  },
  _meta: {
    service: 'moltguard', version: '1.1.0', chain: 'base-70499700',
    timestamp: '2026-12-14T23:18:49.000Z', pricingTier: 'score', dataSource: 'blockscout+rpc+moltrust',
  },
};

let handlerRuns = 0;
const app = new Hono();
app.use('*', createX402Middleware());
app.get('/api/agent/score/:address', (c) => {
  handlerRuns += 1;
  return c.json(SCORE_BODY);
});

function pad(addr: string): string {
  return '0x' + '0'.repeat(24) + addr.slice(2).toLowerCase();
}

const NONCE = ('0x' + 'b5'.repeat(32)) as `0x${string}`;
const VALID_BEFORE = String(Math.floor(Date.now() / 1000) + 600);

async function authHeader(signer = payer): Promise<string> {
  const authorization = {
    from: signer.address,
    to: WALLET,
    value: '10000',
    validAfter: '0',
    validBefore: VALID_BEFORE,
    nonce: NONCE,
  };
  const signature = await signer.signTypedData({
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
      from: authorization.from, to: WALLET.toLowerCase() as `0x${string}`, value: 10_000n,
      validAfter: 0n, validBefore: BigInt(VALID_BEFORE), nonce: NONCE,
    },
  });
  return Buffer.from(JSON.stringify({
    x402Version: 2,
    accepted: {
      scheme: 'exact', network: 'eip155:8453', asset: USDC, amount: '10000', payTo: WALLET,
      maxTimeoutSeconds: 300, extra: { name: 'USD Coin', version: '2' },
    },
    payload: { signature, authorization },
  })).toString('base64');
}

const RECEIPT = {
  status: 'success',
  blockNumber: SETTLE_BLOCK,
  logs: [{
    address: USDC,
    topics: [TRANSFER_TOPIC, pad(payer.address), pad(WALLET)],
    data: ('0x' + (10_000n).toString(16).padStart(64, '0')) as `0x${string}`,
  }],
};
const notFound = () =>
  Object.assign(new Error(`Transaction receipt with hash "${SETTLED_TX}" could not be found.`), {
    name: 'TransactionReceiptNotFoundError',
  });

const call = async (header: string) =>
  app.request(`/api/agent/score/${TARGET}`, { headers: { 'PAYMENT-SIGNATURE': header } });

const { timeoutMs: DEFAULT_TIMEOUT, intervalMs: DEFAULT_INTERVAL } = __testing.RECEIPT_WAIT;
afterAll(() => __testing.setReceiptWait(DEFAULT_TIMEOUT, DEFAULT_INTERVAL));

beforeEach(() => {
  authorizations.clear();
  receipts.clear();
  handlerRuns = 0;
  queryMock.mockClear();
  settleMock.mockReset();
  getTransactionReceipt.mockReset();
  settleMock.mockResolvedValue({ ok: true, txHash: SETTLED_TX, payer: payer.address.toLowerCase() });
});

describe('receipt wait after settlement', () => {
  it('production budget is 15 s', () => {
    expect(DEFAULT_TIMEOUT).toBe(15_000);
  });

  it('receipt not found twice, then found: 200, settled once', async () => {
    __testing.setReceiptWait(2_000, 5);
    getTransactionReceipt
      .mockRejectedValueOnce(notFound())
      .mockRejectedValueOnce(notFound())
      .mockResolvedValue(RECEIPT);

    const res = await call(await authHeader());

    expect(res.status).toBe(200);
    expect(res.headers.get('X-MolTrust-Charged')).toBe('yes');
    const body = await res.json();
    expect(body.score).toBe(37);
    expect(body.receipt.settlement).toEqual({ tx: SETTLED_TX, block: Number(SETTLE_BLOCK), network: 'eip155:8453' });
    expect(getTransactionReceipt).toHaveBeenCalledTimes(3);
    expect(settleMock).toHaveBeenCalledTimes(1);
    // Served: the hold row lost its pending prefix.
    expect(receipts.get(SETTLED_TX)?.path).toBe(`/api/agent/score/${TARGET}`);
  });

  it('a transient RPC error is waited out the same way', async () => {
    __testing.setReceiptWait(2_000, 5);
    getTransactionReceipt
      .mockRejectedValueOnce(new Error('HTTP request failed. Status: 503'))
      .mockResolvedValue(RECEIPT);

    const res = await call(await authHeader());
    expect(res.status).toBe(200);
    expect(settleMock).toHaveBeenCalledTimes(1);
  });
});

describe('receipt wait runs out', () => {
  it('402 naming the tx, nonce kept; the same authorization again gets 200 without a second settle', async () => {
    __testing.setReceiptWait(40, 5);
    getTransactionReceipt.mockRejectedValue(notFound());
    const header = await authHeader();

    const first = await call(header);
    expect(first.status).toBe(402);
    expect(first.headers.get('Retry-After')).toBe('5');
    const pending = await first.json();
    expect(pending.paymentError).toBe('settlement_pending');
    expect(pending.paymentTransaction).toBe(SETTLED_TX);
    expect(pending.paymentErrorDetail).toContain(SETTLED_TX);
    expect(pending.score).toBeUndefined();
    // The nonce stays bound to the transaction; the hash is held, not served.
    expect(authorizations.get(NONCE)).toMatchObject({ tx_hash: SETTLED_TX, payer: payer.address.toLowerCase() });
    expect(receipts.get(SETTLED_TX)?.path).toMatch(/^pending:/);
    expect(settleMock).toHaveBeenCalledTimes(1);

    // The node has caught up.
    getTransactionReceipt.mockReset();
    getTransactionReceipt.mockResolvedValue(RECEIPT);

    const second = await call(header);
    expect(second.status).toBe(200);
    expect(second.headers.get('X-MolTrust-Charged')).toBe('yes');
    const body = await second.json();
    expect(body.score).toBe(37);
    expect(body.receipt.settlement.tx).toBe(SETTLED_TX);
    expect(settleMock).toHaveBeenCalledTimes(1);

    // One answer per payment: a third presentation gets the same one.
    const runs = handlerRuns;
    const third = await call(header);
    expect(third.status).toBe(200);
    expect(await third.json()).toEqual(body);
    expect(handlerRuns).toBe(runs);
    expect(settleMock).toHaveBeenCalledTimes(1);
  });

  it('a retry that still finds no receipt stays pending and keeps the nonce', async () => {
    __testing.setReceiptWait(30, 5);
    getTransactionReceipt.mockRejectedValue(notFound());
    const header = await authHeader();

    await call(header);
    const again = await call(header);
    expect(again.status).toBe(402);
    expect((await again.json()).paymentError).toBe('settlement_pending');
    expect(authorizations.get(NONCE)?.tx_hash).toBe(SETTLED_TX);
    expect(settleMock).toHaveBeenCalledTimes(1);
  });

  it('someone else signing the same nonce cannot collect the pending answer', async () => {
    __testing.setReceiptWait(30, 5);
    getTransactionReceipt.mockRejectedValue(notFound());
    await call(await authHeader());

    getTransactionReceipt.mockReset();
    getTransactionReceipt.mockResolvedValue(RECEIPT);
    const res = await call(await authHeader(stranger));
    expect(res.status).toBe(402);
    expect((await res.json()).paymentError).toBe('authorization_replayed');
    expect(handlerRuns).toBe(1);
    expect(settleMock).toHaveBeenCalledTimes(1);
    expect(receipts.get(SETTLED_TX)?.path).toMatch(/^pending:/);
  });

  it('the pending tx hash cannot be spent through the direct-transfer rail', async () => {
    __testing.setReceiptWait(30, 5);
    getTransactionReceipt.mockRejectedValue(notFound());
    await call(await authHeader());

    getTransactionReceipt.mockReset();
    getTransactionReceipt.mockResolvedValue(RECEIPT);
    const transfer = Buffer.from(JSON.stringify({ txHash: SETTLED_TX, network: 8453 })).toString('base64');
    const res = await call(transfer);
    expect(res.status).toBe(402);
    expect((await res.json()).paymentError).toBe('receipt_replayed');
  });
});
