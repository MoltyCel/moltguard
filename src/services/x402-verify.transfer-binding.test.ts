// Class K6 (ops KLASSEN-SWEEP-1219): a verifier binds every input field it
// trusts. On the direct-transfer rail the receipt names a transaction hash,
// and the transfer it names pays for this request only if
//   - it is recent: its block is at most TRANSFER_MAX_AGE_SECONDS old,
//   - its hash has not paid for another request (x402_receipts),
//   - it came from the payer the receipt names, when the receipt names one.
//
// The chain client is stubbed; everything else is the production code path.
import { describe, it, expect, beforeEach, vi } from 'vitest';

const queryMock = vi.fn();
vi.mock('./db.js', () => ({
  query: (text: string, params?: any[]) => queryMock(text, params),
  default: {},
}));
vi.mock('./x402-facilitator.js', () => ({ settle: vi.fn() }));

const getTransactionReceipt = vi.fn();
const getBlock = vi.fn();
vi.mock('viem', async (importOriginal) => {
  const actual = await importOriginal<typeof import('viem')>();
  return {
    ...actual,
    createPublicClient: () => ({
      getTransactionReceipt: (args: unknown) => getTransactionReceipt(args),
      getBlock: (args: unknown) => getBlock(args),
    }),
  };
});

const { verifyPayment, TRANSFER_MAX_AGE_SECONDS } = await import('./x402-verify.js');

const WALLET = '0x380238347e58435f40B4da1F1A045A271D5838F5';
const PAYER = '0x9a9b9c9d9e9f9a9b9c9d9e9f9a9b9c9d9e9f9a9b';
const OTHER = '0x1111111111111111111111111111111111111111';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const TX = '0x' + 'cd'.repeat(32);

function pad(addr: string): string {
  return '0x' + '0'.repeat(24) + addr.slice(2).toLowerCase();
}

/** blockNumber null: a receipt that carries no block. */
function receipt(from = PAYER, blockNumber: bigint | null = 42n) {
  return {
    status: 'success',
    ...(blockNumber === null ? {} : { blockNumber }),
    logs: [{
      address: USDC,
      topics: [TRANSFER_TOPIC, pad(from), pad(WALLET)],
      data: ('0x' + (50_000n).toString(16).padStart(64, '0')) as `0x${string}`,
    }],
  };
}

function header(payload: Record<string, unknown>): string {
  return Buffer.from(JSON.stringify(payload)).toString('base64');
}

function blockAged(seconds: number) {
  getBlock.mockResolvedValue({ timestamp: BigInt(Math.floor(Date.now() / 1000) - seconds) });
}

/** A replay store that remembers what it was given, like the real table. */
const claimed = new Set<string>();
function installQuery() {
  queryMock.mockImplementation(async (text: string, params?: any[]) => {
    if (text.includes('CREATE TABLE IF NOT EXISTS')) return { rows: [], rowCount: 0 };
    if (text.includes('INSERT INTO x402_receipts')) {
      const h = String(params?.[0]);
      if (claimed.has(h)) return { rows: [], rowCount: 0 };
      claimed.add(h);
      return { rows: [], rowCount: 1 };
    }
    if (text.includes('DELETE FROM x402_receipts')) {
      claimed.delete(String(params?.[0]));
      return { rows: [], rowCount: 1 };
    }
    if (text.includes('INSERT INTO payment_events')) return { rows: [], rowCount: 1 };
    if (text.includes('information_schema')) return { rows: [], rowCount: 0 };
    throw new Error(`unexpected query: ${text.slice(0, 50)}`);
  });
}

const pay = (payload: Record<string, unknown>) =>
  verifyPayment(header({ network: 8453, ...payload }), 0.05, '/api/agent/score', WALLET);

const reason = (r: Awaited<ReturnType<typeof verifyPayment>>) => (r.ok ? 'ok' : r.reason);

beforeEach(() => {
  queryMock.mockReset();
  getTransactionReceipt.mockReset();
  getBlock.mockReset();
  claimed.clear();
  installQuery();
  getTransactionReceipt.mockResolvedValue(receipt());
  blockAged(5);
});

describe('direct transfer: recent', () => {
  it('accepts a transfer from a block inside the window', async () => {
    const r = await pay({ txHash: TX });
    expect(reason(r)).toBe('ok');
    expect(getBlock).toHaveBeenCalledWith({ blockNumber: 42n });
  });

  it('accepts a transfer at the edge of the window', async () => {
    blockAged(TRANSFER_MAX_AGE_SECONDS - 5);
    expect(reason(await pay({ txHash: TX }))).toBe('ok');
  });

  it('refuses a transfer older than the window and gives the claim back', async () => {
    blockAged(TRANSFER_MAX_AGE_SECONDS + 60);
    expect(reason(await pay({ txHash: TX }))).toBe('transfer_too_old');
    expect(claimed.has(TX.toLowerCase())).toBe(false);
  });

  it('refuses a transfer a year old', async () => {
    blockAged(365 * 24 * 3600);
    expect(reason(await pay({ txHash: TX }))).toBe('transfer_too_old');
  });

  it('refuses a receipt without a block', async () => {
    getTransactionReceipt.mockResolvedValue(receipt(PAYER, null));
    expect(reason(await pay({ txHash: TX }))).toBe('tx_not_settled');
    expect(getBlock).not.toHaveBeenCalled();
  });

  it('refuses when the block time cannot be read', async () => {
    getBlock.mockRejectedValue(new Error('rpc down'));
    expect(reason(await pay({ txHash: TX }))).toBe('chain_unavailable');
    expect(claimed.has(TX.toLowerCase())).toBe(false);
  });
});

describe('direct transfer: single use', () => {
  it('a hash that paid once does not pay again', async () => {
    expect(reason(await pay({ txHash: TX }))).toBe('ok');
    expect(reason(await pay({ txHash: TX }))).toBe('receipt_replayed');
    expect(reason(await pay({ txHash: TX.toUpperCase().replace('0X', '0x') }))).toBe('receipt_replayed');
  });
});

describe('direct transfer: named payer', () => {
  it('accepts when the named payer sent the transfer, in any letter case', async () => {
    expect(reason(await pay({ txHash: TX, payer: PAYER.toUpperCase().replace('0X', '0x') }))).toBe('ok');
  });

  it('accepts `from` as the payer field', async () => {
    expect(reason(await pay({ txHash: TX, from: PAYER }))).toBe('ok');
  });

  it('refuses when the transfer came from someone else and gives the claim back', async () => {
    getTransactionReceipt.mockResolvedValue(receipt(OTHER));
    expect(reason(await pay({ txHash: TX, payer: PAYER }))).toBe('payer_mismatch');
    expect(claimed.has(TX.toLowerCase())).toBe(false);
  });

  it('refuses a payer that is not a string', async () => {
    expect(reason(await pay({ txHash: TX, payer: 1 }))).toBe('payer_mismatch');
  });

  it('a receipt that names no payer is judged by the transfer alone', async () => {
    getTransactionReceipt.mockResolvedValue(receipt(OTHER));
    const r = await pay({ txHash: TX });
    expect(reason(r)).toBe('ok');
    if (r.ok) expect(r.payer?.toLowerCase()).toBe(OTHER.toLowerCase());
  });
});
