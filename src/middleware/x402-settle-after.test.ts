// X402-DOOR, round 1: GET /api/agent/score and POST /api/molcheck/check settle
// only after the handler answered 2xx with real data, and the answer carries a
// receipt with the settlement block. Every other priced path still settles
// before its handler.
//
// The real middleware and the real verifier run; the database, the
// facilitator and the chain client are stubbed. Authorizations are signed
// with a throwaway key generated for this file, so the local EIP-712 check
// runs for real.
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { Hono } from 'hono';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';

const WALLET = '0x00000000000000000000000000000000000Ab123';
const TARGET = '0x1111111111111111111111111111111111111111';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const SETTLED_TX = '0x' + 'ee'.repeat(32);
const TRANSFER_TX = '0x' + '7a'.repeat(32);
const SETTLE_BLOCK = 23_456_789n;
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
// Test-only key, holds nothing on any chain.
const payer = privateKeyToAccount(('0x' + '42'.repeat(32)) as `0x${string}`);

vi.hoisted(() => {
  process.env.X402_ENABLED = 'true';
  process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
  process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
  process.env.MOLTRUST_GATE_OPERATOR_DID = 'did:moltrust:214298170282752d';
});

const queryMock = vi.fn();
vi.mock('../services/db.js', () => ({
  query: (text: string, params?: unknown[]) => queryMock(text, params),
  default: {},
}));
const settleMock = vi.fn();
vi.mock('../services/x402-facilitator.js', () => ({
  settle: (payload: unknown, requirements: unknown) => settleMock(payload, requirements),
}));
const getTransactionReceipt = vi.fn();
vi.mock('viem', async (importOriginal) => {
  const actual = await importOriginal<typeof import('viem')>();
  return {
    ...actual,
    createPublicClient: () => ({
      getTransactionReceipt,
      // The nonce is unused on the chain.
      readContract: async () => false,
      // A direct transfer must be recent (TRANSFER_MAX_AGE_SECONDS): its block is a second old.
      getBlock: async () => ({ timestamp: BigInt(Math.floor(Date.now() / 1000) - 1) }),
    }),
  };
});

const { createX402Middleware } = await import('./x402.js');
const { canonicalJson, sha256Digest, agentScoreIsEmpty } = await import('../services/x402-receipt.js');

// What the handlers do in the current test, and what they saw.
let mode: 'ok' | '404' | '500' | 'empty' = 'ok';
let settledBeforeHandler: boolean | null = null;

const SCORE_BODY = {
  wallet: TARGET,
  score: 37,
  breakdown: {
    walletAge: 15, txCount: 2, counterparties: 3, usdcBalance: 0,
    erc8004Registration: 15, erc8004Reputation: 0, sybilPenalty: -6, credentialBonus: 8,
  },
  _meta: {
    service: 'moltguard', version: '1.1.0', chain: 'base-23456700',
    timestamp: '2026-12-01T12:00:00.000Z', pricingTier: 'score', dataSource: 'blockscout+rpc+moltrust',
  },
};
const MOLCHECK_BODY = {
  verdict: 'DENY',
  reason: 'no mandate',
  grant_index: null,
  trace: [],
  record: {
    core: { enforce_version: '3.0', verdict: 'DENY', grant_index: null, trace: [], prev_core_digest: null },
    core_digest: 'sha256:' + 'ab'.repeat(32),
  },
};

const app = new Hono();
app.use('*', createX402Middleware());
app.get('/api/agent/score/:address', (c) => {
  if (mode === '404') return c.json({ error: 'not_found' }, 404);
  if (mode === '500') return c.json({ error: 'upstream exploded', secret_partial: 'x' }, 500);
  if (mode === 'empty') c.set('x402_empty_hit', 'no-onchain-history');
  return c.json(SCORE_BODY);
});
app.post('/api/molcheck/check', (c) => {
  if (mode === '500') return c.json({ error: 'molcheck_unavailable' }, 502);
  return c.json(MOLCHECK_BODY);
});
app.get('/api/agent/detail/:address', (c) => {
  settledBeforeHandler = settleMock.mock.calls.length > 0;
  return c.json({ detail: true });
});

function pad(addr: string): string {
  return '0x' + '0'.repeat(24) + addr.slice(2).toLowerCase();
}

async function authHeader(opts: { nonceByte?: string; forge?: boolean; value?: string } = {}): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const authorization = {
    from: payer.address,
    to: WALLET,
    value: opts.value ?? '10000',
    validAfter: String(now - 60),
    validBefore: String(now + 600),
    nonce: ('0x' + (opts.nonceByte ?? 'a7').repeat(32)) as `0x${string}`,
  };
  const signature = opts.forge
    ? '0x' + '11'.repeat(65)
    : await payer.signTypedData({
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
        from: authorization.from, to: WALLET.toLowerCase() as `0x${string}`, value: BigInt(authorization.value),
        validAfter: BigInt(authorization.validAfter), validBefore: BigInt(authorization.validBefore),
        nonce: authorization.nonce,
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

function transferHeader(): string {
  return Buffer.from(JSON.stringify({ txHash: TRANSFER_TX, network: 8453 })).toString('base64');
}

const sql = (fragment: string) => queryMock.mock.calls.filter(([text]) => String(text).includes(fragment));
const decode = (v: string | null) => JSON.parse(Buffer.from(v ?? '', 'base64').toString('utf-8'));

beforeEach(() => {
  mode = 'ok';
  settledBeforeHandler = null;
  queryMock.mockReset();
  settleMock.mockReset();
  getTransactionReceipt.mockReset();
  queryMock.mockImplementation(async (text: string) => {
    if (text.includes('INSERT INTO x402_authorizations')) return { rows: [], rowCount: 1 };
    if (text.includes('INSERT INTO x402_receipts')) return { rows: [], rowCount: 1 };
    if (text.includes('UPDATE x402_authorizations')) return { rows: [], rowCount: 1 };
    return { rows: [], rowCount: 0 };
  });
  settleMock.mockResolvedValue({ ok: true, txHash: SETTLED_TX, payer: payer.address.toLowerCase() });
  getTransactionReceipt.mockResolvedValue({
    status: 'success',
    blockNumber: SETTLE_BLOCK,
    logs: [{
      address: USDC,
      topics: [TRANSFER_TOPIC, pad(payer.address), pad(WALLET)],
      data: ('0x' + (10_000n).toString(16).padStart(64, '0')) as `0x${string}`,
    }],
  });
});

describe('settle after a successful answer: GET /api/agent/score', () => {
  it('unpaid: 402 with the payment terms, nothing settled', async () => {
    const res = await app.request(`/api/agent/score/${TARGET}`);
    expect(res.status).toBe(402);
    const required = decode(res.headers.get('PAYMENT-REQUIRED'));
    expect(required.accepts[0]).toMatchObject({ amount: '10000', payTo: WALLET, network: 'eip155:8453' });
    expect(settleMock).not.toHaveBeenCalled();
  });

  it('paid, handler 2xx: settled once, receipt with both block numbers in body and header', async () => {
    const res = await app.request(`/api/agent/score/${TARGET}`, { headers: { 'PAYMENT-SIGNATURE': await authHeader() } });
    expect(res.status).toBe(200);
    expect(settleMock).toHaveBeenCalledTimes(1);
    expect(res.headers.get('X-MolTrust-Charged')).toBe('yes');
    expect(decode(res.headers.get('PAYMENT-RESPONSE')).transaction).toBe(SETTLED_TX);

    const body = await res.json();
    expect(body.score).toBe(37);
    expect(body.receipt).toMatchObject({
      v: 1,
      endpoint: 'GET /api/agent/score',
      input_digest: sha256Digest(TARGET.toLowerCase()),
      rules: 'agent-score/1.1.0',
      result_digest: sha256Digest(canonicalJson({ score: SCORE_BODY.score, breakdown: SCORE_BODY.breakdown })),
      evaluated_at_block: 23_456_700,
      settlement: { tx: SETTLED_TX, block: Number(SETTLE_BLOCK), network: 'eip155:8453' },
    });
    expect(body.receipt.service_version).toMatch(/^moltguard\/\d+\.\d+\.\d+$/);
    expect(decode(res.headers.get('X-MolTrust-Receipt'))).toEqual(body.receipt);
    // The nonce was spent, not given back.
    expect(sql('DELETE FROM x402_authorizations')).toHaveLength(0);
  });

  it('paid, handler 4xx: no settle call, nonce released, answer unchanged', async () => {
    mode = '404';
    const res = await app.request(`/api/agent/score/${TARGET}`, { headers: { 'PAYMENT-SIGNATURE': await authHeader() } });
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: 'not_found' });
    expect(settleMock).not.toHaveBeenCalled();
    expect(res.headers.get('X-MolTrust-Charged')).toBe('no; reason=status; status=404');
    expect(res.headers.get('X-MolTrust-Receipt')).toBeNull();
    const released = sql('DELETE FROM x402_authorizations');
    expect(released).toHaveLength(1);
    expect(released[0][1]).toEqual(['0x' + 'a7'.repeat(32)]);
  });

  it('paid, handler 5xx: no settle call', async () => {
    mode = '500';
    const res = await app.request(`/api/agent/score/${TARGET}`, { headers: { 'PAYMENT-SIGNATURE': await authHeader() } });
    expect(res.status).toBe(500);
    expect(settleMock).not.toHaveBeenCalled();
    expect(sql('DELETE FROM x402_authorizations')).toHaveLength(1);
  });

  it('paid, empty hit: answered, not settled', async () => {
    mode = 'empty';
    const res = await app.request(`/api/agent/score/${TARGET}`, { headers: { 'PAYMENT-SIGNATURE': await authHeader() } });
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.score).toBe(37);
    expect(body.receipt).toBeUndefined();
    expect(settleMock).not.toHaveBeenCalled();
    expect(res.headers.get('X-MolTrust-Charged')).toBe('no; reason=empty');
    expect(sql('DELETE FROM x402_authorizations')).toHaveLength(1);
  });

  it('settlement fails after the handler: 402, and nothing of the answer in the body', async () => {
    settleMock.mockResolvedValue({ ok: false, reason: 'settlement_rejected', detail: 'insufficient funds' });
    const res = await app.request(`/api/agent/score/${TARGET}`, { headers: { 'PAYMENT-SIGNATURE': await authHeader() } });
    expect(res.status).toBe(402);
    const text = await res.text();
    // The challenge carries a catalogue example with a score and a breakdown
    // of its own, so look for what only the handler's answer contains.
    expect(text).not.toContain('base-23456700');
    expect(text).not.toContain('"walletAge":15');
    const body = JSON.parse(text);
    // The address the caller asked about goes back in resource.url, the URL
    // that was called (MG-402-ADDRESS), and nowhere else.
    const called = `https://api.moltrust.ch/guard/api/agent/score/${TARGET}`;
    expect(body.resource.url).toBe(called);
    expect(body.x402.resource.url).toBe(called);
    expect(text.split(TARGET).length - 1).toBe(2);
    expect(body.paymentError).toBe('settlement_rejected');
    expect(body.accepts[0].amount).toBe('10000');
    expect(res.headers.get('PAYMENT-REQUIRED')).toBeTruthy();
    expect(res.headers.get('X-MolTrust-Receipt')).toBeNull();
    expect(res.headers.get('PAYMENT-RESPONSE')).toBeNull();
    expect(settleMock).toHaveBeenCalledTimes(1);
  });

  it('a forged signature is refused before the handler runs', async () => {
    const res = await app.request(`/api/agent/score/${TARGET}`, {
      headers: { 'PAYMENT-SIGNATURE': await authHeader({ forge: true }) },
    });
    expect(res.status).toBe(402);
    expect((await res.json()).paymentError).toBe('invalid_signature');
    expect(settleMock).not.toHaveBeenCalled();
    expect(sql('INSERT INTO x402_authorizations')).toHaveLength(0);
  });

  it('a replayed nonce is refused before the handler runs', async () => {
    queryMock.mockImplementation(async () => ({ rows: [], rowCount: 0 }));
    const res = await app.request(`/api/agent/score/${TARGET}`, { headers: { 'PAYMENT-SIGNATURE': await authHeader() } });
    expect(res.status).toBe(402);
    expect((await res.json()).paymentError).toBe('authorization_replayed');
    expect(settleMock).not.toHaveBeenCalled();
  });
});

describe('settle after a successful answer: POST /api/molcheck/check', () => {
  const request = '{ "transaction": {"amount": 5}, "mandate": {} }';

  it('unpaid probe: 402 with terms', async () => {
    const res = await app.request('/api/molcheck/check', { method: 'POST' });
    expect(res.status).toBe(402);
    expect(settleMock).not.toHaveBeenCalled();
  });

  it('paid, 2xx: settled once, receipt reuses the record core_digest', async () => {
    const res = await app.request('/api/molcheck/check', {
      method: 'POST', body: request,
      headers: { 'PAYMENT-SIGNATURE': await authHeader(), 'Content-Type': 'application/json' },
    });
    expect(res.status).toBe(200);
    expect(settleMock).toHaveBeenCalledTimes(1);
    const body = await res.json();
    expect(body.verdict).toBe('DENY');
    expect(body.receipt).toMatchObject({
      endpoint: 'POST /api/molcheck/check',
      input_digest: sha256Digest('{"mandate":{},"transaction":{"amount":5}}'),
      rules: 'molcheck/enforce-3.0',
      result_digest: MOLCHECK_BODY.record.core_digest,
      evaluated_at_block: null,
      settlement: { tx: SETTLED_TX, block: Number(SETTLE_BLOCK), network: 'eip155:8453' },
    });
  });

  it('paid, upstream failure (502): not settled', async () => {
    mode = '500';
    const res = await app.request('/api/molcheck/check', {
      method: 'POST', body: request,
      headers: { 'PAYMENT-SIGNATURE': await authHeader(), 'Content-Type': 'application/json' },
    });
    expect(res.status).toBe(502);
    expect(settleMock).not.toHaveBeenCalled();
    expect(res.headers.get('X-MolTrust-Charged')).toBe('no; reason=status; status=502');
  });
});

describe('direct-transfer rail on a settle-after route', () => {
  it('handler 4xx: the tx-hash claim is released so the same payment pays for a retry', async () => {
    mode = '404';
    getTransactionReceipt.mockResolvedValue({
      status: 'success', blockNumber: 999n,
      logs: [{
        address: USDC, topics: [TRANSFER_TOPIC, pad(payer.address), pad(WALLET)],
        data: ('0x' + (10_000n).toString(16).padStart(64, '0')) as `0x${string}`,
      }],
    });
    const res = await app.request(`/api/agent/score/${TARGET}`, { headers: { 'PAYMENT-SIGNATURE': transferHeader() } });
    expect(res.status).toBe(404);
    const released = sql('DELETE FROM x402_receipts');
    expect(released).toHaveLength(1);
    expect(released[0][1]).toEqual([TRANSFER_TX]);
    expect(settleMock).not.toHaveBeenCalled();
  });

  it('handler 2xx: receipt names the transfer and its block', async () => {
    getTransactionReceipt.mockResolvedValue({
      status: 'success', blockNumber: 999n,
      logs: [{
        address: USDC, topics: [TRANSFER_TOPIC, pad(payer.address), pad(WALLET)],
        data: ('0x' + (10_000n).toString(16).padStart(64, '0')) as `0x${string}`,
      }],
    });
    const res = await app.request(`/api/agent/score/${TARGET}`, { headers: { 'PAYMENT-SIGNATURE': transferHeader() } });
    expect(res.status).toBe(200);
    expect((await res.json()).receipt.settlement).toEqual({ tx: TRANSFER_TX, block: 999, network: 'eip155:8453' });
    expect(sql('DELETE FROM x402_receipts')).toHaveLength(0);
  });
});

describe('every other priced path still settles before its handler', () => {
  it('GET /api/agent/detail: settle runs before the handler, no receipt', async () => {
    const res = await app.request(`/api/agent/detail/${TARGET}`, {
      // A fake signature, as before: on this path the facilitator, not us,
      // checks it, in the same call that settles.
      headers: { 'PAYMENT-SIGNATURE': await authHeader({ forge: true }) },
    });
    expect(res.status).toBe(200);
    expect(settledBeforeHandler).toBe(true);
    expect(settleMock).toHaveBeenCalledTimes(1);
    expect(res.headers.get('X-MolTrust-Receipt')).toBeNull();
    expect(res.headers.get('X-MolTrust-Charged')).toBeNull();
    expect(await res.json()).toEqual({ detail: true });
  });
});

describe('empty-hit rule for agent score', () => {
  const signals = {
    txCount: 0, firstTxTimestamp: null, uniqueCounterparties: 0, erc8004Registered: false, usdcBalance: '0.00',
  };
  const s = (over: Record<string, unknown>) => ({ signals: { ...signals, ...over } }) as any;

  it('an address with no history at all is empty', () => {
    expect(agentScoreIsEmpty(s({}))).toBe(true);
  });

  it('any trace of history makes it a real answer', () => {
    expect(agentScoreIsEmpty(s({ txCount: 1 }))).toBe(false);
    expect(agentScoreIsEmpty(s({ firstTxTimestamp: 1_700_000_000 }))).toBe(false);
    expect(agentScoreIsEmpty(s({ uniqueCounterparties: 1 }))).toBe(false);
    expect(agentScoreIsEmpty(s({ erc8004Registered: true }))).toBe(false);
    expect(agentScoreIsEmpty(s({ usdcBalance: '0.01' }))).toBe(false);
  });
});

describe('scripts/verify-x402-receipt.mjs', () => {
  const dir = mkdtempSync(join(tmpdir(), 'x402-receipt-'));
  const run = (...args: string[]) => {
    try {
      execFileSync(process.execPath, ['scripts/verify-x402-receipt.mjs', ...args], { stdio: 'pipe' });
      return 0;
    } catch (err: any) {
      return err.status as number;
    }
  };

  it('recomputes a saved agent-score answer, and catches an edit', async () => {
    const res = await app.request(`/api/agent/score/${TARGET}`, { headers: { 'PAYMENT-SIGNATURE': await authHeader() } });
    const body = await res.json();
    writeFileSync(join(dir, 'score.json'), JSON.stringify(body, null, 2));
    expect(run(join(dir, 'score.json'))).toBe(0);
    writeFileSync(join(dir, 'score-edited.json'), JSON.stringify({ ...body, score: 99 }));
    expect(run(join(dir, 'score-edited.json'))).toBe(1);
  });

  it('recomputes a saved MolCheck answer with its request body', async () => {
    const request = '{"mandate":{},"transaction":{"amount":5}}';
    const res = await app.request('/api/molcheck/check', {
      method: 'POST', body: request,
      headers: { 'PAYMENT-SIGNATURE': await authHeader(), 'Content-Type': 'application/json' },
    });
    writeFileSync(join(dir, 'mc.json'), JSON.stringify(await res.json()));
    writeFileSync(join(dir, 'req.json'), '{"transaction": {"amount": 5}, "mandate": {}}');
    expect(run(join(dir, 'mc.json'), '--request', join(dir, 'req.json'))).toBe(0);
    writeFileSync(join(dir, 'req-other.json'), '{"transaction": {"amount": 6}, "mandate": {}}');
    expect(run(join(dir, 'mc.json'), '--request', join(dir, 'req-other.json'))).toBe(1);
    expect(run(join(dir, 'mc.json'))).toBe(2);
  });
});
