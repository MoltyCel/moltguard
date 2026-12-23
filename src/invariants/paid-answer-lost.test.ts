// Invariant (docs/invariants/paid-answer-lost.md): a payer whose connection
// closed before any of the paid answer was written gets that answer with the
// same authorization, once, and is not charged again. An answer that was
// written is never given out a second time.
//
// x402-conformance R20b found the first half broken: the buyer hung up while
// the facilitator was settling, sent the same payment again and got 402
// authorization_replayed (ops DEFEKT-X402-ANTWORT-VERLOREN-1223). R2 is the
// second half.
//
// The real middleware and verifier run behind a real HTTP server, because a
// lost connection exists nowhere else. Facilitator and chain are stubbed, the
// two replay tables are kept in memory, authorizations carry real signatures
// by throwaway keys.
import { describe, it, expect, beforeAll, beforeEach, afterAll, vi } from 'vitest';
import http from 'node:http';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import { randomBytes } from 'node:crypto';
import { Hono } from 'hono';
import { serve } from '@hono/node-server';
import { privateKeyToAccount } from 'viem/accounts';

const WALLET = '0x00000000000000000000000000000000000Ab123';
const ADDRESS = '0x1111111111111111111111111111111111111111';
const CONDITION = `0x${'1'.repeat(64)}`;
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
// Test-only keys, hold nothing on any chain.
const payer = privateKeyToAccount(('0x' + '52'.repeat(32)) as `0x${string}`);
const stranger = privateKeyToAccount(('0x' + '53'.repeat(32)) as `0x${string}`);

// The limits stand here as numbers on purpose: changing them in the code is a
// decision about how long a payment stays open, and has to show up here.
const WINDOW_SECONDS = 600;
const MAX_REPEATS = 5;

vi.hoisted(() => {
  process.env.X402_ENABLED = 'true';
  process.env.BASE_ADDR = '0x00000000000000000000000000000000000Ab123';
  process.env.MOLTRUST_JWKS_PATH = '/nonexistent/jwks.json';
  process.env.MOLTRUST_GATE_OPERATOR_DID = 'did:moltrust:214298170282752d';
});

// --- in-memory x402_authorizations / x402_receipts ---------------------------
type AuthRow = { payer: string | null; path: string; tx_hash: string | null; seen: number };
const authorizations = new Map<string, AuthRow>();
const receipts = new Map<string, { path: string; seen: number }>();
/** Seconds the database clock is ahead of the time the rows were written. */
let later = 0;
const dbNow = () => Date.now() / 1000 + later;
const interval = (sql: string) => Number(/INTERVAL '(\d+) seconds'/.exec(sql)?.[1] ?? Infinity);

async function fakeQuery(text: string, params: any[] = []) {
  const sql = text.replace(/\s+/g, ' ').trim();
  const hit = (n: number, rows: unknown[] = []) => ({ rows, rowCount: n });
  if (sql.startsWith('INSERT INTO x402_authorizations')) {
    const [nonce, path] = params;
    if (authorizations.has(nonce)) return hit(0);
    authorizations.set(nonce, { path, payer: null, tx_hash: null, seen: dbNow() });
    return hit(1);
  }
  if (sql.startsWith('UPDATE x402_authorizations')) {
    const row = authorizations.get(params[0]);
    if (!row) return hit(0);
    row.payer = params[1];
    row.tx_hash = params[2];
    return hit(1);
  }
  if (sql.startsWith('DELETE FROM x402_authorizations')) {
    const row = authorizations.get(params[0]);
    if (!row || (sql.includes('tx_hash IS NULL') && row.tx_hash !== null)) return hit(0);
    authorizations.delete(params[0]);
    return hit(1);
  }
  if (sql.startsWith('SELECT a.tx_hash')) {
    const row = authorizations.get(params[0]);
    if (!row) return hit(0);
    const r = row.tx_hash ? receipts.get(row.tx_hash.toLowerCase()) : undefined;
    return hit(1, [{ ...row, receipt_path: r?.path ?? null, in_flight: row.seen > dbNow() - interval(sql) }]);
  }
  if (sql.startsWith('INSERT INTO x402_receipts')) {
    const [hash, path] = params;
    const existing = receipts.get(hash);
    if (!existing) {
      receipts.set(hash, { path, seen: dbNow() });
      return hit(1);
    }
    const open = [...sql.matchAll(/LIKE '([^%']+)%'/g)].some(([, prefix]) => existing.path.startsWith(prefix));
    if (!sql.includes('DO UPDATE') || !open) return hit(0);
    existing.path = path;
    return hit(1);
  }
  if (sql.startsWith('UPDATE x402_receipts')) {
    const row = receipts.get(params[0]);
    if (!row || row.path !== params[1] || !(row.seen > dbNow() - interval(sql))) return hit(0);
    row.path = params[2];
    return hit(1);
  }
  if (sql.startsWith('DELETE FROM x402_receipts')) return hit(receipts.delete(params[0]) ? 1 : 0);
  // payment_events, gate log, free tier: not under test.
  return hit(0);
}
vi.mock('../services/db.js', () => ({
  query: (text: string, params?: unknown[]) => fakeQuery(text, params as any[]),
  default: {},
}));

/** Called while the facilitator is settling, before it answers. */
let duringSettle: () => Promise<void> = async () => {};
/** Transactions the chain knows, with the value each moved. */
const mined = new Map<string, bigint>();
const settle = vi.fn(async (payload: any) => {
  await duringSettle();
  const tx = `0x${randomBytes(32).toString('hex')}`;
  mined.set(tx, BigInt(payload.payload.authorization.value));
  return { ok: true, txHash: tx, payer: payer.address.toLowerCase() };
});
vi.mock('../services/x402-facilitator.js', () => ({ settle: (payload: unknown) => settle(payload) }));

const pad = (addr: string) => `0x${'0'.repeat(24)}${addr.slice(2).toLowerCase()}`;
vi.mock('viem', async (importOriginal) => {
  const actual = await importOriginal<typeof import('viem')>();
  const getTransactionReceipt = async ({ hash }: { hash: string }) => ({
    status: 'success',
    blockNumber: 70_499_771n,
    logs: [{
      address: USDC,
      topics: [TRANSFER_TOPIC, pad(payer.address), pad(WALLET)],
      data: `0x${(mined.get(hash) ?? 0n).toString(16).padStart(64, '0')}`,
    }],
  });
  return { ...actual, createPublicClient: () => ({ getTransactionReceipt }) };
});
vi.mock('../middleware/x402-id-exists.js', () => ({
  radarMarketExists: async () => true,
  polymarketMarketExists: async () => true,
}));

const { createX402Middleware } = await import('../middleware/x402.js');
const { X402_PRICES } = await import('../middleware/x402-prices.js');

// --- the server ---------------------------------------------------------------
/** Good for the receipt of both settle-after-answer routes. */
const ANSWER = {
  answer: 'paid',
  score: 37,
  breakdown: { walletAge: 15 },
  _meta: { version: '1.1.0', chain: 'base-70499700' },
  verdict: 'PERMIT',
  record: { core_digest: `sha256:${'a'.repeat(64)}`, core: { enforce_version: '1' } },
};
let handlerRuns = 0;
/** What the handler does before it answers. */
let duringHandler: () => Promise<void> = async () => {};
let respond: () => Response = () => Response.json(ANSWER);
const app = new Hono();
app.use('*', createX402Middleware());
app.all('*', async () => {
  handlerRuns += 1;
  await duringHandler();
  return respond();
});

let server: ReturnType<typeof serve>;
let port = 0;
beforeAll(async () => {
  await new Promise<void>((up) => {
    server = serve({ fetch: app.fetch, port: 0, hostname: '127.0.0.1' }, (info: AddressInfo) => {
      port = info.port;
      up();
    });
  });
});
afterAll(() => new Promise<void>((down) => { server.close(() => down()); }));

beforeEach(() => {
  authorizations.clear();
  receipts.clear();
  mined.clear();
  settle.mockClear();
  handlerRuns = 0;
  later = 0;
  duringSettle = async () => {};
  duringHandler = async () => {};
  respond = () => Response.json(ANSWER);
});

// --- the buyer ----------------------------------------------------------------
type Target = { method: string; path: string; price: number };
const SUFFIX: Record<string, string> = {
  'GET /api/agent/score': `/${ADDRESS}`,
  'GET /api/agent/detail': `/${ADDRESS}`,
  'GET /api/sybil/scan': `/${ADDRESS}`,
  'GET /api/market/check': '/1339767',
  'GET /prediction/integrity': `/${CONDITION}`,
  'GET /radar/market': `/${CONDITION}`,
};
const ROUTES: [string, Target][] = Object.entries(X402_PRICES).map(([key, price]) => {
  const [method, path] = key.split(' ');
  return [key, { method, path: `${path}${SUFFIX[key] ?? ''}`, price }];
});
const target = (key: string) => ROUTES.find(([k]) => k === key)![1];
/** One route that settles before its handler runs, one that settles after. */
const SCAN = target('GET /api/sybil/scan');
const SCORE = target('GET /api/agent/score');

async function payment(
  { price }: Target,
  { signer = payer, from = signer.address as string, nonce = `0x${randomBytes(32).toString('hex')}` } = {},
): Promise<string> {
  const value = BigInt(Math.round(price * 1e6));
  const validBefore = BigInt(Math.floor(Date.now() / 1000) + 3600);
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
      from: from.toLowerCase() as `0x${string}`, to: WALLET.toLowerCase() as `0x${string}`, value,
      validAfter: 0n, validBefore, nonce: nonce as `0x${string}`,
    },
  });
  return Buffer.from(JSON.stringify({
    x402Version: 2,
    accepted: { scheme: 'exact', network: 'eip155:8453', asset: USDC },
    payload: {
      signature,
      authorization: {
        from, to: WALLET, value: String(value), validAfter: '0', validBefore: String(validBefore), nonce,
      },
    },
  })).toString('base64');
}
const nonceOf = (header: string): string =>
  JSON.parse(Buffer.from(header, 'base64').toString('utf-8')).payload.authorization.nonce;

type Reply = { status: number; headers: http.IncomingHttpHeaders; body: any };
function send(to: Target, header: string): { request: http.ClientRequest; reply: Promise<Reply | null> } {
  const request = http.request({
    host: '127.0.0.1', port, method: to.method, path: to.path, agent: false,
    headers: { 'PAYMENT-SIGNATURE': header, 'content-type': 'application/json' },
  });
  const reply = new Promise<Reply | null>((done) => {
    request.on('error', () => done(null));
    request.on('response', (res) => {
      let text = '';
      res.on('data', (part) => { text += part; });
      res.on('error', () => done(null));
      res.on('end', () => done({ status: res.statusCode ?? 0, headers: res.headers, body: JSON.parse(text) }));
    });
  });
  request.end(to.method === 'POST' ? '{"mandate":{},"transaction":{}}' : undefined);
  return { request, reply };
}
const buy = (to: Target, header: string) => send(to, header).reply;

const tick = (ms: number) => new Promise((done) => setTimeout(done, ms));
/** Wait until the server has noticed the closed connection and finished. */
async function quiet() {
  await vi.waitFor(async () => {
    const open = await new Promise<number>((done, fail) =>
      server.getConnections((err: Error | null, n: number) => (err ? fail(err) : done(n))));
    expect(open).toBe(0);
  }, { timeout: 3_000, interval: 5 });
  await tick(30);
}

/** Pay, and hang up while the facilitator is settling. */
async function payAndHangUp(to: Target, header: string): Promise<void> {
  let settled = () => {};
  const answered = new Promise<void>((done) => { settled = done; });
  const { request, reply } = send(to, header);
  duringSettle = async () => {
    request.destroy();
    await quiet();
    settled();
  };
  expect(await reply).toBeNull();
  await answered;
  duringSettle = async () => {};
  await tick(30);
}

const paidTx = () => [...mined.keys()];

describe('the connection closes while the payment is being settled', () => {
  it('covers every priced route', () => {
    expect(ROUTES.length).toBe(Object.keys(X402_PRICES).length);
    expect(ROUTES.length).toBeGreaterThan(0);
  });

  it.each(ROUTES)('%s: the same payment gets the answer, once, for one settlement', async (_key, to) => {
    const header = await payment(to);
    await payAndHangUp(to, header);
    expect(settle).toHaveBeenCalledTimes(1);

    const second = await buy(to, header);
    expect(second?.status).toBe(200);
    expect(second?.body.answer).toBe('paid');
    const settlement = JSON.parse(Buffer.from(String(second?.headers['payment-response']), 'base64').toString());
    expect(settlement.transaction).toBe(paidTx()[0]);

    const third = await buy(to, header);
    expect(third?.status).toBe(402);
    expect(third?.body.paymentError).toBe('authorization_replayed');
    expect(settle).toHaveBeenCalledTimes(1);
  });

  it('a route that settles first does not run its handler for nobody', async () => {
    await payAndHangUp(SCAN, await payment(SCAN));
    expect(handlerRuns).toBe(0);
  });

  it('a repeat that arrives before the settlement is through is told to wait, not that the payment is spent', async () => {
    const header = await payment(SCAN);
    let early: Reply | null = null;
    const { request, reply } = send(SCAN, header);
    let settled = () => {};
    const answered = new Promise<void>((done) => { settled = done; });
    duringSettle = async () => {
      request.destroy();
      early = await buy(SCAN, header);
      await quiet();
      settled();
    };
    await reply;
    await answered;
    await tick(30);
    expect(early!.status).toBe(402);
    expect(early!.body.paymentError).toBe('settlement_in_progress');
    expect(early!.headers['retry-after']).toBe('5');

    expect((await buy(SCAN, header))?.status).toBe(200);
    expect(settle).toHaveBeenCalledTimes(1);
  });
});

describe('the connection closes while the handler is working', () => {
  it('the same payment gets the answer', async () => {
    const header = await payment(SCAN);
    const { request, reply } = send(SCAN, header);
    duringHandler = async () => {
      request.destroy();
      await quiet();
    };
    expect(await reply).toBeNull();
    await tick(60);
    duringHandler = async () => {};
    expect((await buy(SCAN, header))?.status).toBe(200);
    expect((await buy(SCAN, header))?.status).toBe(402);
    expect(settle).toHaveBeenCalledTimes(1);
  });
});

describe('an answer that was written is not given out again', () => {
  it.each(ROUTES)('%s: the second presentation is refused', async (_key, to) => {
    const header = await payment(to);
    expect((await buy(to, header))?.status).toBe(200);
    const again = await buy(to, header);
    expect(again?.status).toBe(402);
    expect(again?.body.paymentError).toBe('authorization_replayed');
    expect(handlerRuns).toBe(1);
    expect(settle).toHaveBeenCalledTimes(1);
  });

  it('nor after the caller hung up in the middle of it', async () => {
    const header = await payment(SCAN);
    let stop = () => {};
    respond = () => new Response(new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"answer":"paid"'));
        stop = () => { try { controller.close(); } catch { /* cancelled */ } };
      },
    }), { headers: { 'content-type': 'application/json' } });
    const { request } = send(SCAN, header);
    await new Promise<void>((done) => {
      request.on('response', (res) => res.once('data', () => { request.destroy(); done(); }));
    });
    await quiet();
    stop();
    respond = () => Response.json(ANSWER);
    expect((await buy(SCAN, header))?.body.paymentError).toBe('authorization_replayed');
  });

  it('a caller who only closes its sending side cannot both read the answer and get it again', async () => {
    const header = await payment(SCAN);
    let received = '';
    const socket = net.connect({ host: '127.0.0.1', port, allowHalfOpen: true });
    const closed = new Promise<void>((done) => { socket.on('close', () => done()); });
    socket.on('data', (part) => { received += part; });
    socket.on('error', () => {});
    socket.on('end', () => socket.end());
    duringSettle = async () => {
      socket.end();
      await tick(50);
    };
    socket.write(`GET ${SCAN.path} HTTP/1.1\r\nHost: x\r\nPAYMENT-SIGNATURE: ${header}\r\n\r\n`);
    await closed;
    await tick(60);
    duringSettle = async () => {};
    const again = await buy(SCAN, header);
    expect(Number(received.includes('"paid"')) + Number(again?.status === 200)).toBe(1);
  });
});

describe('who can collect a lost answer, and for how long', () => {
  it('not another signer of the same nonce, not a forged signature, not another path', async () => {
    const header = await payment(SCAN);
    await payAndHangUp(SCAN, header);
    const nonce = nonceOf(header);
    const held = receipts.get(paidTx()[0])?.path;

    const other = await buy(SCAN, await payment(SCAN, { signer: stranger, nonce }));
    expect(other?.body.paymentError).toBe('authorization_replayed');
    const forged = await buy(SCAN, await payment(SCAN, { signer: stranger, from: payer.address, nonce }));
    expect(forged?.body.paymentError).toBe('invalid_signature');
    const elsewhere = { ...SCAN, path: SCAN.path.replace(/1$/, '2') };
    expect((await buy(elsewhere, header))?.body.paymentError).toBe('authorization_replayed');

    // None of them ran the handler or used up a repeat.
    expect(handlerRuns).toBe(0);
    expect(receipts.get(paidTx()[0])?.path).toBe(held);
    expect((await buy(SCAN, header))?.status).toBe(200);
  });

  it(`${WINDOW_SECONDS} s after the settlement the payment is spent`, async () => {
    const kept = await payment(SCAN);
    await payAndHangUp(SCAN, kept);
    later = WINDOW_SECONDS - 10;
    expect((await buy(SCAN, kept))?.status).toBe(200);

    later = 0;
    const late = await payment(SCAN);
    await payAndHangUp(SCAN, late);
    later = WINDOW_SECONDS + 1;
    expect((await buy(SCAN, late))?.body.paymentError).toBe('authorization_replayed');
  });

  it(`a caller who keeps hanging up gets ${MAX_REPEATS} repeats, and one payment is settled`, async () => {
    const header = await payment(SCORE);
    await payAndHangUp(SCORE, header);
    for (let i = 0; i < MAX_REPEATS + 3; i += 1) {
      const { request, reply } = send(SCORE, header);
      duringHandler = async () => {
        request.destroy();
        await quiet();
      };
      await reply;
      await tick(60);
    }
    duringHandler = async () => {};
    expect(handlerRuns).toBe(1 + MAX_REPEATS);
    expect((await buy(SCORE, header))?.body.paymentError).toBe('authorization_replayed');
    expect(settle).toHaveBeenCalledTimes(1);
  });

  it('of parallel repeats one is answered', async () => {
    const header = await payment(SCAN);
    await payAndHangUp(SCAN, header);
    const replies = await Promise.all(Array.from({ length: 8 }, () => buy(SCAN, header)));
    expect(replies.filter((r) => r?.status === 200)).toHaveLength(1);
    expect(settle).toHaveBeenCalledTimes(1);
  });

  it('an authorization whose first request died before the settlement does not stay "in progress"', async () => {
    const header = await payment(SCAN);
    authorizations.set(nonceOf(header), { path: SCAN.path, payer: null, tx_hash: null, seen: dbNow() });
    expect((await buy(SCAN, header))?.body.paymentError).toBe('settlement_in_progress');
    later = 121;
    expect((await buy(SCAN, header))?.body.paymentError).toBe('authorization_replayed');
  });
});
