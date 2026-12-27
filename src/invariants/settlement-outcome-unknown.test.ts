// Invariant (docs/invariants/settlement-outcome-unknown.md): while it is not known
// whether a payment went through, it is kept, the chain is asked, and the buyer is
// not offered a new one.
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AddressInfo } from 'node:net';
import { Hono } from 'hono';
import { serve } from '@hono/node-server';
import {
  ADMIN_URL, chain, crashHere, db, facilitator, newBuyer, nonceOf, offersPayment, paidAnswer, pass, pay,
  preparePaidService, resetPaidService, send, stopPaidService, targetsOf, type Target,
} from './paid-service.test.js';

vi.mock('../middleware/x402-id-exists.js', () => ({
  radarMarketExists: async () => true,
  polymarketMarketExists: async () => true,
}));

await preparePaidService('moltguard_outcome_test');
const { createX402Middleware } = await import('../middleware/x402.js');
const { X402_PRICES } = await import('../middleware/x402-prices.js');
const { __testing } = await import('../services/x402-verify.js');
const pool = (await import('../services/db.js')).default;
__testing.setReceiptWait(300, 20);

let runs = 0;
const app = new Hono();
app.use('*', createX402Middleware());
app.all('*', (c) => { runs += 1; return c.json(paidAnswer(runs)); });

let server: ReturnType<typeof serve>;
let port = 0;
const buy = async (to: Target, header: string) => (await send(port, to, header).reply)!;

const ROUTES = Object.entries(X402_PRICES);
const SCAN = 'GET /api/sybil/scan';
const target = (key = SCAN) => targetsOf(key, X402_PRICES[key]).request;

describe.skipIf(!ADMIN_URL)('the outcome of a settlement is unknown', () => {
  let log: ReturnType<typeof vi.spyOn>;
  beforeAll(() => new Promise<void>((up) => {
    server = serve({ fetch: app.fetch, port: 0, hostname: '127.0.0.1' }, (i: AddressInfo) => { port = i.port; up(); });
  }));
  afterAll(async () => {
    server.close();
    await pool.end();
    await stopPaidService();
  });
  beforeEach(async () => {
    await resetPaidService();
    runs = 0;
    log = vi.spyOn(console, 'warn').mockImplementation(() => {});
  });
  afterEach(() => log.mockRestore());

  /** The first answer tells the buyer to come back with the same payment and offers no other. */
  const expectHeld = (r: Awaited<ReturnType<typeof buy>>) => {
    expect(r.status).toBe(503);
    expect(r.body.error).toBe('settlement_unknown');
    expect(Number(r.headers['retry-after'])).toBeGreaterThan(0);
    expect(r.headers['x-moltrust-charged']).toBe('unknown');
    expect(offersPayment(r)).toBe(false);
  };

  describe.each([
    ['it charged and stayed silent', 'settleThenHang'],
    ['it charged and answered 500', 'settleThen500'],
    ['it charged and reported a failure with the transaction', 'settleThenTimedOut'],
  ] as const)('%s', (_name, mode) => {
    it.each(ROUTES)('%s: the buyer gets the answer for the one charge', async (key, price) => {
      const buyer = newBuyer();
      const { request } = targetsOf(key, price);
      const header = await pay(buyer, price);
      facilitator.mode = mode;
      const first = await buy(request, header);
      facilitator.mode = 'settle';
      // The chain knows at once, so the first request may already be answered.
      const answer = first.status === 200 ? first : await buy(request, header);
      expect(offersPayment(first)).toBe(false);
      expect(answer.status).toBe(200);
      expect(answer.body.answer).toBe('paid');
      const settlement = JSON.parse(Buffer.from(String(answer.headers['payment-response']), 'base64').toString());
      expect(settlement.transaction).toBe(chain.transfers[0].tx);
      expect(chain.charges(buyer)).toBe(1);
      expect(facilitator.calls).toBe(1);
    });
  });

  it.each(ROUTES)('%s: the process died before the facilitator answered', async (key, price) => {
    const buyer = newBuyer();
    const { request } = targetsOf(key, price);
    const header = await pay(buyer, price);
    facilitator.mode = 'settleThenHang';
    let restore = async () => {};
    facilitator.during = async () => { restore = await crashHere(); };
    await buy(request, header);
    facilitator.mode = 'settle';
    facilitator.during = async () => {};
    await restore();

    // Straight after the restart the dead request still counts as running.
    const early = await buy(request, header);
    expect(early.body.paymentError).toBe('settlement_in_progress');
    await pass(121);
    const late = await buy(request, header);
    expect(late.status, late.text.slice(0, 200)).toBe(200);
    expect(chain.charges(buyer)).toBe(1);
  });

  it('the answer of the facilitator stops in the middle', async () => {
    const buyer = newBuyer();
    const to = target();
    const header = await pay(buyer, 0.02);
    facilitator.mode = 'settleThenStall';
    expect((await buy(to, header)).status).toBe(200);
    expect(chain.charges(buyer)).toBe(1);
  });

  it('writes a line to the log, with the payment and without its signature', async () => {
    const header = await pay(newBuyer(), 0.02);
    facilitator.mode = 'hang';
    await buy(target(), header);
    const lines = log.mock.calls.map((c: unknown[]) => String(c[0])).filter((l: string) => l.includes('outcome unknown'));
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain(nonceOf(header));
    expect(lines[0]).toContain('did not answer within');
    expect(lines[0]).not.toContain(JSON.parse(Buffer.from(header, 'base64').toString()).payload.signature);
  });

  it('nothing was charged yet: the payment is kept, and the repeat settles it', async () => {
    const buyer = newBuyer();
    const to = target();
    const header = await pay(buyer, 0.02);
    facilitator.mode = 'hang';
    expectHeld(await buy(to, header));
    expect((await db.query('SELECT 1 FROM x402_authorizations')).rowCount).toBe(1);
    facilitator.mode = 'settle';
    expect((await buy(to, header)).status).toBe(200);
    expect(chain.charges(buyer)).toBe(1);
  });

  it('the transaction lands later: the refusal of a second submission does not free the payment', async () => {
    const buyer = newBuyer();
    const to = target();
    const header = await pay(buyer, 0.02);
    // Our node does not know the transaction yet.
    facilitator.mode = 'settleThenHang';
    chain.lagging = true;
    expectHeld(await buy(to, header));
    facilitator.mode = 'settle';
    expectHeld(await buy(to, header)); // the facilitator says "already used"
    chain.lagging = false;
    expect((await buy(to, header)).status).toBe(200);
    expect(chain.charges(buyer)).toBe(1);
  });

  it('the chain cannot be read: even a refused payment is kept until it can', async () => {
    const header = await pay(newBuyer(), 0.02);
    const to = target();
    facilitator.mode = 'refuse';
    chain.node = 'down';
    expectHeld(await buy(to, header));
    chain.node = 'up';
    facilitator.mode = 'settle';
    expect((await buy(to, header)).status).toBe(200);
  });

  it('refused, and unused on the chain: the payment is free again and a new one is offered', async () => {
    const header = await pay(newBuyer(), 0.02);
    const to = target();
    facilitator.mode = 'refuse';
    const r = await buy(to, header);
    expect(r.status).toBe(402);
    expect(r.body.paymentError).toBe('settlement_rejected');
    expect(offersPayment(r)).toBe(true);
    expect((await db.query('SELECT 1 FROM x402_authorizations')).rowCount).toBe(0);
    facilitator.mode = 'settle';
    expect((await buy(to, header)).status).toBe(200);
  });

  it('expired and never used: only now a new payment is offered', async () => {
    const header = await pay(newBuyer(), 0.02, { validSeconds: 62 });
    const to = target();
    facilitator.mode = 'hang';
    expectHeld(await buy(to, header));
    // Too close to the end for another submission, not yet past it.
    await db.query('UPDATE x402_authorizations SET valid_before = extract(epoch FROM now()) - 10');
    expectHeld(await buy(to, header));
    await db.query('UPDATE x402_authorizations SET valid_before = extract(epoch FROM now()) - 300');
    const now = Date.now();
    vi.useFakeTimers({ now: now + 300_000, toFake: ['Date'] });
    const r = await buy(to, header).finally(() => vi.useRealTimers());
    expect(r.status).toBe(402);
    expect(r.body.paymentError).toBe('authorization_expired');
    expect(offersPayment(r)).toBe(true);
    expect((await db.query('SELECT 1 FROM x402_authorizations')).rowCount).toBe(0);
  });

  describe('a nonce that is used on the chain does not buy an answer', () => {
    it('when the transfer has been credited as a deposit', async () => {
      const buyer = newBuyer();
      const to = target();
      const header = await pay(buyer, 0.02);
      facilitator.mode = 'settleThenHang';
      chain.lagging = true;
      expectHeld(await buy(to, header));
      await db.query(`INSERT INTO x402_receipts (tx_hash, path, amount_usdc) VALUES ($1, 'credits/deposit', 0.02)`, [chain.transfers[0].tx]);
      chain.lagging = false;
      const r = await buy(to, header);
      expect(r.status).toBe(402);
      expect(r.body.paymentError).toBe('authorization_replayed');
      expect(runs).toBe(0);
    });

    it('when it was used long before it was presented here', async () => {
      const buyer = newBuyer();
      const header = await pay(buyer, 0.02);
      chain.mine(buyer.address, 20_000n, nonceOf(header), 3_600);
      const r = await buy(target(), header);
      expect(r.status).not.toBe(200);
      expect(runs).toBe(0);
    });

    it('when the transfer was smaller than the price', async () => {
      const buyer = newBuyer();
      const to = target();
      const header = await pay(buyer, 0.02);
      facilitator.during = async () => { chain.mine(buyer.address, 1n, nonceOf(header)); };
      facilitator.mode = 'settle';
      const r = await buy(to, header);
      expect(r.status).toBe(402);
      expect(r.body.paymentError).toBe('insufficient_payment');
      expect(runs).toBe(0);
    });
  });
});
