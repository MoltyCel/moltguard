// Invariant (docs/invariants/payment-identifier.md): requests of one payer to one
// route under one `payment-identifier` are one purchase, whatever they are signed
// with. It is charged and carried out once; with other content it is refused.
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AddressInfo } from 'node:net';
import { Hono } from 'hono';
import { serve } from '@hono/node-server';
import {
  ADMIN_URL, chain, db, facilitator, newBuyer, offersPayment, paidAnswer, pass, pay, paymentId, preparePaidService,
  resetPaidService, send, stopPaidService, targetsOf, tick, type Reply, type Target,
} from './paid-service.test.js';

vi.mock('../middleware/x402-id-exists.js', () => ({
  radarMarketExists: async () => true,
  polymarketMarketExists: async () => true,
}));

await preparePaidService('moltguard_identifier_test');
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
const buy = async (to: Target, header?: string) => (await send(port, to, header).reply)!;
const ROUTES = Object.entries(X402_PRICES);
const SCAN = 'GET /api/sybil/scan';

describe.skipIf(!ADMIN_URL)('the payment-identifier extension', () => {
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
  });

  it.each(ROUTES)('%s: the 402 offers it, in header and body', async (key, price) => {
    const r = await buy(targetsOf(key, price).request);
    expect(r.status).toBe(402);
    const inHeader = JSON.parse(Buffer.from(String(r.headers['payment-required']), 'base64').toString());
    for (const payload of [inHeader, r.body]) {
      expect(payload.extensions['payment-identifier']).toMatchObject({ info: { required: false }, schema: { type: 'object' } });
    }
  });

  it.each(ROUTES)('%s: signed anew under the same id, the buyer gets the first answer and is not charged', async (key, price) => {
    const buyer = newBuyer();
    const { request } = targetsOf(key, price);
    const id = paymentId();
    const first = await buy(request, await pay(buyer, price, { id }));
    const second = await buy(request, await pay(buyer, price, { id }));
    expect(second.status).toBe(200);
    expect(second.text).toBe(first.text);
    expect(second.headers['payment-response']).toBe(first.headers['payment-response']);
    expect(chain.charges(buyer)).toBe(1);
    expect(runs).toBe(1);
  });

  it.each(ROUTES)('%s: other content under the same id gets 409', async (key, price) => {
    const buyer = newBuyer();
    const { request, changed } = targetsOf(key, price);
    const id = paymentId();
    await buy(request, await pay(buyer, price, { id }));
    const other = await buy(changed, await pay(buyer, price, { id }));
    expect(other.status).toBe(409);
    expect(other.body).toMatchObject({ error: 'payment_identifier_conflict', charged: false });
    expect(chain.charges(buyer)).toBe(1);
    expect(runs).toBe(1);
  });

  it.each(ROUTES)('%s: sent twice at the same time, it is charged and carried out once', async (key, price) => {
    const buyer = newBuyer();
    const { request } = targetsOf(key, price);
    const id = paymentId();
    const headers = [await pay(buyer, price, { id }), await pay(buyer, price, { id })];
    facilitator.during = () => tick(150) as Promise<void>;
    const replies = await Promise.all(headers.map((h) => buy(request, h)));
    const waiting = replies.filter((r) => r.status !== 200);
    expect(replies.length - waiting.length).toBe(1);
    expect(waiting[0].body.paymentError).toBe('settlement_in_progress');
    expect(waiting[0].headers['retry-after']).toBe('5');
    expect(chain.charges(buyer)).toBe(1);
    expect(runs).toBe(1);
    const texts = await Promise.all(headers.map(async (h) => (await buy(request, h)).text));
    expect(new Set([...texts, replies.find((r) => r.status === 200)!.text]).size).toBe(1);
  });

  describe('when the outcome of the first payment is unknown', () => {
    const lose = async (): Promise<{ buyer: ReturnType<typeof newBuyer>; to: Target; id: string; first: Reply }> => {
      const buyer = newBuyer();
      const to = targetsOf(SCAN, 0.02).request;
      const id = paymentId();
      facilitator.mode = 'settleThenHang';
      chain.lagging = true;
      const first = await buy(to, await pay(buyer, 0.02, { id, validSeconds: 120 }));
      expect(first.status).toBe(503);
      facilitator.mode = 'settle';
      return { buyer, to, id, first };
    };

    it('a new signature is not charged while the first one can still go through', async () => {
      const { buyer, to, id } = await lose();
      const second = await buy(to, await pay(buyer, 0.02, { id }));
      expect(second.status).toBe(503);
      expect(second.body.error).toBe('settlement_unknown');
      expect(offersPayment(second)).toBe(false);
      expect(facilitator.calls).toBe(1);
      chain.lagging = false;
      expect((await buy(to, await pay(buyer, 0.02, { id }))).status).toBe(200);
      expect(chain.charges(buyer)).toBe(1);
    });

    it('once the first one has expired unused, the new one pays', async () => {
      const buyer = newBuyer();
      const to = targetsOf(SCAN, 0.02).request;
      const id = paymentId();
      facilitator.mode = 'hang';
      expect((await buy(to, await pay(buyer, 0.02, { id }))).status).toBe(503);
      facilitator.mode = 'settle';
      await db.query('UPDATE x402_authorizations SET valid_before = extract(epoch FROM now()) - 300');
      expect((await buy(to, await pay(buyer, 0.02, { id }))).status).toBe(200);
      expect(chain.charges(buyer)).toBe(1);
    });
  });

  it('is scoped to payer and route', async () => {
    const id = paymentId();
    const { request } = targetsOf(SCAN, 0.02);
    const [a, b] = [newBuyer(), newBuyer()];
    expect((await buy(request, await pay(a, 0.02, { id }))).status).toBe(200);
    expect((await buy(request, await pay(b, 0.02, { id }))).status).toBe(200);
    expect((await buy(targetsOf('GET /api/agent/detail', 0.01).request, await pay(a, 0.01, { id }))).status).toBe(200);
    expect(runs).toBe(3);
  });

  it('gives nothing to somebody who knows the id and forges the payer', async () => {
    const buyer = newBuyer();
    const id = paymentId();
    const { request } = targetsOf(SCAN, 0.02);
    await buy(request, await pay(buyer, 0.02, { id }));
    const forged = await buy(request, await pay(newBuyer(), 0.02, { id, from: buyer.address }));
    expect(forged.status).toBe(402);
    expect(forged.body.paymentError).toBe('invalid_signature');
    expect(facilitator.calls).toBe(1);
  });

  it('is free again an hour after the settlement', async () => {
    const buyer = newBuyer();
    const id = paymentId();
    const { request, changed } = targetsOf(SCAN, 0.02);
    await buy(request, await pay(buyer, 0.02, { id }));
    await pass(3601);
    expect((await buy(changed, await pay(buyer, 0.02, { id }))).status).toBe(200);
    expect(chain.charges(buyer)).toBe(2);
  });

  it.each(['short', 'x'.repeat(129), 'white space in the id', 'ümlaut-ümlaut-ümlaut'])('refuses the id %j uncharged', async (id) => {
    const r = await buy(targetsOf(SCAN, 0.02).request, await pay(newBuyer(), 0.02, { id }));
    expect(r.status).toBe(400);
    expect(r.body).toMatchObject({ error: 'invalid_payment_identifier', charged: false });
    expect(facilitator.calls).toBe(0);
  });
});
