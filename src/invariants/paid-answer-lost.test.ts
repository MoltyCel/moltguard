// Invariant (docs/invariants/paid-answer-lost.md): one payment buys one answer to
// one request. The answer is kept for an hour, and the same payment with the same
// request gets it again, unchanged. With another request it gets 409.
//
// x402-conformance R20b: the buyer hangs up while the facilitator is settling (ops
// DEFEKT-X402-ANTWORT-VERLOREN-1223).
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AddressInfo } from 'node:net';
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { Hono, type Context } from 'hono';
import { serve } from '@hono/node-server';
import {
  ADMIN_URL, chain, crashHere, db, facilitator, newBuyer, nonceOf, paidAnswer, pass, pay, paymentId,
  preparePaidService, resetPaidService, send, stopPaidService, targetsOf, tick, type Reply, type Target,
} from './paid-service.test.js';

vi.mock('../middleware/x402-id-exists.js', () => ({
  radarMarketExists: async () => true,
  polymarketMarketExists: async () => true,
}));

await preparePaidService('moltguard_answer_test');
const { createX402Middleware } = await import('../middleware/x402.js');
const { issuanceProofPrecheck } = await import('../middleware/issuance-proof.js');
const { X402_PRICES } = await import('../middleware/x402-prices.js');
const { holderProofText, MOLTRUST_AUDIENCE } = await import('../lib/holder-proof.js');
const { __testing } = await import('../services/x402-verify.js');
const pool = (await import('../services/db.js')).default;
__testing.setReceiptWait(300, 20);

// The limits stand here as numbers on purpose: changing them in the code is a
// decision about how long an answer is kept, and has to show up here.
const WINDOW_SECONDS = 3600;
const MAX_RUNS = 6;

/** How often the handler ran. */
let runs = 0;
let duringHandler: () => Promise<void> = async () => {};
const answerOnce = (c: Context): Response => c.json(paidAnswer(runs), 200, { 'X-Own': 'kept' });
let respond = answerOnce;
const handler = async (c: Context) => {
  runs += 1;
  await duringHandler();
  return respond(c);
};
const app = new Hono();
app.use('*', createX402Middleware());
app.all('*', (c) => handler(c));

// The order of src/index.ts, for the routes that take a holder proof. The handler
// uses the proof up, as requireHolderBinding does.
const issuing = new Hono();
issuing.use('*', issuanceProofPrecheck());
issuing.use('*', createX402Middleware());
issuing.all('*', async (c) => {
  const { proof } = await c.req.json();
  await db.query('UPDATE vc_challenges SET used = true WHERE nonce = $1', [proof.nonce]);
  return handler(c);
});

const servers: ReturnType<typeof serve>[] = [];
let port = 0;
let issuingPort = 0;
const listen = (a: Hono) => new Promise<number>((up) => {
  servers.push(serve({ fetch: a.fetch, port: 0, hostname: '127.0.0.1' }, (i: AddressInfo) => up(i.port)));
});
const buy = async (to: Target, header: string, at = port) => (await send(at, to, header).reply)!;

const ROUTES = Object.entries(X402_PRICES);
const targets = (key: string) => targetsOf(key, X402_PRICES[key]);
/** One route that settles before its handler runs, one that settles after. */
const SCAN = 'GET /api/sybil/scan';
const SCORE = 'GET /api/agent/score';

const same = (a: Reply, b: Reply) => {
  expect(b.status).toBe(a.status);
  expect(b.text).toBe(a.text);
  for (const h of ['content-type', 'payment-response', 'x-moltrust-receipt', 'x-moltrust-charged', 'x-own']) {
    expect(b.headers[h], h).toBe(a.headers[h]);
  }
};

describe.skipIf(!ADMIN_URL)('a paid answer', () => {
  beforeAll(async () => {
    port = await listen(app);
    issuingPort = await listen(issuing);
  });
  afterAll(async () => {
    servers.forEach((s) => s.close());
    await pool.end();
    await stopPaidService();
  });
  beforeEach(async () => {
    await resetPaidService();
    runs = 0;
    duringHandler = async () => {};
    respond = answerOnce;
  });

  describe('gets lost on the way', () => {
    it.each(ROUTES)('%s: written and lost, the same payment gets it again, unchanged', async (key, price) => {
      const buyer = newBuyer();
      const { request } = targetsOf(key, price);
      const header = await pay(buyer, price);
      const first = await buy(request, header);
      expect(first.status).toBe(200);
      same(first, await buy(request, header));
      same(first, await buy(request, header));
      expect(runs).toBe(1);
      expect(chain.charges(buyer)).toBe(1);
      expect(facilitator.calls).toBe(1);
    });

    it.each(ROUTES)('%s: the connection closes during the settlement', async (key, price) => {
      const buyer = newBuyer();
      const { request } = targetsOf(key, price);
      const header = await pay(buyer, price);
      const first = send(port, request, header);
      facilitator.during = async () => { first.request.destroy(); await tick(20); };
      expect(await first.reply).toBeNull();
      facilitator.during = async () => {};
      let second = await buy(request, header);
      for (let i = 0; i < 50 && second.body.paymentError === 'settlement_in_progress'; i += 1) {
        await tick(20);
        second = await buy(request, header);
      }
      expect(second.status).toBe(200);
      expect(runs).toBe(1);
      expect(chain.charges(buyer)).toBe(1);
    });

    it('in the middle of being written', async () => {
      const { request } = targets(SCAN);
      const header = await pay(newBuyer(), 0.02);
      const { request: socket, reply } = send(port, request, header);
      duringHandler = async () => { socket.destroy(); await tick(20); };
      expect(await reply).toBeNull();
      await tick(100);
      expect((await buy(request, header)).body.run).toBe(1);
      expect(runs).toBe(1);
    });

    it('the process died after the settlement', async () => {
      const buyer = newBuyer();
      const { request } = targets(SCAN);
      const header = await pay(buyer, 0.02);
      let restore = async () => {};
      duringHandler = async () => { restore = await crashHere(); };
      expect((await buy(request, header)).status).toBe(200);
      duringHandler = async () => {};
      await restore();
      await pass(121);
      expect((await buy(request, header)).status).toBe(200);
      expect(chain.charges(buyer)).toBe(1);
    });
  });

  it.each([SCAN, SCORE])('%s: while the first request runs, the second is told to wait', async (key) => {
    const buyer = newBuyer();
    const { request } = targets(key);
    const header = await pay(buyer, X402_PRICES[key]);
    const early: Reply[] = [];
    const ask = async () => { early.push(await buy(request, header)); };
    facilitator.during = ask;
    duringHandler = ask;
    const first = await buy(request, header);
    expect(first.status).toBe(200);
    expect(early).toHaveLength(2);
    for (const r of early) {
      expect(r.body.paymentError).toBe('settlement_in_progress');
      expect(r.headers['retry-after']).toBe('5');
    }
    duringHandler = async () => {};
    same(first, await buy(request, header));
    expect(runs).toBe(1);
  });

  it.each(ROUTES)('%s: with a changed request the same payment gets 409', async (key, price) => {
    const buyer = newBuyer();
    const { request, changed } = targetsOf(key, price);
    const header = await pay(buyer, price);
    const first = await buy(request, header);
    const other = await buy(changed, header);
    expect(other.status).toBe(409);
    expect(other.body).toMatchObject({ error: 'payment_conflict', charged: false });
    expect(other.headers['x-moltrust-charged']).toBe('no; reason=payment_conflict');
    expect(other.text).not.toContain('"paid"');
    expect(runs).toBe(1);
    expect(chain.charges(buyer)).toBe(1);
    same(first, await buy(request, header));
  });

  it.each(ROUTES)('%s: also when the first answer was never made', async (key, price) => {
    const buyer = newBuyer();
    const { request, changed } = targetsOf(key, price);
    const header = await pay(buyer, price);
    chain.node = 'noReceipts';
    expect((await buy(request, header)).body.paymentError).toBe('settlement_pending');
    chain.node = 'up';
    const before = runs;
    expect((await buy(changed, header)).status).toBe(409);
    expect(runs).toBe(before);
    expect((await buy(request, header)).status).toBe(200);
    expect(chain.charges(buyer)).toBe(1);
  });

  it('a body written differently is the same request', async () => {
    const to: Target = { method: 'POST', path: '/api/molcheck/check', price: 0.01, body: '{"mandate":{},"transaction":{"a":1,"b":2}}' };
    const header = await pay(newBuyer(), 0.01);
    const first = await buy(to, header);
    same(first, await buy({ ...to, body: '{ "transaction": {"b": 2, "a": 1}, "mandate": {} }' }, header));
  });

  it('a settled payment can be collected after the authorization has expired, and the 402 says until when', async () => {
    const buyers = await Promise.all(ROUTES.map(async ([key, price]) => {
      const buyer = newBuyer();
      return { key, buyer, to: targetsOf(key, price).request, header: await pay(buyer, price, { validSeconds: 63 }) };
    }));
    chain.node = 'noReceipts';
    const before = Date.now();
    for (const r of await Promise.all(buyers.map((b) => buy(b.to, b.header)))) {
      expect(r.status).toBe(402);
      expect(r.body.paymentError).toBe('settlement_pending');
      const until = Date.parse(r.body.collectUntil);
      expect(until - before).toBeGreaterThan((WINDOW_SECONDS - 30) * 1000);
      expect(until - before).toBeLessThan((WINDOW_SECONDS + 30) * 1000);
      expect(r.body.paymentErrorDetail).toContain(r.body.collectUntil);
    }
    chain.node = 'up';
    await tick(Math.max(0, before + 4_000 - Date.now())); // less than 60 s are left
    for (const { key, buyer, to, header } of buyers) {
      expect((await buy(to, header)).status, key).toBe(200);
      expect(chain.charges(buyer), key).toBe(1);
    }
    // One that was never seen is refused as before.
    const late = await buy(targets(SCAN).request, await pay(newBuyer(), 0.02, { validSeconds: 50 }));
    expect(late.body.paymentError).toBe('authorization_expired');
  }, 20_000);

  it(`is kept for ${WINDOW_SECONDS} s after the settlement and then deleted`, async () => {
    const { request } = targets(SCAN);
    const header = await pay(newBuyer(), 0.02);
    const first = await buy(request, header);
    await pass(WINDOW_SECONDS - 10);
    same(first, await buy(request, header));
    await pass(20);
    const late = await buy(request, header);
    expect(late.status).toBe(402);
    expect(late.body.paymentError).toBe('authorization_replayed');
    expect(runs).toBe(1);
    // The next payment cleans up. The nonce stays, so the old one stays spent.
    await buy(targets(SCAN).request, await pay(newBuyer(), 0.02));
    const { rows } = await db.query('SELECT answer IS NULL AS gone FROM x402_authorizations WHERE nonce = $1', [nonceOf(header)]);
    expect(rows).toEqual([{ gone: true }]);
  });

  it('a payment served before answers were kept stays spent', async () => {
    const buyer = newBuyer();
    const { request } = targets(SCAN);
    const header = await pay(buyer, 0.02);
    const tx = chain.mine(buyer.address, 20_000n, nonceOf(header));
    await db.query('INSERT INTO x402_authorizations (nonce, payer, path, amount_usdc, tx_hash) VALUES ($1, $2, $3, 0.02, $4)',
      [nonceOf(header), buyer.address.toLowerCase(), request.path, tx]);
    await db.query('INSERT INTO x402_receipts (tx_hash, path, amount_usdc) VALUES ($1, $2, 0.02)', [tx, request.path]);
    expect((await buy(request, header)).body.paymentError).toBe('authorization_replayed');
    expect(runs).toBe(0);
  });

  it('of parallel repeats each gets the one answer', async () => {
    const { request } = targets(SCAN);
    const header = await pay(newBuyer(), 0.02);
    const first = await buy(request, header);
    for (const r of await Promise.all(Array.from({ length: 8 }, () => buy(request, header)))) same(first, r);
    expect(runs).toBe(1);
  });

  it(`a handler that fails after the charge can be asked again, ${MAX_RUNS} times in all`, async () => {
    const buyer = newBuyer();
    const { request } = targets(SCAN);
    const header = await pay(buyer, 0.02);
    respond = (c) => c.json({ error: 'upstream' }, 502);
    expect((await buy(request, header)).status).toBe(502);
    respond = answerOnce;
    expect((await buy(request, header)).status).toBe(200);
    expect(chain.charges(buyer)).toBe(1);

    const other = await pay(buyer, 0.02);
    respond = (c) => c.json({ error: 'upstream' }, 502);
    runs = 0;
    for (let i = 0; i < MAX_RUNS; i += 1) expect((await buy(request, other)).status).toBe(502);
    expect((await buy(request, other)).body.paymentError).toBe('authorization_replayed');
    expect(runs).toBe(MAX_RUNS);
  });

  it('goes to nobody else: another signer of the nonce, a forged signature', async () => {
    const buyer = newBuyer();
    const stranger = newBuyer();
    const { request } = targets(SCAN);
    const header = await pay(buyer, 0.02);
    await buy(request, header);
    const nonce = nonceOf(header);
    const other = await buy(request, await pay(stranger, 0.02, { nonce }));
    expect(other.body.paymentError).toBe('authorization_replayed');
    const forged = await buy(request, await pay(stranger, 0.02, { nonce, from: buyer.address }));
    expect(forged.body.paymentError).toBe('invalid_signature');
    expect(runs).toBe(1);
  });

  // A credential goes only to a caller who also shows something that only the first
  // request carried.
  describe('on an issuance route', () => {
    const keys = generateKeyPairSync('ed25519');
    const did = 'did:moltrust:00000000000000aa';
    const PATH = '/vc/buyer-agent/issue';
    beforeAll(async () => {
      const hex = keys.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');
      await db.query('INSERT INTO agents (did, public_key_hex) VALUES ($1, $2)', [did, hex]);
    });
    const request = async (): Promise<Target> => {
      const nonce = randomBytes(32).toString('hex');
      await db.query(`INSERT INTO vc_challenges (nonce, did, expires_at) VALUES ($1, $2, now() + interval '5 minutes')`, [nonce, did]);
      const text = holderProofText({ purpose: PATH, audience: MOLTRUST_AUDIENCE }, did, nonce);
      const proof = { nonce, signatureB64url: sign(null, Buffer.from(text), keys.privateKey).toString('base64url') };
      return { method: 'POST', path: PATH, price: 5, body: JSON.stringify({ agentDID: did, humanDID: did, spendLimit: 300, proof }) };
    };

    it('the same request gets the credential again, although its proof is used up', async () => {
      const buyer = newBuyer();
      const to = await request();
      const header = await pay(buyer, 5);
      const first = await buy(to, header, issuingPort);
      expect(first.status).toBe(200);
      same(first, await buy(to, header, issuingPort));
      expect(runs).toBe(1);
      expect(chain.charges(buyer)).toBe(1);
    });

    it('the connection closes while the handler works', async () => {
      const buyer = newBuyer();
      const to = await request();
      const header = await pay(buyer, 5);
      const { request: socket, reply } = send(issuingPort, to, header);
      duringHandler = async () => { socket.destroy(); await tick(20); };
      expect(await reply).toBeNull();
      await tick(100);
      expect((await buy(to, header, issuingPort)).status).toBe(200);
      expect(runs).toBe(1);
      expect(chain.charges(buyer)).toBe(1);
    });

    it('the payment alone is not enough: without the first proof it takes the payment identifier', async () => {
      const buyer = newBuyer();
      const id = paymentId();
      const to = await request();
      const header = await pay(buyer, 5, { id });
      const first = await buy(to, header, issuingPort);
      const { proof, ...content } = JSON.parse(to.body!);
      expect(proof).toBeTruthy();
      const copied = JSON.parse(Buffer.from(header, 'base64').toString());
      delete copied.extensions;
      const bare = Buffer.from(JSON.stringify(copied)).toString('base64');
      const without = await buy({ ...to, body: JSON.stringify(content) }, bare, issuingPort);
      expect(without.status).toBe(409);
      expect(without.body).toMatchObject({ error: 'payment_proof_mismatch', charged: false });
      expect(without.text).not.toContain('"paid"');
      same(first, await buy({ ...to, body: JSON.stringify(content) }, header, issuingPort));
      expect(runs).toBe(1);
    });

    it('a fresh proof collects what a crash left behind', async () => {
      const buyer = newBuyer();
      const header = await pay(buyer, 5);
      respond = (c) => c.json({ error: 'upstream' }, 502);
      expect((await buy(await request(), header, issuingPort)).status).toBe(502);
      respond = answerOnce;
      expect((await buy(await request(), header, issuingPort)).status).toBe(200);
      expect(chain.charges(buyer)).toBe(1);
    });
  });
});
