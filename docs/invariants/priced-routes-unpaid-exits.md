# Invariant: a priced route is served unpaid only through a listed exit

Since 2026-12-23. The x402 middleware (`src/middleware/x402.ts`) hands a request
on with `next()`. Each `next()` stands behind one of these conditions, in this
order:

| condition | who gets through | limit |
|---|---|---|
| `!X402_ENABLED` | everyone, x402 switched off | none, by configuration |
| `isFree(path)` | everyone, on a published free path | the route has no price |
| `listPrice === null` | everyone, outside the priced prefixes | the route has no price |
| `coverage.covered` | key of a paid plan | fair use per agent and month |
| `quota.status === 'covered'` | key with a receipt quota | the quota of the account |
| `free.status === 'granted'` | proven identity | free calls per month, cap per network and day |
| `outcome.ok` | payer | paid |
| `prepared.ok && !prepared.submitted` | payer, settled after the answer | paid |

A payment that has been answered before does not come this far: its repeat gets
the kept answer (`paid-answer-lost.md`).

An exit for a caller who does not pay needs a counter with a limit. If the
counter cannot be read, the call is priced. A key that anyone can issue to
themselves, such as one from `POST /hackathon/register`, is not a reason to
skip the payment.

The test `src/invariants/priced-routes-unpaid-exits.test.ts` checks three
things:

1. A key fresh from `POST /hackathon/register` gets the ordinary 402 on every
   route in `X402_PRICES`, and the middleware does not look it up.
2. The conditions in `x402.ts` and the table above are the same list. A new
   exit fails the test until it has a row here with its limit.
3. No file outside `src/routes/hackathon.ts` uses the table `hackathon_keys`.

## Origin

Hackathon keys waived the price of the read routes for 72 hours, without a
limit on the number of calls. The waiver was removed on 2026-12-23 (ops
FIX-ASVS-2, OWASP ASVS 5.0.0 V2.3.2). The monthly free calls
(`src/services/free-tier.ts`) cover trying a route out.
