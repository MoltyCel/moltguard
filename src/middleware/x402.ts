import type { Context, Next, MiddlewareHandler } from 'hono';
import {
  X402_PRICES, X402_FREE_PATHS, matchPriceKey, normalizePath, isUnderPricedPrefix, addressParamProblem,
  idParamProblem, ID_PARAM_ROUTES,
} from './x402-prices.js';
import { radarMarketExists, polymarketMarketExists } from './x402-id-exists.js';
import { hasRoute, isPricedRoutePath, noRoute } from './x402-route.js';
import { staleRadarStore } from '../lib/radar-fresh.js';
import {
  verifyPayment, preparePayment, SETTLEMENT_IN_PROGRESS, SETTLEMENT_UNKNOWN, type Delivery, type VerifyOutcome,
} from '../services/x402-verify.js';
import { answerRepeat, answerToKeep } from './x402-repeat.js';
import { PAYMENT_IDENTIFIER_OFFER } from '../services/x402-request.js';
import {
  SETTLE_AFTER_ANSWER, EMPTY_HIT_VAR, buildReceiptCore, finalizeReceipt, encodeReceiptHeader, type ReceiptCore,
} from '../services/x402-receipt.js';
import { buildPaymentRequirements, buildResourceInfo } from '../services/x402-authorization.js';
import { buildExtensions } from '../services/x402-bazaar.js';
import { withMoltrustExtension, attestationLink } from '../services/x402-moltrust-ext.js';
import { gateFor, type Decision } from './moltrust-gate.js';
import { gateBlock, parseOperatorDid } from './gate-invite.js';
import { recordGateDecision } from '../services/gateLog.js';
import { paymentAddress } from '../paymentAddress.js';
import { CONFIG } from '../config.js';
import { planCovers, FAIR_USE_PER_AGENT_MONTH } from '../services/plan-coverage.js';
import { molcheckBodyProblem } from '../services/molcheck.js';
import { chargeFromQuota, QUOTA_COVERED_PRICE_KEYS } from '../services/evidence-quota.js';
import {
  walletIdentity, gateIdentity, apiKeyIdentity, consumeFreeCall, releaseFreeCall, freeTierBlock,
  networkOf, monthReset, type FreeOutcome, type Identity,
} from '../services/free-tier.js';
import { getClientIp } from './clientIp.js';
import { logInternal } from '../lib/internal-error.js';
import { HEADER_PROOF } from './moltrust-gate.js';
import { INTERNAL_PAID_HEADER, internalToken, isInternallyPaid } from './x402-internal-paid.js';

/** Why a payment did not unlock the request; `txHash` when it was settled anyway. */
type PaymentFailure = { reason: string; detail: string; txHash?: string; collectUntil?: string };
type PaidOutcome = Extract<VerifyOutcome, { ok: true }>;

/** Routes that mint a signed credential — never covered by a plan or a free call. */
const CREDENTIAL_ISSUANCE = [
  '/vc/skill/issue',
  '/vc/prediction/issue',
  '/vc/buyer-agent/issue',
  '/vc/travel-agent/issue',
  '/api/credential/issue',
];

export function isCredentialIssuance(path: string): boolean {
  return CREDENTIAL_ISSUANCE.some((p) => path === p || path.startsWith(p + '/'));
}

declare module 'hono' {
  interface ContextVariableMap {
    /** Set on a request paid on-chain: the address the payment came from, or null if unknown. */
    x402_payer: string | null;
    /** Set before this middleware where only one wallet may pay (issuance-proof.ts). */
    x402_expected_payer: string;
    /**
     * Set before this middleware where the last refusals need work a made-up
     * payment must not cause (issuance-proof.ts). Runs once the payment has been
     * checked and before it is settled; an answer refuses the request uncharged.
     */
    x402_before_settle: () => Promise<Response | null>;
  }
}

const X402_ENABLED = process.env.X402_ENABLED === 'true';

// --- MolTrust discount ----------------------------------------------------
//
// A caller that proves a MolTrust identity and a score of at least 50 pays 20 %
// less. A discount rather than a gate, deliberately: the first measurement of
// whether verification is worth anything must not cost a single sale. Nobody is
// turned away, the price moves.
//
// allowWithheld stays false. An agent we have never evaluated gets the full
// price — a withheld score is not a low score, and it is not a reason to charge
// less either.
//
// allowTrackRecord is true, and it is the way in for an agent that has just
// arrived. Phase 2 withholds a score under three endorsers, and no agent in the
// registry has three, so for the first eleven months of this gate the discount
// was unreachable by anyone who was not already us: 643 priced requests, zero
// discounts. An anchored TrackRecordCredential over a bound Base wallet stands
// in for the score. It costs the agent a wallet with its own history, which is
// what a throwaway identity does not have.
const GATE_MIN_SCORE = Number(process.env.MOLTRUST_GATE_MIN_SCORE ?? 50);
const GATE_DISCOUNT = Number(process.env.MOLTRUST_GATE_DISCOUNT ?? 0.20);
const GATE_JWKS_PATH = process.env.MOLTRUST_JWKS_PATH ?? '/etc/moltrust/jwks.json';
// On unless explicitly switched off, because here the whole point is to reach
// agents that cannot have a score yet. The library default is the other way
// round; a host that has not thought about it should not be opted in.
const GATE_ALLOW_TRACK_RECORD = process.env.MOLTRUST_GATE_ALLOW_TRACK_RECORD !== 'false';
// Whoever runs this gate, named as the referrer in the 402 invitation. Unset
// or malformed means no invitation; see gate-invite.ts for why there is no
// fallback.
const GATE_OPERATOR_DID = parseOperatorDid(process.env.MOLTRUST_GATE_OPERATOR_DID);

/** Share of priced requests that earned the discount. Read by /health. */
export const gateStats = {
  priced: 0,
  discounted: 0,
  // Split by which requirement carried the allow. Without it the first track
  // record and the first real score look identical in the counter, and the
  // question the discount was built to answer — is a track record worth a
  // discount — has no number behind it.
  discountedVia: { score: 0, track_record: 0 } as Record<string, number>,
  denied: {} as Record<string, number>,
  // 402s that went out carrying an invitation. Since start; the daily figure
  // comes from gate_decisions.invited.
  invited: 0,
  get share(): number {
    return this.priced === 0 ? 0 : Number((this.discounted / this.priced).toFixed(4));
  },
};

/**
 * Built once, at startup, so a missing or malformed key set is a boot failure
 * rather than a surprise at request time. If it cannot be built the discount is
 * simply never granted — everyone pays full price, which is the behaviour
 * before this existed.
 */
function buildDiscountGate(): ((m: string, p: string, h: Record<string, string | undefined>) => Decision) | null {
  try {
    const decide = gateFor({
      minScore: GATE_MIN_SCORE,
      allowWithheld: false,
      allowTrackRecord: GATE_ALLOW_TRACK_RECORD,
      jwks: GATE_JWKS_PATH,
    });
    console.log(`[x402] MolTrust discount active: ${Math.round(GATE_DISCOUNT * 100)} % at score >= ${GATE_MIN_SCORE}`
      + `${GATE_ALLOW_TRACK_RECORD ? ', or with an anchored track record' : ''}`);
    return decide;
  } catch (err) {
    console.warn(`[x402] MolTrust discount inactive — ${(err as Error).message}. `
      + 'Full price for everyone; drop a JWKS at MOLTRUST_JWKS_PATH to enable it.');
    return null;
  }
}

function getPrice(method: string, path: string): number | null {
  // The matcher lives in x402-prices.ts because the bazaar catalogue needs the
  // same answer keyed the same way. A bare startsWith once matched
  // "/api/agent/score-free" against "/api/agent/score" — the boundary check is
  // in matchPriceKey now, in one place rather than two.
  const key = matchPriceKey(method, path);
  return key === null ? null : X402_PRICES[key];
}

function isFree(path: string): boolean {
  for (const freePath of X402_FREE_PATHS) {
    if (path === freePath || path.startsWith(freePath + '/') || path.startsWith(freePath + '?')) return true;
  }
  // Root path is always free
  if (path === '/' || path === '') return true;
  return false;
}

/**
 * x402 v2 payment middleware.
 *
 * When X402_ENABLED=true, paid endpoints return 402 Payment Required
 * unless a valid PAYMENT-SIGNATURE (v2) or X-PAYMENT (v1 compat) header is present.
 *
 * The 402 response includes the x402 v2 payment details so clients
 * (including x402-compatible agents) can auto-pay.
 *
 * Ref: x402.org/writing/x402-v2-launch
 */
export function createX402Middleware(): MiddlewareHandler {
  if (!X402_ENABLED) {
    console.log('[x402] Disabled (X402_ENABLED != true) — all endpoints freely accessible (Early Access)');
    return async (_c: Context, next: Next) => next();
  }

  console.log('[x402] ENABLED (v2) — paid endpoints will return 402 without valid payment');
  const discountGate = buildDiscountGate();
  if (GATE_OPERATOR_DID) {
    console.log(`[x402] 402 invitation active, referrer ${GATE_OPERATOR_DID}`);
  } else {
    console.log(`[x402] 402 invitation inactive — MOLTRUST_GATE_OPERATOR_DID ${
      process.env.MOLTRUST_GATE_OPERATOR_DID ? 'is not a did:moltrust identifier' : 'is not set'}`);
  }
  // Whether the upstream-paid path is open. Never the token itself.
  console.log(`[x402] upstream-paid path ${internalToken() ? 'active' : 'inactive (MOLTGUARD_INTERNAL_TOKEN unset or too short)'}`);

  return async (c: Context, next: Next) => {
    // HEAD on a priced route makes the offer GET makes and stops there
    // (docs/invariants/priced-head.md). The answer has no body, so a payment, a
    // plan key or a free call on it is not read: nothing may be charged or
    // counted for an answer that is not delivered.
    const isHead = c.req.method === 'HEAD';
    const method = isHead ? 'GET' : c.req.method;

    // The router matches a decoded path; the price table was consulted with the
    // raw one. The two agree until a caller writes a character as %XX, and then
    // the handler for /api/agent/score runs while the table is asked about
    // /api/%61gent/score, finds nothing, and the request leaves through the
    // `no price = free` branch below. Decode once, here, and price the same
    // path the route was chosen by.
    let path: string;
    try {
      path = normalizePath(new URL(c.req.url).pathname);
    } catch {
      // An escape that does not decode cannot be priced, and guessing at what
      // the caller meant is how the mismatch started.
      return c.json({ error: 'Bad Request', detail: 'malformed percent-encoding in path' }, 400);
    }

    // Free endpoints: always pass through
    if (isFree(path)) return next();

    // Determine price for this endpoint
    const listPrice = getPrice(method, path);
    if (listPrice === null) {
      // An absent price used to mean free everywhere in the service. Under a
      // priced prefix that is the wrong default: a path the table does not
      // recognise is the case this middleware exists for, and the caller is
      // standing in a part of the tree that costs money. Outside those
      // prefixes nothing is for sale and free stays free.
      //
      // OPTIONS is exempt: the CORS preflight carries no payment header by
      // definition and answering it with 402 breaks browser clients.
      if (method !== 'OPTIONS' && isUnderPricedPrefix(path)) {
        if (!isPricedRoutePath(c.req.path) && !hasRoute(c, method)) return noRoute(c, false);
        return c.json({
          error: 'Payment Required',
          detail: 'no price is published for this path — use a documented endpoint',
          documentation: 'https://api.moltrust.ch/.well-known/x402.json',
        }, 402);
      }
      return next();
    }

    // A request its handler will refuse is not quoted and never settled. The
    // handlers answer an unusable address with 400, but only after this
    // middleware has asked for money: /api/agent/detail/0 got a 402, and a
    // buyer who paid it would have been charged for the 400 (X402-1106). The
    // bare route template keeps its 402 for the crawlers that read prices from
    // it, but a payment sent against it is refused here, before settlement.
    const addressCheck = addressParamProblem(matchPriceKey(method, path), path);
    const paymentPresented = !isHead
      && Boolean(c.req.header('PAYMENT-SIGNATURE') || c.req.header('X-PAYMENT'));
    // A payment that has been here before is answered from what is known about
    // it. The checks below are for a request that has not been paid for yet.
    if (paymentPresented) {
      const repeat = await answerRepeat(c, method, path, matchPriceKey(method, path)!);
      if (repeat) return repeat;
    }
    if (addressCheck === 'invalid' || (addressCheck === 'template' && paymentPresented)) {
      const segment = path.slice(path.lastIndexOf('/') + 1);
      return c.json({
        error: 'invalid_address',
        message: 'The path must end in a 0x wallet address (0x followed by 40 hex characters), '
          + 'as in /guard/api/agent/detail/<address>. No payment was requested or taken.',
        received: segment.slice(0, 100),
        documentation: 'https://api.moltrust.ch/.well-known/x402.json',
      }, 400);
    }

    // The same for the routes that take a market or condition id (X402-FIX). A
    // buyer paid 0.01 USDC twice for /api/market/check/0 and got a 400 each
    // time. An id of the wrong form is refused here; a well-formed id whose
    // market does not exist is refused too, before anything is quoted or
    // settled. If Polymarket cannot be asked, a paid request is not settled.
    const idKey = matchPriceKey(method, path);
    const idCheck = idParamProblem(idKey, path);
    if (idCheck === 'invalid' || (idCheck === 'template' && paymentPresented)) {
      const segment = path.slice(path.lastIndexOf('/') + 1);
      return c.json({
        error: 'invalid_market_id',
        message: `The path must end in ${ID_PARAM_ROUTES[idKey as string].expects}. `
          + 'No payment was requested or taken.',
        received: segment.slice(0, 100),
        documentation: 'https://api.moltrust.ch/.well-known/x402.json',
      }, 400);
    }
    // The price is looked up for the tidied path, the router takes the path as it
    // was sent. Where no handler answers, there is nothing to sell
    // (docs/invariants/priced-path-has-route.md).
    if (!hasRoute(c, method)) return noRoute(c, paymentPresented);
    if (idCheck === 'ok') {
      const id = path.slice(path.lastIndexOf('/') + 1);
      let known: boolean | null = true;
      if (idKey === 'GET /radar/market') {
        const stale = await staleRadarStore();
        if (stale) return c.json(stale, 503);
        known = await radarMarketExists(id);
      }
      if (idKey === 'GET /api/market/check') known = await polymarketMarketExists(id);
      if (known === false) {
        return c.json({
          error: 'unknown_market',
          message: 'No market with this id is known. No payment was requested or taken.',
          received: id.slice(0, 100),
        }, 404);
      }
      if (known === null && paymentPresented) {
        return c.json({
          error: 'market_lookup_unavailable',
          message: 'The market could not be looked up right now. The payment was not settled; try again later.',
        }, 503);
      }
    }

    // Already paid upstream (MG-PAID): moltrust-api has taken the buyer's
    // payment through AWS Marketplace and calls this route with the shared
    // internal token. Only the three address routes, only with a well-formed
    // address, only on an exact token match; anything else falls through to
    // the usual pricing below. See x402-internal-paid.ts.
    if (addressCheck === 'ok'
        && isInternallyPaid(matchPriceKey(method, path), c.req.header(INTERNAL_PAID_HEADER), internalToken())) {
      c.header('X-MolTrust-Charged', 'no; reason=paid_upstream');
      return next();
    }

    // MolCheck reads a body its handler may refuse. The route settles after
    // its answer, so a refusal would not be charged anyway, but the check still
    // runs here first: a body that would be refused is answered before a nonce
    // is claimed or a signature checked. The crawler's unpaid probe (empty
    // body) still gets its 402.
    if (paymentPresented && matchPriceKey(method, path) === 'POST /api/molcheck/check') {
      const problem = molcheckBodyProblem(await c.req.text());
      if (problem) return c.json({ error: problem.error, message: problem.message }, problem.status);
    }

    // The MolTrust discount. Evaluated before anything is quoted, so the 402
    // challenge advertises the price this caller will actually be charged —
    // quoting one number and settling another is how a facilitator ends up
    // rejecting a payment for an obligation we never advertised.
    let price = listPrice;
    let gate: Decision | null = null;
    if (discountGate) {
      gateStats.priced += 1;
      // The method as sent: a gate proof is signed over it.
      gate = discountGate(c.req.method, path, c.req.header());
      if (gate.allowed) {
        price = Number((listPrice * (1 - GATE_DISCOUNT)).toFixed(6));
        gateStats.discounted += 1;
        const door = gate.via ?? 'score';
        gateStats.discountedVia[door] = (gateStats.discountedVia[door] ?? 0) + 1;
        c.set('moltrust_did', gate.did);
        c.set('moltrust_discount', GATE_DISCOUNT);
      } else {
        // Counted by reason, because the mix is the finding: mostly
        // attestation_missing means agents have not heard of this; mostly
        // score_withheld means they have, and are too new to qualify.
        gateStats.denied[gate.reason] = (gateStats.denied[gate.reason] ?? 0) + 1;
      }
    }

    // Written once the request has left, with whether a 402 invitation went
    // out, and never awaited: the price the caller is about to be quoted is
    // already settled, and a slow database must not reach a request path built
    // to make no network call at all. Writing at the decision instead would
    // count a paid request as invited when no 402 was ever sent.
    const logGate = (invited: boolean) => {
      if (!gate) return;
      recordGateDecision({
        did: gate.did ?? null,
        path,
        amount: Math.round(price * 1_000_000),
        reason: gate.reason,
        // The sentence behind the reason. Without it every verification
        // failure reads as `attestation_invalid` and the row cannot say
        // whether the token was malformed, signed by an unknown key, or a
        // governance payload presented at a gate that does not accept one.
        detail: gate.detail,
        via: gate.allowed ? (gate.via ?? 'score') : null,
        invited,
        net: networkOf(getClientIp(c)),
      });
    };

    // The ways past the price without a payment are listed, each with its limit,
    // in docs/invariants/priced-routes-unpaid-exits.md. A key that anyone can
    // issue to themselves (POST /hackathon/register) is none of them.
    const apiKey = isHead ? '' : c.req.header('X-API-Key') ?? c.req.header('x-api-key') ?? '';

    // A paid MolTrust plan (Base, Scale) covers the read checks up to a
    // fair-use cap per agent and month; see services/plan-coverage.ts. Never
    // credential issuance. A payment header wins: a caller who pays is not
    // counted against the plan.
    if (apiKey && !isCredentialIssuance(path) && !c.req.header('PAYMENT-SIGNATURE')
        && !c.req.header('X-PAYMENT')) {
      const coverage = await planCovers(apiKey);
      if (coverage.covered) {
        c.set('moltrust_plan_payer', coverage.payerRef);
        c.header('X-MolTrust-Plan', `covered; calls-this-month=${coverage.callsThisMonth}; fair-use=${FAIR_USE_PER_AGENT_MONTH}`);
        logGate(false);
        return next();
      }
      if (coverage.reason === 'fair_use') {
        c.header('X-MolTrust-Plan', `fair-use-reached; fair-use=${FAIR_USE_PER_AGENT_MONTH}`);
      }
    }

    // A key with an account pays MolCheck from its receipt quota instead of per
    // call (ops BELEG-ZAEHLUNG-1216, services/evidence-quota.ts). Checked after
    // the agent plan, so Base and Scale keep their coverage, and before the free
    // calls, which the quota is far larger than. The body is checked first: a
    // body the handler refuses must not use up a receipt. Used up on Free
    // without a card, or a lookup that fails: priced per call as before, and the
    // 402 names the next step.
    const quotaPriceKey = matchPriceKey(method, path);
    if (apiKey && !paymentPresented && quotaPriceKey && QUOTA_COVERED_PRICE_KEYS.has(quotaPriceKey)) {
      const raw = await c.req.text();
      const problem = molcheckBodyProblem(raw);
      if (problem) return c.json({ error: problem.error, message: problem.message }, problem.status);
      const quota = await chargeFromQuota(apiKey, quotaPriceKey, raw);
      if (quota.status === 'covered') {
        c.header('X-MolTrust-Charged', 'no; reason=receipt_quota');
        if (quota.used !== null && quota.limit !== null) {
          c.header('X-MolTrust-Evidence-Used', String(quota.used));
          c.header('X-MolTrust-Evidence-Limit', String(quota.limit));
        }
        if (quota.plan) c.header('X-MolTrust-Evidence-Plan', quota.plan);
        logGate(false);
        return next();
      }
      if (quota.status === 'exhausted') {
        c.header('X-MolTrust-Evidence-Quota', 'exhausted');
        if (quota.upgrade) c.header('X-MolTrust-Evidence-Upgrade', quota.upgrade);
      }
    }

    // Free calls (ops ADOPT-2-FREETIER): FREE_CALLS_PER_MONTH per proven
    // identity, capped per network and day; see services/free-tier.ts. A
    // payment header wins, as with a plan: whoever pays is not counted. An
    // anonymous request reaches no lookup and no write here and is priced
    // exactly as before. Any counter failure is `unavailable` and priced.
    let free: FreeOutcome;
    if (paymentPresented || isHead) {
      free = { status: 'not_checked', remaining: null, resetAt: monthReset() };
    } else if (isCredentialIssuance(path)) {
      free = { status: 'not_covered', remaining: 0, resetAt: monthReset() };
    } else {
      free = await decideFree();
    }
    if (free.status === 'granted') {
      c.header('X-MolTrust-Free-Tier', `granted; remaining=${free.remaining}; reset=${free.resetAt}`);
      c.header('X-MolTrust-Charged', 'no; reason=free_tier');
      logGate(false);
      try {
        await next();
      } catch (err) {
        if (free.rowId) await releaseFreeCall(free.rowId);
        throw err;
      }
      // A refusal or an empty hit is not charged on the paid path, so it does
      // not use up a free call either.
      const status = c.res.status;
      if (free.rowId && (status < 200 || status > 299 || c.get(EMPTY_HIT_VAR))) {
        await releaseFreeCall(free.rowId);
      }
      return;
    }

    async function decideFree(): Promise<FreeOutcome> {
      const wallet = await walletIdentity(method, path, (n) => c.req.header(n));
      let identity: Identity | null = wallet.present ? wallet.identity : null;
      identity = identity ?? gateIdentity(gate, c.req.header(HEADER_PROOF));
      if (!identity && apiKey) {
        try {
          identity = await apiKeyIdentity(apiKey);
        } catch (err) {
          return {
            status: 'unavailable', remaining: null, resetAt: monthReset(),
            detail: `free-call identity lookup unavailable (${(err as Error).name}); the call is priced as usual`,
          };
        }
      }
      if (!identity) {
        if (wallet.present && !wallet.identity) {
          return { status: 'invalid_proof', remaining: null, resetAt: monthReset(), detail: wallet.detail };
        }
        return { status: 'anonymous', remaining: 0, resetAt: monthReset() };
      }
      const network = networkOf(getClientIp(c));
      if (!network) {
        return {
          status: 'unavailable', remaining: null, resetAt: monthReset(), identity,
          detail: 'the caller network could not be determined; the call is priced as usual',
        };
      }
      return consumeFreeCall({
        identity, net: network, path, priceKey: matchPriceKey(method, path) ?? `${method} ${path}`,
        listAmount: Math.round(listPrice! * 1_000_000),
      });
    }

    // Check payment header — v2 first, then v1 backward compat
    const v2Header = c.req.header('PAYMENT-SIGNATURE') ?? c.req.header('payment-signature') ?? '';
    const v1Header = c.req.header('X-PAYMENT') ?? c.req.header('x-payment') ?? '';
    const paymentHeader = isHead ? '' : v2Header || v1Header;
    const protocolVersion = v2Header ? 'v2' : v1Header ? 'v1' : null;

    // The 402, as a value: the normal path sends it with c.json, the
    // settle-after-answer path builds a Response from it when settlement fails
    // after the handler has already answered.
    const paymentRequired = (failure: PaymentFailure | null) => {
      // The x402 object, built once and sent twice: base64 in the header, and
      // bare at the top level of the body.
      //
      // The header carried the literal string "true". Every automated x402 index
      // reads it, fails to base64-decode it, and skips every check that follows —
      // CDP's validator reports 21 of 25 checks skipped for that one reason, and
      // the bazaar extension we built is never looked at. The catalogue was empty
      // because of a five-character header, not because of anything in the body.
      // Plus the small `moltrust` entry (ops ADOPT-6-NUDGE): free allowance
      // and attestation route, the same for every caller, dropped when it
      // would take the header past HEADER_BUDGET (the 502 of 2026-12-13).
      // Challenge only; settlement rebuilds from buildExtensions().
      const payload = withMoltrustExtension({
        x402Version: 2,
        resource: buildResourceInfo(method, path),
        // Same function the settle call uses. Written out separately, the
        // challenge and the settlement terms drift, and the facilitator then
        // rejects a payment for an obligation we never advertised.
        accepts: [buildPaymentRequirements(path, price, CONFIG.network, paymentAddress())],
        // Discovery. The catalogue entry is written at settlement, not here,
        // but a facilitator only catalogues what the challenge advertised —
        // omit this and the endpoint stays unfindable however often it is
        // paid for.
        // `payment-identifier` is offered here only: what the facilitator gets
        // is built from buildExtensions() alone.
        extensions: { ...buildExtensions(method, path), ...PAYMENT_IDENTIFIER_OFFER },
      }, isCredentialIssuance(path));

      // What the gate decided, next to the price it produced, and on
      // `attestation_missing` the invitation to register. Body only: the
      // PAYMENT-REQUIRED header is the x402 object and nothing else.
      const block = gate ? gateBlock(gate, GATE_OPERATOR_DID) : null;
      if (block?.invite) gateStats.invited += 1;
      logGate(Boolean(block?.invite));

      const help = attestationLink(gate?.reason);
      return {
        status: 402 as const,
        headers: {
          'PAYMENT-REQUIRED': Buffer.from(JSON.stringify(payload)).toString('base64'),
          ...(help ? { Link: help } : {}),
          // Settled but not yet readable, or still being settled by an
          // earlier request: the same request again collects it.
          ...(failure?.txHash || failure?.reason === SETTLEMENT_IN_PROGRESS ? { 'Retry-After': '5' } : {}),
        },
        body: {
          error: 'Payment Required',
          ...(failure ? { paymentError: failure.reason, paymentErrorDetail: failure.detail } : {}),
          // The transaction that already paid for this request. Present only
          // when money has moved; do not pay again, repeat the request.
          ...(failure?.txHash ? { paymentTransaction: failure.txHash } : {}),
          ...(failure?.collectUntil ? { collectUntil: failure.collectUntil } : {}),
          ...(block ? { moltrustGate: block } : {}),
          // Free calls left for this caller, when they reset, and the free
          // attestation that earns the discount. Body only, like moltrustGate.
          freeTier: freeTierBlock(free),
          // Bare at the top level, as the spec's own example and every indexed
          // peer do it.
          ...payload,
          // The old nested copy, kept for one release. Our own payment script
          // reads body.x402, and so may anyone who integrated against it.
          // Deprecated: read the top level instead.
          x402: payload,
        },
      };
    };

    // Nobody knows yet whether the money moved. A 402 would invite the buyer to
    // sign another payment, so this answer carries no offer
    // (docs/invariants/settlement-outcome-unknown.md).
    const outcomeUnknown = (failure: PaymentFailure) => {
      logGate(false);
      return {
        status: 503 as const,
        headers: { 'Retry-After': '10', 'X-MolTrust-Charged': 'unknown' },
        body: { error: SETTLEMENT_UNKNOWN, message: failure.detail },
      };
    };
    const refusal = (failure: PaymentFailure | null) =>
      (failure?.reason === SETTLEMENT_UNKNOWN ? outcomeUnknown(failure) : paymentRequired(failure));

    // The settlement receipt, as both specs define it: base64 JSON of the
    // SettleResponse, in PAYMENT-RESPONSE for v2 and X-PAYMENT-RESPONSE for v1.
    // Without it a buyer has paid and cannot say which transaction paid for
    // what it received.
    const settlementHeader = (outcome: PaidOutcome): [string, string] => [
      protocolVersion === 'v1' ? 'X-PAYMENT-RESPONSE' : 'PAYMENT-RESPONSE',
      Buffer.from(JSON.stringify({
        success: true,
        transaction: outcome.txHash,
        network: CONFIG.network,
        ...(outcome.payer ? { payer: outcome.payer } : {}),
      })).toString('base64'),
    ];

    const paid = (outcome: PaidOutcome) => {
      c.set('x402_protocol_version', protocolVersion);
      c.set('x402_tx_hash', outcome.txHash);
      // The address the payment came from, for a handler that binds its
      // subject to the payer (POST /api/credential/issue).
      c.set('x402_payer', outcome.payer);
    };

    /** What the handler of a settle-after-answer route answered, and the receipt it is good for. */
    const readAnswer = async (): Promise<{ json: unknown; core: ReceiptCore | null }> => {
      let json: unknown;
      try {
        json = JSON.parse(await c.res.clone().text());
      } catch {
        json = null;
      }
      return { json, core: buildReceiptCore(priceKey!, { path, body: await c.req.text() }, json) };
    };

    /** The answer is rewritten once, with the receipt at the top level of the body and in a header. */
    const attachReceipt = (outcome: PaidOutcome, json: unknown, core: ReceiptCore) => {
      const receipt = finalizeReceipt(core, { tx: outcome.txHash, block: outcome.block, network: CONFIG.network });
      const { status } = c.res;
      const headers = new Headers(c.res.headers);
      headers.delete('content-length');
      headers.set(...settlementHeader(outcome));
      headers.set('X-MolTrust-Receipt', encodeReceiptHeader(receipt));
      headers.set('X-MolTrust-Charged', 'yes');
      c.res = undefined;
      c.res = new Response(JSON.stringify({ ...(json as Record<string, unknown>), receipt }), { status, headers });
    };

    /**
     * Store the finished answer before it is sent. From here on it does not
     * matter whether it arrives. Without a 2xx there is nothing to keep, and the
     * payment stays open for the next repeat.
     */
    const keep = async (delivery: Delivery | undefined) => {
      if (!delivery) return;
      try {
        const answer = await answerToKeep(c.res);
        if (answer) await delivery.keep(answer);
        else await delivery.giveUp();
      } catch (err) {
        // The answer still goes out. A repeat runs the handler again.
        logInternal('x402 answer store', err);
        await delivery.giveUp();
      }
    };

    /** Once the money is here: run the handler and keep what it answers. Returns why not, if not. */
    const answerPaid = async (outcome: VerifyOutcome): Promise<PaymentFailure | null> => {
      if (outcome.ok) {
        const { delivery } = outcome;
        if (delivery && !(await delivery.begin())) {
          return {
            reason: 'authorization_replayed',
            detail: `The request paid for in ${outcome.txHash} has failed too often and is not tried again.`,
          };
        }
        paid(outcome);
        c.header(...settlementHeader(outcome));
        logGate(false);
        try {
          await next();
        } catch (err) {
          await delivery?.giveUp();
          throw err;
        }
        if (SETTLE_AFTER_ANSWER.has(priceKey!) && c.res.ok) {
          const { json, core } = await readAnswer();
          if (core) attachReceipt(outcome, json, core);
        }
        await keep(delivery);
        return null;
      }
      return outcome;
    };

    let failure: PaymentFailure | null = null;
    const priceKey = matchPriceKey(method, path);
    const body = paymentHeader && method !== 'GET' ? await c.req.text() : '';
    if (paymentHeader && priceKey !== null && SETTLE_AFTER_ANSWER.has(priceKey)) {
      // Settle after a successful answer (X402-DOOR, round 1). The handler runs
      // on a prechecked payment, and the money only moves once it has answered
      // 2xx with real data. Hono has not sent anything yet when next() returns,
      // so a failed settlement can still replace the answer with a 402.
      const prepared = await preparePayment(paymentHeader, price, path, paymentAddress(), method, body);
      if (prepared.ok && !prepared.submitted) {
        // The headers the response had before the handler ran (CORS and the
        // like). A replacement 402 starts from these, so nothing the handler
        // added travels with it.
        const baseHeaders = new Headers(c.res.headers);
        try {
          await next();
        } catch (err) {
          await prepared.release();
          throw err;
        }

        const answer = c.res;
        const notCharged = async (reason: string) => {
          await prepared.release();
          // The handler's answer goes out unchanged, with one header saying
          // why nothing was charged. Copied rather than mutated in place: a
          // Response's headers can be immutable.
          const headers = new Headers(answer.headers);
          headers.set('X-MolTrust-Charged', `no; reason=${reason}`);
          c.res = undefined;
          c.res = new Response(answer.body, { status: answer.status, statusText: answer.statusText, headers });
          logGate(false);
        };
        if (answer.status < 200 || answer.status > 299) {
          await notCharged(`status; status=${answer.status}`);
          return;
        }
        if (c.get(EMPTY_HIT_VAR)) {
          await notCharged('empty');
          return;
        }
        const { json, core } = await readAnswer();
        if (!core) {
          // A 2xx without what a real answer of this endpoint always carries
          // is treated like an empty hit.
          await notCharged('empty');
          return;
        }

        let outcome: VerifyOutcome;
        try {
          outcome = await prepared.commit();
        } catch (err) {
          // Whether the money moved is not known here, so no release and no offer.
          const id = logInternal('x402 settlement', err);
          outcome = {
            ok: false, reason: SETTLEMENT_UNKNOWN,
            detail: `The settlement was interrupted. Repeat the same request with the same payment header. Reference: ${id}`,
          };
        }
        if (outcome.ok) {
          paid(outcome);
          attachReceipt(outcome, json, core);
          await keep(outcome.delivery);
          logGate(false);
          return;
        }

        // Settlement failed after the handler answered: the answer is
        // discarded unread and the caller gets the refusal.
        const { status, headers: challengeHeaders, body: challenge } = refusal(outcome);
        const headers = new Headers(baseHeaders);
        headers.delete('content-length');
        headers.set('Content-Type', 'application/json');
        for (const [k, v] of Object.entries(challengeHeaders)) headers.set(k, v);
        c.res = undefined;
        c.res = new Response(JSON.stringify(challenge), { status, headers });
        return;
      }
      failure = prepared.ok ? await answerPaid(await prepared.commit()) : prepared;
      if (!failure) return;
    } else if (paymentHeader) {
      const beforeSettle = c.get('x402_before_settle');
      let outcome: VerifyOutcome;
      if (beforeSettle) {
        const prepared = await preparePayment(
          paymentHeader, price, path, paymentAddress(), method, body, c.get('x402_expected_payer'));
        // A payment an earlier request has submitted is past refusing.
        if (prepared.ok && !prepared.submitted) {
          let refused: Response | null;
          try {
            refused = await beforeSettle();
          } catch (err) {
            await prepared.release();
            throw err;
          }
          if (refused) {
            await prepared.release();
            logGate(false);
            return refused;
          }
        }
        outcome = prepared.ok ? await prepared.commit() : prepared;
      } else {
        outcome = await verifyPayment(
          paymentHeader, price, path, paymentAddress(), method, c.get('x402_expected_payer'), body);
      }
      failure = await answerPaid(outcome);
      if (!failure) return;
    }

    const { status, headers: challengeHeaders, body: challenge } = refusal(failure);
    for (const [k, v] of Object.entries(challengeHeaders)) c.header(k, v);
    return c.json(challenge, status);
  };
}
