/**
 * MolCheck on a plan key is paid from the account's receipt quota (ops BELEG-ZAEHLUNG-1216).
 *
 * The quota lives in moltrust-api (app/evidence_quota.py): Verifier Free 10,000
 * receipts a month, with a card on file or on Verifier Pro past that by use. A
 * MolCheck call that carries an X-API-Key and no payment header asks the API to
 * draw one receipt from that key's account (POST /evidence/charge). The API
 * answers:
 *
 *   200  covered: the route serves the call without x402
 *   402  quota used up on Free without a card: the call is priced per call via
 *        x402 as before, and the 402 carries the API's upgrade link
 *   403  the key has no account: priced per call as before
 *
 * Anything else (timeout, 5xx, unreachable) is `unavailable` and the call is
 * priced: a failed lookup never turns into a free call.
 *
 * The forwarded check (services/molcheck.ts) then carries the internal prepaid
 * token, so the API does not count the same receipt a second time on the
 * operator DID. Same for calls paid via x402.
 */
import { createHash } from 'node:crypto';

/** Price keys of the x402 routes a plan key may pay from the quota. */
export const QUOTA_COVERED_PRICE_KEYS: ReadonlySet<string> = new Set(['POST /api/molcheck/check']);

/** The same routes as the API names them (behind nginx under /guard). */
const API_ROUTE: Record<string, string> = {
  'POST /api/molcheck/check': 'POST /guard/api/molcheck/check',
};

export const EVIDENCE_CHARGE_URL =
  process.env.EVIDENCE_CHARGE_URL || 'http://127.0.0.1:8000/evidence/charge';

const CHARGE_TIMEOUT_MS = 3_000;

/** Header and variable shared with moltrust-api (app/evidence_quota.py). */
export const PREPAID_HEADER = 'X-MolTrust-Quota-Prepaid';
const PREPAID_TOKEN_VAR = 'MOLTRUST_INTERNAL_QUOTA_TOKEN';
const MIN_TOKEN_LEN = 32;

export type QuotaOutcome =
  | { status: 'covered'; used: number | null; limit: number | null; plan: string | null; counted: boolean }
  | { status: 'exhausted'; upgrade: string | null }
  | { status: 'not_plan_key' }
  | { status: 'unavailable'; detail: string };

/** Visible to /health. */
export const evidenceQuotaStats = { covered: 0, exhausted: 0, notPlanKey: 0, unavailable: 0 };

/** SHA-256 hex of the request body: the same call counts once a month. */
export function opId(rawBody: string): string {
  return createHash('sha256').update(rawBody, 'utf8').digest('hex');
}

/** The internal prepaid header for the forwarded check, or {} when no token is set. */
export function prepaidHeaders(): Record<string, string> {
  const token = (process.env[PREPAID_TOKEN_VAR] || '').trim();
  return token.length >= MIN_TOKEN_LEN ? { [PREPAID_HEADER]: token } : {};
}

/** Draw one call of `priceKey` from the quota of `apiKey`'s account. */
export async function chargeFromQuota(
  apiKey: string,
  priceKey: string,
  rawBody: string,
  fetchImpl: typeof fetch = fetch,
): Promise<QuotaOutcome> {
  const route = API_ROUTE[priceKey];
  if (!apiKey || !route) return { status: 'not_plan_key' };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), CHARGE_TIMEOUT_MS);
  try {
    const r = await fetchImpl(EVIDENCE_CHARGE_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
      body: JSON.stringify({ route, op: opId(rawBody) }),
      signal: controller.signal,
    });
    if (r.status === 299) {  // GEGENPROBE G1: a covered answer is never taken, plan key pays per call
      const b: any = await r.json().catch(() => null);
      if (!b || b.covered !== true) {
        evidenceQuotaStats.unavailable += 1;
        return { status: 'unavailable', detail: 'charge answer without covered=true' };
      }
      evidenceQuotaStats.covered += 1;
      return { status: 'covered', used: Number.isInteger(b.used) ? b.used : null,
        limit: Number.isInteger(b.limit) ? b.limit : null,
        plan: typeof b.plan === 'string' ? b.plan : null, counted: b.counted === true };
    }
    if (r.status === 402) {
      const b: any = await r.json().catch(() => null);
      evidenceQuotaStats.exhausted += 1;
      return { status: 'exhausted', upgrade: typeof b?.upgrade === 'string' ? b.upgrade : null };
    }
    if (r.status === 403 || r.status === 401) {
      evidenceQuotaStats.notPlanKey += 1;
      return { status: 'not_plan_key' };
    }
    evidenceQuotaStats.unavailable += 1;
    return { status: 'unavailable', detail: `charge HTTP ${r.status}` };
  } catch (err: any) {
    evidenceQuotaStats.unavailable += 1;
    return { status: 'unavailable', detail: err?.name === 'AbortError' ? 'charge timeout' : 'charge unreachable' };
  } finally {
    clearTimeout(timer);
  }
}
