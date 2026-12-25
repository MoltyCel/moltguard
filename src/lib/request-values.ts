// Type and range checks for request values that reach a comparison or a
// signed credential (class K4, ops KLASSEN-SWEEP-1219, 19.12.2026).
//
// JavaScript answers `<` and `>` for any type: `{} < 1` and `{} > 90` are both
// false, NaN compares false against everything, and JSON.parse turns 1e309 into
// Infinity, which JSON.stringify later writes as null. A range check written as
// `v < min || v > max` therefore lets every non-number through. Each helper
// here checks the type first and returns a message fit for a 400 instead of
// throwing, so a route can answer before anything is signed.
//
// lib/aae.ts has the same kind of checks for the authorization envelope; they
// throw WideningError, which means "wider than the base", so they are not
// reused for plain request fields.

export type Checked<T> = { ok: true; value: T } | { ok: false; message: string };

const ok = <T>(value: T): Checked<T> => ({ ok: true, value });
const no = (message: string): { ok: false; message: string } => ({ ok: false, message });

// A plain decimal number, as it may arrive in a query string.
const DECIMAL = /^-?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?$/;

export interface NumberRange {
  min?: number;
  max?: number;
  integer?: boolean;
  /** Accept a decimal string as well (query parameters, older clients). */
  fromString?: boolean;
}

/** A finite number inside the range, or the reason it is not. */
export function finiteNumber(field: string, raw: unknown, range: NumberRange = {}): Checked<number> {
  let v: unknown = raw;
  if (range.fromString && typeof raw === 'string') {
    v = DECIMAL.test(raw.trim()) ? Number(raw.trim()) : NaN;
  }
  if (typeof v !== 'number' || !Number.isFinite(v)) {
    return no(`${field} must be a finite number`);
  }
  if (range.integer && !Number.isInteger(v)) return no(`${field} must be an integer`);
  if (range.min !== undefined && v < range.min) return no(`${field} must be at least ${range.min}`);
  if (range.max !== undefined && v > range.max) return no(`${field} must be at most ${range.max}`);
  return ok(v);
}

/** The message for the first value outside its range, or null. Fields absent from `values` are skipped. */
export function firstRangeError(values: Record<string, unknown>,
                                ranges: Record<string, NumberRange>): string | null {
  for (const [field, range] of Object.entries(ranges)) {
    if (!(field in values)) continue;
    const r = finiteNumber(field, values[field], range);
    if (!r.ok) return r.message;
  }
  return null;
}

// The numeric fields MoltGuard signs into Buyer and Travel agent credentials.
// validDays keeps its earlier 1..90; the others had no check at all. A count of
// 0 is refused because the travel service reads 0 as "use the default of 10".
export const AGENT_CREDENTIAL_RANGES: Record<string, NumberRange> = {
  validDays: { integer: true, min: 1, max: 90 },
  maxTransactionsPerDay: { integer: true, min: 1, max: 10_000 },
  hotelMaxStarRating: { integer: true, min: 1, max: 5 },
  advanceBookingDays: { integer: true, min: 0, max: 365 },
};

/** A non-empty list of non-empty strings. */
export function stringList(field: string, raw: unknown): Checked<string[]> {
  if (!Array.isArray(raw) || raw.length === 0) return no(`${field} must be a non-empty array`);
  if (!raw.every((s) => typeof s === 'string' && s.length > 0)) {
    return no(`${field} must contain strings only`);
  }
  return ok(raw as string[]);
}

// Longest validity a reseller authorization may ask for. expires_at becomes the
// JWS exp, the credential's expirationDate and the envelope ttl.
export const RESELLER_MAX_HORIZON_MS = 730 * 86_400_000; // 2 years

/**
 * authorized_skus and expires_at of POST /salesguard/reseller/authorize, checked before signing.
 * A past expires_at is how a brand ends an authorization, so it stays allowed.
 */
export function resellerTerms(skus: unknown, expiresAt: unknown, now: Date): Checked<{ skus: string[]; expiry: Date }> {
  const s = stringList('authorized_skus', skus);
  if (!s.ok) return s;
  const e = instantUntil('expires_at', expiresAt, now, RESELLER_MAX_HORIZON_MS);
  if (!e.ok) return e;
  return ok({ skus: s.value, expiry: e.value });
}

// RFC 3339 date-time with an explicit offset. A date-only value or one without
// an offset is read in the server's local zone by Date, so it is refused.
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i;

/** An RFC 3339 instant at most `maxAheadMs` after `now`. A past one is allowed. */
export function instantUntil(field: string, raw: unknown, now: Date, maxAheadMs: number): Checked<Date> {
  if (typeof raw !== 'string' || !RFC3339.test(raw)) {
    return no(`${field} must be an RFC 3339 date-time with offset, e.g. 2027-01-31T00:00:00Z`);
  }
  const t = Date.parse(raw);
  if (!Number.isFinite(t)) return no(`${field} is not a valid date-time`);
  if (t - now.getTime() > maxAheadMs) {
    return no(`${field} must lie at most ${Math.round(maxAheadMs / 86_400_000)} days ahead`);
  }
  return ok(new Date(t));
}
