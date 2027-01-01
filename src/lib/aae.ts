// Building the authorization envelope MoltGuard signs.
//
// What was here until 2026-10-05, and why it is gone:
//
//   aae.mandate.allowedActions = ['**'];                       // buildDefaultAAE
//   return { mandate: { ...base.mandate, ...override.mandate }, … };   // mergeAAE
//
// Two defects, and they compound. The default mandate permitted every action
// path, and the merge let the caller's envelope win every field it named. So a
// caller sent its own `authorizationEnvelope` in the request body, every field
// of it overwrote ours, and MoltGuard signed the result with its own key. That
// included `validity.issuer` and `validity.holderBinding` — the two fields that
// say who granted the authority and to whom — so a caller could have us attest
// a mandate between two parties of its choosing.
//
// The rule now: validity is ours, and the caller may narrow, never widen.
// Anything wider than the base is refused rather than quietly dropped, because
// a silently discarded field leaves the caller believing it got what it asked
// for.
import { defaultAAE, validate, evaluate } from '@moltrust/aae';
import type { AAE, EvaluationContext, EvaluationResult, ValidationResult } from '@moltrust/aae';
import { MAX_PATTERN_LENGTH, MAX_VALUE_LENGTH, matchesPattern } from './action-pattern.js';

const REVOCATION_BASE = 'https://api.moltrust.ch/revocation';
const DEFAULT_TTL = 86400; // 24h

/**
 * The largest `constraints.duration.ttl` validate() in @moltrust/aae accepts.
 * The library does not export it; docs/invariants/issued-envelope-valid.md has
 * the test that compares the two.
 */
export const MAX_TTL = 604800; // 7 days

/** Refused because the caller asked for more authority than the base grants. */
export class WideningError extends Error {
  constructor(public readonly field: string, detail: string) {
    super(`authorizationEnvelope widens ${field}: ${detail}`);
    this.name = 'WideningError';
  }
}

/**
 * The base envelope for an issued credential.
 *
 * `allowedActions` is a parameter and has no wildcard default of ours. The
 * library's own default is `['*']`, which matches one path segment; the line
 * removed above replaced it with `['**']` so that multi-segment actions such as
 * `commerce/purchase` would match too. That is a widening with no stated
 * purpose, applied to all seven issuers at once.
 *
 * Consequence worth naming: a credential whose action is multi-segment and
 * whose caller states no list will now be denied by evaluate() where it was
 * permitted before. That is fail-closed and it is the point. The callers that
 * need multi-segment actions state them here; no vocabulary is invented for
 * them, because this repository has none to draw on.
 */
export function buildDefaultAAE(
  issuerDid: string,
  holderDid: string,
  ttl = DEFAULT_TTL,
  allowedActions?: string[],
): AAE {
  const aae = defaultAAE(issuerDid, holderDid, `${REVOCATION_BASE}/aae`, ttl);
  if (allowedActions && allowedActions.length > 0) {
    aae.mandate.allowedActions = [...allowedActions];
  }
  return aae;
}

/** Does `pattern` from the base cover `candidate` from the caller? */
function covers(pattern: string, candidate: string): boolean {
  if (pattern === '**' || pattern === candidate) return true;
  // A multi-segment wildcard in the candidate spans any number of segments,
  // so a single-segment pattern never covers it.
  const singleSegment = (s: string) => !s.includes('/') && !s.includes('**');
  if (pattern === '*') return singleSegment(candidate);
  if (pattern.endsWith('/**')) return candidate.startsWith(pattern.slice(0, -2));
  if (pattern.endsWith('/*')) {
    const head = pattern.slice(0, -1);
    return candidate.startsWith(head) && singleSegment(candidate.slice(head.length));
  }
  return false;
}

/**
 * Two list shapes, opposite meanings when the base has none, and the first
 * version of this file treated them the same.
 *
 * A PERMISSION list says what is allowed: `mandate.allowedActions`,
 * `mandate.purpose`. An absent one grants nothing, so a caller introducing one
 * is granting itself authority and is refused.
 *
 * A RESTRICTION list says what the authority is confined to:
 * `mandate.resources`, `scope.jurisdictions`, `obligations.toolAllowlist`. The
 * library's evaluate() enforces each of these only when it is present — see
 * evaluate.js steps 4 and 5, `if (ctx.resource && aae.mandate.resources)` — so
 * an absent one means unrestricted and a caller supplying one narrows. Taking
 * it is correct, and it is spelled out here so the next read does not file it
 * as the same defect twice.
 */
function covered(field: string, base: string[], want: string[]) {
  const loose = want.filter((w) => !base.some((b) => covers(b, w)));
  if (loose.length) throw new WideningError(field, `${loose.join(', ')} not covered by ${base.join(', ')}`);
  return [...want];
}

// Every value below comes from a JSON body. The comparisons that decide
// whether a value widens (`>`, `<`, `.some()`) mean something only for the
// field's own type, and JavaScript answers them for any type: `{} > 10000` and
// `"x" > 10000` are both false. Until 2026-12-19 atMost() read that `false` as
// "not wider", and the object went into the envelope we sign. evaluate() in
// @moltrust/aae then computes `amount > {}`, false again, and the approval and
// step-up branches never fire. So each value is checked for its type first, and
// a value of the wrong type is refused like a widening: the caller asked for
// something we cannot show to be narrower.

const show = (v: unknown) => {
  try { return JSON.stringify(v) ?? String(v); } catch { return String(v); }
};

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** An optional sub-object of the caller's envelope, with known keys only. */
function part(field: string, v: unknown, known: readonly string[]): Record<string, unknown> {
  if (v === undefined) return {};
  if (!isObject(v)) throw new WideningError(field, `${show(v)} is not an object`);
  const extra = Object.keys(v).filter((k) => !known.includes(k));
  if (extra.length) throw new WideningError(field, `unknown ${extra.join(', ')}`);
  return v;
}

function finite(field: string, want: unknown): number | undefined {
  if (want === undefined) return undefined;
  if (typeof want !== 'number' || !Number.isFinite(want)) {
    throw new WideningError(field, `${show(want)} is not a finite number`);
  }
  return want;
}

function strings(field: string, want: unknown): string[] | undefined {
  if (want === undefined) return undefined;
  if (!Array.isArray(want) || !want.every((w) => typeof w === 'string')) {
    throw new WideningError(field, `${show(want)} is not a list of strings`);
  }
  return want;
}

function flag(field: string, want: unknown): boolean | undefined {
  if (want === undefined) return undefined;
  if (typeof want !== 'boolean') throw new WideningError(field, `${show(want)} is not a boolean`);
  return want;
}

/** Absent base grants nothing, so the caller may not introduce a list. */
function permissionList(field: string, base: string[] | undefined, raw: unknown) {
  const want = strings(field, raw);
  if (!want) return base;
  if (!base || base.length === 0) {
    throw new WideningError(field, `the base grants none, so ${want.join(', ')} cannot be added`);
  }
  return covered(field, base, want);
}

/** Absent base means unrestricted, so a list from the caller narrows. */
function restrictionList(field: string, base: string[] | undefined, raw: unknown) {
  const want = strings(field, raw);
  if (!want) return base;
  if (!base) return [...want];
  return covered(field, base, want);
}

/** A number the caller may only move downwards. */
function atMost(field: string, base: number | undefined, raw: unknown) {
  const want = finite(field, raw);
  if (want === undefined) return base;
  if (base !== undefined && want > base) throw new WideningError(field, `${want} > ${base}`);
  return want;
}

/** A number the caller may only move upwards, because higher is stricter. */
function atLeast(field: string, base: number | undefined, raw: unknown) {
  const want = finite(field, raw);
  if (want === undefined) return base;
  if (base !== undefined && want < base) throw new WideningError(field, `${want} < ${base}`);
  return want;
}

/** A value the caller may restate but not change. */
function same<T>(field: string, base: T | undefined, want: unknown): T | undefined {
  if (want === undefined) return base;
  if (base === undefined || want !== base) {
    throw new WideningError(field, `${show(want)} differs from ${show(base)}`);
  }
  return base;
}

/** Weekdays 1..7. A caller's list narrows an absent one and must sit inside a present one. */
function allowedDays(field: string, base: number[] | undefined, want: unknown) {
  if (want === undefined) return base;
  if (!Array.isArray(want) || !want.every((d) => Number.isInteger(d) && d >= 1 && d <= 7)) {
    throw new WideningError(field, `${show(want)} is not a list of weekdays 1..7`);
  }
  const loose = base ? want.filter((d) => !base.includes(d)) : [];
  if (loose.length) throw new WideningError(field, `${loose.join(', ')} not in ${base!.join(', ')}`);
  return [...want] as number[];
}

/** An hour window inside 0..24. The caller's window must sit inside ours. */
function allowedHours(field: string, base: { start: number; end: number } | undefined, raw: unknown) {
  if (raw === undefined) return base;
  const w = part(field, raw, ['start', 'end']);
  const start = finite(`${field}.start`, w.start);
  const end = finite(`${field}.end`, w.end);
  if (start === undefined || end === undefined || start < 0 || end > 24 || start >= end) {
    throw new WideningError(field, `${show(raw)} is not a window inside 0..24`);
  }
  if (base && (start < base.start || end > base.end)) {
    throw new WideningError(field, `${start}-${end} outside ${base.start}-${base.end}`);
  }
  return { start, end };
}

/**
 * Fold the caller's envelope into ours, keeping only what narrows.
 *
 * `validity` is not merged at all. Issuer, holder binding, issue time, expiry
 * and revocation endpoint are statements this service makes; a caller restating
 * them is a caller writing our signature's content.
 */
export function narrowAAE(base: AAE, override?: Partial<AAE>): AAE {
  if (override === undefined || override === null) return base;
  // part() refuses a sub-object of the wrong type and any key not named here,
  // so nothing from the caller reaches the signature unexamined. `validity` is
  // accepted as a key and then ignored, as before.
  const o = part('authorizationEnvelope', override, ['mandate', 'constraints', 'validity']);
  const m = part('mandate', o.mandate,
                 ['purpose', 'allowedActions', 'deniedActions', 'resources', 'delegation']);
  const c = part('constraints', o.constraints, ['duration', 'limits', 'scope', 'obligations']);
  const bm = base.mandate;
  const bc = base.constraints;

  const mandate: AAE['mandate'] = {
    ...bm,
    purpose: permissionList('mandate.purpose', bm.purpose, m.purpose) as AAE['mandate']['purpose'],
    allowedActions: permissionList('mandate.allowedActions', bm.allowedActions, m.allowedActions)!,
    // More denials is narrower, so the two lists are added together.
    deniedActions: [...new Set([...(bm.deniedActions ?? []),
                                ...(strings('mandate.deniedActions', m.deniedActions) ?? [])])],
    resources: restrictionList('mandate.resources', bm.resources, m.resources),
  };
  if (m.delegation !== undefined) {
    const d = part('mandate.delegation', m.delegation,
                   ['allowed', 'maxSubAgents', 'maxDepth', 'attenuationOnly']);
    const bd = bm.delegation;
    // Checked before the AND/OR below, which would otherwise skip them.
    const allowed = flag('delegation.allowed', d.allowed);
    const attenuationOnly = flag('delegation.attenuationOnly', d.attenuationOnly);
    mandate.delegation = {
      allowed: (bd?.allowed ?? false) && allowed === true,
      maxSubAgents: atMost('delegation.maxSubAgents', bd?.maxSubAgents, d.maxSubAgents)!,
      maxDepth: atMost('delegation.maxDepth', bd?.maxDepth, d.maxDepth)!,
      // attenuationOnly true is the stricter setting, so it may only be turned on.
      attenuationOnly: (bd?.attenuationOnly ?? true) || attenuationOnly === true,
    };
  }

  // The caller's sub-objects are not spread: until 2026-12-19 `...c.limits`
  // carried any key, `currency` included, into the signature unchecked.
  const du = part('constraints.duration', c.duration,
                  ['ttl', 'maxSessionDuration', 'allowedDays', 'allowedHours', 'timezone']);
  const li = part('constraints.limits', c.limits,
                  ['autonomousThreshold', 'stepUpThreshold', 'approvalThreshold',
                   'maxTransactionsPerHour', 'currency']);

  const duration: AAE['constraints']['duration'] = {
    ...bc.duration,
    ttl: atMost('constraints.duration.ttl', bc.duration.ttl, du.ttl)!,
  };
  const maxSession = atMost('constraints.duration.maxSessionDuration',
                            bc.duration.maxSessionDuration, du.maxSessionDuration);
  if (maxSession !== undefined) duration.maxSessionDuration = maxSession;
  const days = allowedDays('constraints.duration.allowedDays', bc.duration.allowedDays, du.allowedDays);
  if (days !== undefined) duration.allowedDays = days;
  const hours = allowedHours('constraints.duration.allowedHours', bc.duration.allowedHours,
                             du.allowedHours);
  if (hours !== undefined) duration.allowedHours = hours;
  if (du.timezone !== undefined) {
    if (typeof du.timezone !== 'string') {
      throw new WideningError('constraints.duration.timezone', `${show(du.timezone)} is not a string`);
    }
    // Our hour window is read in our zone; another zone would move it.
    if (bc.duration.timezone !== undefined || bc.duration.allowedHours !== undefined) {
      same('constraints.duration.timezone', bc.duration.timezone, du.timezone);
    } else {
      duration.timezone = du.timezone;
    }
  }

  const limits: AAE['constraints']['limits'] = {
    ...bc.limits,
    autonomousThreshold: atMost('limits.autonomousThreshold', bc.limits.autonomousThreshold,
                                li.autonomousThreshold)!,
    stepUpThreshold: atMost('limits.stepUpThreshold', bc.limits.stepUpThreshold, li.stepUpThreshold)!,
    approvalThreshold: atMost('limits.approvalThreshold', bc.limits.approvalThreshold,
                              li.approvalThreshold)!,
    // The thresholds are amounts in this currency; another one rescales them.
    currency: same('limits.currency', bc.limits.currency, li.currency)!,
  };
  const perHour = atMost('limits.maxTransactionsPerHour', bc.limits.maxTransactionsPerHour,
                         li.maxTransactionsPerHour);
  if (perHour !== undefined) limits.maxTransactionsPerHour = perHour;

  const constraints: AAE['constraints'] = { ...bc, duration, limits };
  if (bc.scope || c.scope !== undefined) {
    const sc = part('constraints.scope', c.scope, ['jurisdictions', 'counterpartyMinScore']);
    constraints.scope = {
      ...bc.scope,
      counterpartyMinScore: atLeast('scope.counterpartyMinScore', bc.scope?.counterpartyMinScore,
                                    sc.counterpartyMinScore),
      jurisdictions: restrictionList('scope.jurisdictions', bc.scope?.jurisdictions, sc.jurisdictions),
    };
  }
  if (bc.obligations || c.obligations !== undefined) {
    const ob = part('constraints.obligations', c.obligations,
                    ['requireHumanApprovalAbove', 'toolAllowlist']);
    constraints.obligations = {
      ...bc.obligations,
      requireHumanApprovalAbove: atMost('obligations.requireHumanApprovalAbove',
                                        bc.obligations?.requireHumanApprovalAbove,
                                        ob.requireHumanApprovalAbove),
      toolAllowlist: restrictionList('obligations.toolAllowlist', bc.obligations?.toolAllowlist,
                                     ob.toolAllowlist),
    };
  }

  // validity stays ours, in full.
  return { mandate, constraints, validity: base.validity };
}

/**
 * The envelope an issuer signs.
 *
 * `ttl` is the lifetime of the credential and sets `validity.expiresAt`. The
 * field `constraints.duration.ttl` cannot hold more than MAX_TTL, so it is cut
 * there. Until 2026-12-23 it was signed uncut, and every verifier that runs
 * validate() refused credentials longer than 7 days. The cut comes after the
 * caller's envelope is folded in: a caller who states 30 days of a 90-day
 * credential widens nothing and is not refused for it.
 */
export function resolveAAE(
  issuerDid: string,
  holderDid: string,
  provided?: Partial<AAE>,
  ttl?: number,
  allowedActions?: string[],
): AAE {
  const aae = narrowAAE(buildDefaultAAE(issuerDid, holderDid, ttl, allowedActions), provided);
  const { duration } = aae.constraints;
  duration.ttl = Math.min(duration.ttl, MAX_TTL);
  return aae;
}

/**
 * Why resolveAAE() would refuse this envelope from the caller, or null. For a
 * route that has to know before it takes a payment.
 */
export function envelopeRefusal(provided: unknown, ttl: number): WideningError | null {
  try {
    resolveAAE('did:web:moltrust.ch', 'did:web:moltrust.ch', provided as Partial<AAE>, ttl);
    return null;
  } catch (e) {
    if (e instanceof WideningError) return e;
    throw e;
  }
}

export function validateAAE(aae: unknown): ValidationResult {
  return validate(aae);
}

/** The envelope or the action cannot be evaluated: wrong type or too long. */
export class EvaluationInputError extends Error {}

/**
 * evaluate() of @moltrust/aae, with the patterns matched here first. The library
 * gets the value `x` and for each list the pattern `x` (one of them matched) or an
 * empty one (none did), so the order of its checks and its reasons stay. Every
 * verdict has to come from this function (docs/invariants/aae-pattern-cost.md).
 */
export function evaluateAAE(aae: AAE, ctx: EvaluationContext): EvaluationResult {
  const action = String(ctx.action);
  const resource = ctx.resource ? String(ctx.resource) : undefined;
  if (action.length > MAX_VALUE_LENGTH || (resource?.length ?? 0) > MAX_VALUE_LENGTH) {
    throw new EvaluationInputError(`action and resource can have at most ${MAX_VALUE_LENGTH} characters`);
  }
  if (!isObject(aae) || !isObject(aae.mandate) || !isObject(aae.constraints)) {
    throw new EvaluationInputError('the envelope needs mandate and constraints');
  }
  let length = 0;
  const resolve = (field: string, raw: unknown, value: string | undefined): string[] => {
    if (!Array.isArray(raw) || !raw.every((p) => typeof p === 'string')) {
      throw new EvaluationInputError(`${field} has to be a list of strings`);
    }
    length += raw.reduce((sum, p) => sum + p.length, 0);
    if (length > MAX_PATTERN_LENGTH) {
      throw new EvaluationInputError(`the patterns of an envelope can have at most ${MAX_PATTERN_LENGTH} characters together`);
    }
    return raw.length && value !== undefined ? [raw.some((p) => matchesPattern(p, value)) ? 'x' : ''] : [];
  };
  const { mandate, constraints } = aae;
  const { obligations } = constraints;
  return evaluate({
    ...aae,
    mandate: {
      ...mandate,
      allowedActions: resolve('mandate.allowedActions', mandate.allowedActions, action),
      deniedActions: mandate.deniedActions && resolve('mandate.deniedActions', mandate.deniedActions, action),
      resources: mandate.resources && resolve('mandate.resources', mandate.resources, resource),
    },
    constraints: {
      ...constraints,
      obligations: obligations && {
        ...obligations,
        toolAllowlist: obligations.toolAllowlist
          && resolve('obligations.toolAllowlist', obligations.toolAllowlist, action),
      },
    },
  }, { ...ctx, action: 'x', resource: resource && 'x' });
}

export type { AAE, EvaluationContext, EvaluationResult, ValidationResult };
