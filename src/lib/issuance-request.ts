// What a request to a paid issuance route has to look like, decided from the
// body alone (docs/invariants/issuance-refused-before-charge.md).
//
// x402 settles these routes before the handler runs. The precheck
// (middleware/issuance-proof.ts) reads a request with the functions below before
// anything is settled, and the handler reads it again with the same function, so
// the two cannot disagree. A new check on the body goes in here, not into the
// handler: there it would run after the payment.
import { envelopeRefusal } from './aae.js';
import { AGENT_CREDENTIAL_RANGES, firstRangeError } from './request-values.js';
import { refusePlatform } from '../services/prediction-platform.js';
import { githubRepo, parseSkillUrl, SKILL_URL_RULE } from '../services/skillFetch.js';
import type { Traveler } from '../schemas/TravelAgentCredential.js';

/** Why a body is refused. Every one of these is answered with 400. */
export type RequestProblem = { error: string; message: string; field?: string };
export type ParsedRequest<T> = { ok: true; value: T } | { ok: false; problem: RequestProblem };

type Body = Record<string, any>;
type TrustLevel = 'basic' | 'verified' | 'premium';

const DAY = 86_400;
/** Lifetime of a VerifiedSkillCredential. */
export const SKILL_CREDENTIAL_DAYS = 90;
/** Lifetime of a PredictionTrackCredential, as in routes/prediction.ts. */
const PREDICTION_CREDENTIAL_DAYS = 90;

const refuse = (error: string, message: string, field?: string): { ok: false; problem: RequestProblem } =>
  ({ ok: false, problem: { error, message, ...(field ? { field } : {}) } });

/** JSON allows null, a list or a number where an object is meant. */
const asObject = (body: unknown): Body =>
  (typeof body === 'object' && body !== null && !Array.isArray(body) ? body : {}) as Body;

const isText = (v: unknown): v is string => typeof v === 'string' && v !== '';

/**
 * The caller's envelope, folded into ours exactly as the issuer does it later.
 * Until 2026-12-25 one that asked for too much was charged and answered with 500.
 */
function envelopeProblem(envelope: unknown, days: number) {
  const widening = envelopeRefusal(envelope, days * DAY);
  return widening && refuse('envelope_refused', widening.message, widening.field);
}

const TRUST_LEVELS: readonly unknown[] = ['basic', 'verified', 'premium'];

/** The checks the buyer and the travel agent credential share. */
function agentLimitsProblem(limits: Body, spendLimit: unknown) {
  if (typeof spendLimit !== 'number' || !Number.isFinite(spendLimit) || spendLimit <= 0) {
    return refuse('invalid_field', 'spendLimit must be a positive finite number');
  }
  // Every number here is signed into the credential, so its type is checked
  // before its range: `{} < 1` and `{} > 90` are both false (class K4).
  const bad = firstRangeError(limits, AGENT_CREDENTIAL_RANGES);
  return bad ? refuse('invalid_field', bad) : null;
}

export function skillIssueRequest(raw: unknown): ParsedRequest<{
  authorDID: string; repositoryUrl: string; authorizationEnvelope: any; proof: any;
}> {
  const { authorDID, repositoryUrl, authorizationEnvelope, proof } = asObject(raw);
  if (!isText(authorDID)) {
    return refuse('missing_field', 'authorDID is required (a DID registered at MolTrust with a public key)');
  }
  if (!isText(repositoryUrl)) return refuse('missing_field', 'repositoryUrl is required (GitHub URL)');
  try {
    // On github.com the path has to name a repository; fetchSkillMd() refuses
    // anything else without asking GitHub.
    if (parseSkillUrl(repositoryUrl).hostname === 'github.com' && !githubRepo(repositoryUrl)) {
      return refuse('invalid_url', 'repositoryUrl must name a GitHub repository, https://github.com/<owner>/<repository>');
    }
  } catch {
    return refuse('invalid_url', SKILL_URL_RULE);
  }
  return envelopeProblem(authorizationEnvelope, SKILL_CREDENTIAL_DAYS)
    ?? { ok: true, value: { authorDID, repositoryUrl, authorizationEnvelope, proof } };
}

export function buyerIssueRequest(raw: unknown): ParsedRequest<{
  agentDID: string; humanDID: string; spendLimit: number; currency: string; validDays: number;
  categories: string[] | null; merchants: string[] | null; maxTransactionsPerDay: number;
  trustLevel: TrustLevel; authorizationEnvelope: any; proof: any;
}> {
  const {
    agentDID, humanDID, spendLimit = 300, currency = 'USDC', validDays = 7, categories = null, merchants = null,
    maxTransactionsPerDay = 5, trustLevel = 'basic', authorizationEnvelope, proof,
  } = asObject(raw);
  if (!isText(agentDID)) return refuse('missing_field', 'agentDID is required');
  if (!isText(humanDID)) return refuse('missing_field', 'humanDID is required');
  const limits = agentLimitsProblem({ validDays, maxTransactionsPerDay }, spendLimit);
  if (limits) return limits;
  if (!TRUST_LEVELS.includes(trustLevel)) {
    return refuse('invalid_field', 'trustLevel must be basic, verified, or premium');
  }
  return envelopeProblem(authorizationEnvelope, validDays) ?? {
    ok: true,
    value: {
      agentDID, humanDID, spendLimit, currency, validDays, categories, merchants, maxTransactionsPerDay,
      trustLevel, authorizationEnvelope, proof,
    },
  };
}

export function travelIssueRequest(raw: unknown): ParsedRequest<{
  agentDID: string; principalDID: string; delegationChain: string[] | undefined; spendLimit: number;
  currency: string; validDays: number; segments: string[] | null; cabinClass: string[] | null;
  travelers: Traveler[]; hotelMaxStarRating: number; advanceBookingDays: number;
  allowedMerchants: string[] | null; allowedDestinations: string[] | null; maxTransactionsPerDay: number;
  trustLevel: TrustLevel; authorizationEnvelope: any; proof: any;
}> {
  const {
    agentDID, principalDID, delegationChain, spendLimit = 5000, currency = 'USDC', validDays = 30,
    segments = null, cabinClass = null, travelers = [], hotelMaxStarRating = 5, advanceBookingDays = 90,
    allowedMerchants = null, allowedDestinations = null, maxTransactionsPerDay = 10, trustLevel = 'verified',
    authorizationEnvelope, proof,
  } = asObject(raw);
  if (!isText(agentDID)) return refuse('missing_field', 'agentDID is required');
  if (!isText(principalDID)) return refuse('missing_field', 'principalDID is required');
  const limits = agentLimitsProblem(
    { validDays, maxTransactionsPerDay, hotelMaxStarRating, advanceBookingDays }, spendLimit);
  if (limits) return limits;
  if (!Array.isArray(travelers) || travelers.length === 0) {
    return refuse('missing_field', 'travelers array is required (at least one traveler)');
  }
  if (!TRUST_LEVELS.includes(trustLevel)) {
    return refuse('invalid_field', 'trustLevel must be basic, verified, or premium');
  }
  return envelopeProblem(authorizationEnvelope, validDays) ?? {
    ok: true,
    value: {
      agentDID, principalDID, delegationChain, spendLimit, currency, validDays, segments, cabinClass, travelers,
      hotelMaxStarRating, advanceBookingDays, allowedMerchants, allowedDestinations, maxTransactionsPerDay,
      trustLevel, authorizationEnvelope, proof,
    },
  };
}

/**
 * The handler in routes/prediction.ts makes the same checks with its own code;
 * the test of the invariant compares the two.
 */
export function predictionIssueRequest(raw: unknown): ParsedRequest<{
  did: string; address: string; proof: any; walletSignature: unknown;
}> {
  const { did, address, platform, authorizationEnvelope, proof, walletSignature } = asObject(raw);
  if (!isText(did)) {
    return refuse('missing_field', 'did is required: the credential is issued to this DID and no other');
  }
  if (!isText(address) || !/^0x[a-fA-F0-9]{40}$/.test(address)) {
    return refuse('missing_field', 'address required (0x followed by 40 hex characters)');
  }
  const refused = refusePlatform(platform);
  if (refused) return refuse(refused.error, refused.message);
  return envelopeProblem(authorizationEnvelope, PREDICTION_CREDENTIAL_DAYS)
    ?? { ok: true, value: { did, address, proof, walletSignature } };
}

/** The issuance routes that ask for a holder proof, and how each reads its request. */
export const ISSUANCE_REQUESTS = {
  '/vc/skill/issue': skillIssueRequest,
  '/vc/prediction/issue': predictionIssueRequest,
  '/vc/buyer-agent/issue': buyerIssueRequest,
  '/vc/travel-agent/issue': travelIssueRequest,
} as const;
