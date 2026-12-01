// Receipts for the settle-after-answer routes (job X402-DOOR, round 1).
//
// A buyer of /api/agent/score or /api/molcheck/check is charged only after the
// handler has produced a real answer, and the answer then carries a receipt a
// third party can recompute without asking us: what went in, under which rules,
// what came out, which build answered, at which block the answer was evaluated,
// and which transaction in which block paid for it.
//
// Canonical form, used for every digest here: JSON with object keys sorted
// (JavaScript default string order, i.e. by UTF-16 code unit), no whitespace,
// strings and numbers as JSON.stringify writes them, arrays in their given
// order. A digest is "sha256:" + lowercase hex of SHA-256 over the UTF-8 bytes.
// scripts/verify-x402-receipt.mjs recomputes the digests from a saved response
// with node:crypto alone.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { AgentScore } from './scoring.js';

/** Price-table keys that settle after the handler answered. Everything else settles first. */
export const SETTLE_AFTER_ANSWER: ReadonlySet<string> = new Set([
  'GET /api/agent/score',
  'POST /api/molcheck/check',
]);

/**
 * Context variable a handler sets when its 2xx answer is an empty hit: an
 * answer that says nothing about the input, which the buyer is not charged for.
 */
export const EMPTY_HIT_VAR = 'x402_empty_hit';

/**
 * package.json sits two levels above this file both in src/services (tests)
 * and in dist/services (the image copies package.json to /app). Read once.
 */
export const SERVICE_VERSION: string = (() => {
  try {
    const pkg = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf-8'));
    return typeof pkg.version === 'string' ? `moltguard/${pkg.version}` : 'moltguard/unknown';
  } catch {
    return 'moltguard/unknown';
  }
})();

export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v === undefined ? null : v)).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    return `{${Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value);
}

export function sha256Digest(text: string): string {
  return `sha256:${createHash('sha256').update(text, 'utf8').digest('hex')}`;
}

/**
 * Empty hit for GET /api/agent/score: the address has no on-chain history we
 * can see at all. Precisely: no transaction (txCount 0, no first-transaction
 * timestamp, no counterparty), no ERC-8004 registration and a USDC balance of
 * zero. For such an address every component of the score is 0 and the sybil
 * penalty clamps the total to 0, so the answer carries nothing about the
 * address; it is what a never-used address looks like.
 *
 * Blockscout errors are swallowed in getWalletHistory() and also come back as
 * zero history, and getUsdcBalance() reports '0.00' when the RPC fails. Such an
 * answer is uncharged too. That errs in the buyer's favour, which is the side
 * to err on.
 */
export function agentScoreIsEmpty(result: Pick<AgentScore, 'signals'>): boolean {
  const s = result.signals;
  return s.txCount === 0
    && s.firstTxTimestamp === null
    && s.uniqueCounterparties === 0
    && !s.erc8004Registered
    && !(Number(s.usdcBalance) > 0);
}

/** The receipt before the payment is known: everything the answer itself fixes. */
export interface ReceiptCore {
  v: 1;
  endpoint: string;
  input_digest: string;
  rules: string;
  result_digest: string;
  service_version: string;
  /** Chain head the answer was evaluated at; null where the answer reads no chain state. */
  evaluated_at_block: number | null;
}

export interface Receipt extends ReceiptCore {
  settlement: { tx: string; block: number | null; network: string };
}

type Json = Record<string, any>;

/**
 * Build the receipt core from the request and the handler's JSON answer.
 * Null means the 2xx answer lacks what a real answer of this endpoint always
 * carries, and the middleware treats it like an empty hit: not charged.
 */
export function buildReceiptCore(
  priceKey: string,
  input: { path: string; body: string },
  answer: unknown,
): ReceiptCore | null {
  if (!answer || typeof answer !== 'object' || Array.isArray(answer)) return null;
  const a = answer as Json;

  if (priceKey === 'GET /api/agent/score') {
    const address = input.path.slice(input.path.lastIndexOf('/') + 1).toLowerCase();
    const block = /-(\d+)$/.exec(String(a._meta?.chain ?? ''));
    if (typeof a.score !== 'number' || !a.breakdown || typeof a.breakdown !== 'object' || !block) return null;
    return {
      v: 1,
      endpoint: priceKey,
      // The address exactly as the score was computed for it, lowercased.
      input_digest: sha256Digest(address),
      rules: `agent-score/${String(a._meta?.version ?? 'unknown')}`,
      // score and breakdown only: _meta carries a timestamp, and wallet is the
      // input, already covered by input_digest.
      result_digest: sha256Digest(canonicalJson({ score: a.score, breakdown: a.breakdown })),
      service_version: SERVICE_VERSION,
      evaluated_at_block: Number(block[1]),
    };
  }

  if (priceKey === 'POST /api/molcheck/check') {
    // There is no empty hit on this endpoint. The upstream answers PERMIT, DENY
    // or PENDING, and each is a decision about the action presented; DENY for a
    // missing or malformed mandate is the fail-closed decision, not the absence
    // of one. So every 2xx MolCheck answer with a verdict and a record is
    // charged, and the handler never sets EMPTY_HIT_VAR.
    const coreDigest = a.record?.core_digest;
    const enforceVersion = a.record?.core?.enforce_version;
    if (typeof a.verdict !== 'string' || typeof coreDigest !== 'string') return null;
    let parsed: unknown;
    try {
      parsed = JSON.parse(input.body);
    } catch {
      return null;
    }
    return {
      v: 1,
      endpoint: priceKey,
      // Canonical JSON of the request body, not the raw bytes: two clients
      // that send the same object with different spacing get the same digest.
      input_digest: sha256Digest(canonicalJson(parsed)),
      rules: `molcheck/enforce-${typeof enforceVersion === 'string' ? enforceVersion : 'unknown'}`,
      // The MolCheck record's own core_digest is the result digest. It already
      // commits to the verdict, grant, trace and the digests of mandate,
      // transaction and action, and any MolTrust SDK recomputes it from
      // record.core; a second digest over the same thing would add nothing.
      result_digest: coreDigest,
      service_version: SERVICE_VERSION,
      // MolCheck is stateless: it reads no chain state, so there is no block
      // the verdict was evaluated at. The settlement block is still present.
      evaluated_at_block: null,
    };
  }

  return null;
}

export function finalizeReceipt(
  core: ReceiptCore,
  settlement: { tx: string; block: number | null; network: string },
): Receipt {
  return { ...core, settlement };
}

/** Header form: base64 of the canonical JSON. */
export function encodeReceiptHeader(receipt: Receipt): string {
  return Buffer.from(canonicalJson(receipt)).toString('base64');
}

declare module 'hono' {
  interface ContextVariableMap {
    /** Set by a settle-after-answer handler whose 2xx answer is an empty hit; the value names why. */
    x402_empty_hit: string;
  }
}
