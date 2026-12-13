/**
 * The `moltrust` entry in the x402 `extensions` of a 402 (ops ADOPT-6-NUDGE).
 *
 * Measured before this: about 60,000 402 answers in 30 days, the gate discount
 * earned 0 of 4,518 times. The free allowance and the free attestation were
 * named only in the response body, as prose. An x402 client reads the
 * PAYMENT-REQUIRED header, so this entry puts the pointers there.
 *
 * x402 v2: `PaymentRequired.extensions` maps an extension identifier to
 * `{ info, schema }`, `schema` a JSON Schema for `info` (coinbase/x402
 * specs/x402-specification-v2.md section 5.1.2,
 * https://github.com/coinbase/x402/blob/0e6e8c55d86b4f14234fb6e49a4052074fb93e57/specs/x402-specification-v2.md#L143-L150).
 *
 * Four rules.
 *
 * 1. Small. The header travels through nginx, whose proxy_buffer_size (4 KB)
 *    holds ALL response headers of the upstream answer. The first version of
 *    this entry (about 6 KB with its schema) pushed the header block over it:
 *    on 2026-12-13 from 05:28Z every priced route answered 502 ("upstream sent
 *    too big header") until the revert. So the header gets names and one URL
 *    template; the details live in the body (`freeTier`, `moltrustGate`).
 *    x402-header-budget.test.ts pins the size for every priced route.
 * 2. Static. The same for every caller of a route, so PAYMENT-REQUIRED stays
 *    byte-identical whatever the caller's free-tier state.
 * 3. Challenge only. Settlement rebuilds its own `extensions` from
 *    buildExtensions() (x402-verify.ts), never from what a client echoed.
 * 4. Nothing about the decision. Gate and price are computed before this.
 */

import { FREE_CALLS_PER_MONTH, ATTESTATION_URL_TEMPLATE } from './free-tier.js';

export const MOLTRUST_EXTENSION_KEY = 'moltrust';

/** Where a human or an agent reads the whole of it. */
export const HELP_URL = 'https://moltrust.ch/developers.html?from=gate';

export const GATE_HEADERS = ['x-moltrust-attestation', 'x-moltrust-timestamp', 'x-moltrust-proof'] as const;

/**
 * Pointers only. The identity proofs with all their header names are in the
 * 402 body (`freeTier.how`, `moltrustGate.attestation`); listing all seven
 * header names here took the longest route to 2618 bytes against a target of
 * 2600 (measured in x402-header-budget.test.ts).
 */
export interface MoltrustExtensionInfo {
  free_calls_per_month: number;
  attestation_url_template: string;
  attestation_header: string;
  docs: string;
}

const SCHEMA = { type: 'object' } as const;

const INFO: MoltrustExtensionInfo = {
  free_calls_per_month: FREE_CALLS_PER_MONTH,
  attestation_url_template: ATTESTATION_URL_TEMPLATE,
  attestation_header: GATE_HEADERS[0],
  docs: HELP_URL,
};

/**
 * The entry for a priced read route, or undefined for credential issuance,
 * where no free call exists and naming an allowance would be wrong.
 */
export function buildMoltrustExtension(
  isIssuance: boolean,
): { info: MoltrustExtensionInfo; schema: typeof SCHEMA } | undefined {
  if (isIssuance) return undefined;
  return { info: INFO, schema: SCHEMA };
}

/**
 * Bytes the PAYMENT-REQUIRED header line may take. nginx holds all response
 * headers of the upstream answer in proxy_buffer_size (4k); 3072 leaves room
 * for the rest of the block. See x402-header-budget.test.ts.
 */
export const HEADER_BUDGET = 3072;

export function headerLineBytes(payload: unknown): number {
  return Buffer.byteLength(`PAYMENT-REQUIRED: ${Buffer.from(JSON.stringify(payload)).toString('base64')}\r\n`);
}

/**
 * `payload` with the `moltrust` entry added to its extensions, unless the
 * route is issuance or the entry would take the header past HEADER_BUDGET.
 * Then `payload` unchanged: a 402 without the pointer is a 402, a header
 * nginx refuses is a 502.
 */
export function withMoltrustExtension<T extends object>(payload: T, isIssuance: boolean): T {
  const own = buildMoltrustExtension(isIssuance);
  if (!own) return payload;
  const prior = (payload as { extensions?: Record<string, unknown> }).extensions ?? {};
  const next = { ...payload, extensions: { ...prior, [MOLTRUST_EXTENSION_KEY]: own } } as T;
  return headerLineBytes(next) < HEADER_BUDGET ? next : payload;
}

/**
 * The Link header of a 402 whose gate decision was `attestation_missing`:
 * where the attestation comes from, as RFC 8288 `rel="help"`. Only on that
 * reason; any other denial means the caller already has an identity.
 */
export function attestationLink(reason: string | null | undefined): string | null {
  if (reason !== 'attestation_missing') return null;
  return `<${HELP_URL}>; rel="help"`;
}
