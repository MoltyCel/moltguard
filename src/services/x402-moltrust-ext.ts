/**
 * The `moltrust` entry in the x402 `extensions` of a 402 (ops ADOPT-6-NUDGE).
 *
 * Measured before this: about 60,000 402 answers in 30 days, the gate discount
 * earned 0 of 4,518 times. The free allowance and the free attestation were
 * named only in the response body (`freeTier`, `moltrustGate`), as prose. An
 * x402 client reads the PAYMENT-REQUIRED header and nothing else, so the two
 * ways to a cheaper or free call never reached the code that decides whether
 * to pay.
 *
 * x402 v2 has a place for exactly this: `PaymentRequired.extensions`, a map of
 * extension identifier to `{ info, schema }`, where `schema` is a JSON Schema
 * for `info` (coinbase/x402 specs/x402-specification-v2.md section 5.1.2,
 * https://github.com/coinbase/x402/blob/0e6e8c55d86b4f14234fb6e49a4052074fb93e57/specs/x402-specification-v2.md#L143-L150).
 *
 * Three rules.
 *
 * 1. Static. The entry says the same thing to every caller of a route: the
 *    allowance, how to prove an identity for it, and where the attestation
 *    comes from. What is left for this caller stays in the body (`freeTier`),
 *    because the header has to stay byte-identical whatever the caller's
 *    free-tier state is (x402-free-tier.test.ts): a header that varies per
 *    caller would tell a prober whether an identity has calls left.
 * 2. Challenge only. Settlement rebuilds its own `extensions` from
 *    buildExtensions() (x402-verify.ts) and never forwards what a client
 *    echoed, so this entry cannot reach a facilitator or a catalogue.
 * 3. Nothing about the decision. The gate and the price are computed before
 *    this is built and do not read it.
 */

import {
  FREE_CALLS_PER_MONTH, HEADER_WALLET, HEADER_WALLET_SIGNATURE, HEADER_WALLET_TIMESTAMP,
  WALLET_BINDING_VERSION, ATTESTATION_URL_TEMPLATE, DOCS_URL,
} from './free-tier.js';
import { REGISTER_URL, CHALLENGE_URL } from '../middleware/gate-invite.js';

export const MOLTRUST_EXTENSION_KEY = 'moltrust';

/** Where a human or an agent reads the whole of it. */
export const HELP_URL = 'https://moltrust.ch/developers.html?from=gate';

export const GATE_HEADERS = ['x-moltrust-attestation', 'x-moltrust-timestamp', 'x-moltrust-proof'] as const;

export interface MoltrustExtensionInfo {
  freeTier: {
    monthly_free_calls: number;
    period: 'calendar_month_utc';
    covers: 'read_routes';
    proofs: Array<
      | { kind: 'wallet'; headers: string[]; signs: string; scheme: 'eip191_personal_sign' }
      | { kind: 'gate'; headers: string[] }
      | { kind: 'api_key'; headers: string[] }
    >;
    details_in: 'body.freeTier';
  };
  attestation: {
    url_template: string;
    header: string;
    also_send: string[];
    price: 'free';
    effect: 'gate_discount_and_free_tier_identity';
    register: { challenge_url: string; register_url: string };
  };
  docs: string[];
}

const SCHEMA = {
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  type: 'object',
  required: ['freeTier', 'attestation'],
  properties: {
    freeTier: {
      type: 'object',
      required: ['monthly_free_calls', 'proofs'],
      properties: {
        monthly_free_calls: { type: 'integer', minimum: 0 },
        period: { type: 'string' },
        covers: { type: 'string' },
        proofs: {
          type: 'array',
          items: {
            type: 'object',
            required: ['kind', 'headers'],
            properties: {
              kind: { type: 'string', enum: ['wallet', 'gate', 'api_key'] },
              headers: { type: 'array', items: { type: 'string' } },
              signs: { type: 'string' },
              scheme: { type: 'string' },
            },
          },
        },
        details_in: { type: 'string' },
      },
    },
    attestation: {
      type: 'object',
      required: ['url_template', 'header'],
      properties: {
        url_template: { type: 'string' },
        header: { type: 'string' },
        also_send: { type: 'array', items: { type: 'string' } },
        price: { type: 'string' },
        effect: { type: 'string' },
        register: {
          type: 'object',
          properties: { challenge_url: { type: 'string' }, register_url: { type: 'string' } },
        },
      },
    },
    docs: { type: 'array', items: { type: 'string' } },
  },
} as const;

const INFO: MoltrustExtensionInfo = {
  freeTier: {
    monthly_free_calls: FREE_CALLS_PER_MONTH,
    period: 'calendar_month_utc',
    covers: 'read_routes',
    proofs: [
      {
        kind: 'wallet',
        headers: [HEADER_WALLET, HEADER_WALLET_TIMESTAMP, HEADER_WALLET_SIGNATURE],
        signs: `${WALLET_BINDING_VERSION}\\nMETHOD\\nPATH\\nADDRESS(lowercase)\\nTIMESTAMP`,
        scheme: 'eip191_personal_sign',
      },
      { kind: 'gate', headers: [...GATE_HEADERS] },
      { kind: 'api_key', headers: ['X-API-Key'] },
    ],
    details_in: 'body.freeTier',
  },
  attestation: {
    url_template: ATTESTATION_URL_TEMPLATE,
    header: GATE_HEADERS[0],
    also_send: [GATE_HEADERS[1], GATE_HEADERS[2]],
    price: 'free',
    effect: 'gate_discount_and_free_tier_identity',
    register: { challenge_url: CHALLENGE_URL, register_url: REGISTER_URL },
  },
  docs: [DOCS_URL, HELP_URL],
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
 * The Link header of a 402 whose gate decision was `attestation_missing`:
 * where the attestation comes from, as RFC 8288 `rel="help"`. Only on that
 * reason; any other denial means the caller already has an identity.
 */
export function attestationLink(reason: string | null | undefined): string | null {
  if (reason !== 'attestation_missing') return null;
  return `<${HELP_URL}>; rel="help"`;
}
