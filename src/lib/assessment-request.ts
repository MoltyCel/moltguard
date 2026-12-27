import type { Address } from 'viem';
import { isValidAddress } from '../types/index.js';

/**
 * The wallet a request for an AgentTrustCredential names, or null when it names
 * none that can be used. Read by the precheck before a payment is settled and
 * by the route after it, so the two cannot disagree
 * (docs/invariants/credential-refused-before-charge.md). The type is checked
 * first: a list holding one address passes the pattern as text.
 */
export function assessmentAddress(body: unknown): Address | null {
  const address = (body as { address?: unknown } | null | undefined)?.address;
  return typeof address === 'string' && isValidAddress(address) ? address : null;
}

export const INVALID_ADDRESS = {
  error: 'invalid_address',
  message: 'Provide a valid 0x Ethereum address in the request body.',
} as const;

export const PAYER_MISMATCH = {
  error: 'payer_mismatch',
  message: 'The payment must come from the address the credential is issued to.',
} as const;

/**
 * Why a request for an AgentTrustCredential is refused for its envelope, or
 * null. The credential is MoltGuard's assessment of a wallet. No principal has
 * granted that wallet anything, so there is no mandate to sign
 * (docs/invariants/assessment-no-mandate.md). Refused rather than dropped: the
 * caller would believe it got what it sent.
 */
export function assessmentEnvelopeProblem(body: unknown): { error: string; message: string } | null {
  const envelope = (body as { authorizationEnvelope?: unknown } | null | undefined)?.authorizationEnvelope;
  if (envelope === undefined || envelope === null) return null;
  return {
    error: 'envelope_not_supported',
    message: 'An AgentTrustCredential assesses a wallet and carries no authorizationEnvelope. Send the request without it.',
  };
}
