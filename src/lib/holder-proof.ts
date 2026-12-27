// The text an agent signs to show that it holds the key of its DID
// (docs/invariants/holder-proof-purpose.md).
//
// Until 2026-12-25 it signed the challenge nonce alone. Such a signature says
// nothing about what it is for, so whoever got it could present it elsewhere.

/** The routes of this service that take a holder proof. The purpose is the path. */
export type RoutePurpose =
  | '/vc/skill/issue'
  | '/vc/prediction/issue'
  | '/vc/buyer-agent/issue'
  | '/vc/travel-agent/issue'
  | '/prediction/wallet-link'
  | '/api/wallet/attest'
  | '/api/action/check';

/** What a signature has to name. */
export type ProofScope = { purpose: string; audience: string };

/** The audience of every signature that is meant for this service. */
export const MOLTRUST_AUDIENCE = 'api.moltrust.ch';

/** The purpose of a signature that shows a DID to somebody else (POST /vc/verify-binding). */
export const AUTHENTICATION = 'authentication';

export function holderProofText(scope: ProofScope, did: string, nonce: string): string {
  return [
    'MolTrust holder binding v1',
    `purpose: ${scope.purpose}`,
    `audience: ${scope.audience}`,
    `did: ${did}`,
    `nonce: ${nonce}`,
  ].join('\n');
}

/** The text with its blanks, for answers and descriptions. */
export const HOLDER_PROOF_FORMAT = holderProofText({ purpose: '<purpose>', audience: '<audience>' }, '<did>', '<nonce>');

/** One line without spaces, so an audience cannot add a line to the text. */
export function isAudience(value: unknown): value is string {
  return typeof value === 'string' && /^[\x21-\x7e]{1,255}$/.test(value);
}

/**
 * Until then POST /vc/verify-binding also takes a signature over the nonce
 * alone, from verifiers that send no `audience`. Nothing else takes one.
 */
export const NONCE_ONLY_UNTIL = new Date('2027-02-01T00:00:00Z');

/** How to sign for `purpose`, as one line of text. */
export function howToSign(purpose: string, audience: string): string {
  const text = holderProofText({ purpose, audience }, '<did>', '<nonce>').replaceAll('\n', '\\n');
  return `sign the text "${text}" (UTF-8, \\n is a line break) with the Ed25519 key registered for that DID`;
}
