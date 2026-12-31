/**
 * The invitation in the 402.
 *
 * In the week to 2026-10-16 the gate turned away 7,770 priced requests as
 * `attestation_missing`, none of them carrying a DID, and the 402 they got
 * said nothing about how to stop being turned away. This block is that line:
 * a free registration, with whoever runs the gate named as the referrer, so
 * an operator who puts the gate in front of an endpoint brings agents in by
 * doing so.
 *
 * Two rules. The invite goes out on `attestation_missing` alone: the gate
 * works offline and cannot tell an unregistered agent from a registered one
 * that sent no attestation, and that reason is the only form in which an
 * unregistered agent arrives. Every other reason means the caller has an
 * identity and something about it failed, and an invitation to register
 * would answer the wrong question. And without an operator DID in the
 * configuration there is no invite at all — a fallback referrer would credit
 * registrations to someone who never put the gate up.
 */

import type { Decision } from './moltrust-gate.js';

export const REGISTER_URL = 'https://api.moltrust.ch/identity/register-pop';
export const CHALLENGE_URL = 'https://api.moltrust.ch/identity/register-challenge';
export const TRIAL_URL = 'https://api.moltrust.ch/identity/register-usage';

/** Passed as `source` to register-pop, so the registration is attributable. */
export const INVITE_SOURCE = 'moltguard-402';

export const INVITE_TEXT =
  'Registering this agent with MolTrust is free and needs no account. Identity: '
  + 'GET the challenge, solve its proof of work, then POST it signed to register_url '
  + 'with referrer_did and source as given here; public_key goes in hex, signature '
  + `in base64url. Trial access, without a key of your own: POST ${TRIAL_URL} with `
  + 'the same referrer_did and source.';

/**
 * The three offers, in the order and under the names of config/entry_points.json
 * in moltrust-api (ops EINSTIEG-UMSETZUNG-1225). The 402 is the answer agents read
 * most and named only the own key. scripts/check_entry_points.py there compares
 * this list with the source every day, on the live 402.
 */
export interface Offer {
  id: string;
  name: string;
  gives: string;
  steps: string[];
}

export const OFFERS: Offer[] = [
  {
    id: 'check',
    name: 'Check',
    gives: 'The record of another agent: whether its DID is registered or revoked, its credentials, its trust score. No account, no key.',
    steps: [
      'GET https://api.moltrust.ch/identity/verify/{did}',
      'GET https://api.moltrust.ch/skill/trust-score/{did}',
    ],
  },
  {
    id: 'identity',
    name: 'Identity',
    gives: 'A DID derived from your own Ed25519 key, a signed credential and an anchor on Base. public_key in hex, signature in base64url.',
    steps: [`GET ${CHALLENGE_URL}`, `POST ${REGISTER_URL}`],
  },
  {
    id: 'trial',
    name: 'Trial access',
    gives: 'A DID and an API key in one call, to try the API. No key of your own, no credential, no anchor.',
    steps: [`POST ${TRIAL_URL}`],
  },
];

/** Method spec §2.2: sixteen lowercase hex characters after the prefix. */
const MOLTRUST_DID = /^did:moltrust:[0-9a-f]{16}$/;

export interface Invite {
  register_url: string;
  challenge_url: string;
  referrer_did: string;
  source: string;
  text: string;
}

/**
 * On `attestation_missing`, the way to the attestation as fields (ops
 * ADOPT-6-NUDGE). `detail` says the same in a sentence; a client acts on
 * fields. Unlike the invite this needs no operator: the attestation is free
 * for any registered DID, and naming where it comes from credits no one.
 */
export interface AttestationHint {
  url_template: string;
  header: string;
  also_send: string[];
  price: 'free';
  register_challenge_url: string;
  docs: string;
}

export const ATTESTATION_HINT: AttestationHint = {
  url_template: 'https://api.moltrust.ch/skill/trust-score/{did}',
  header: 'x-moltrust-attestation',
  also_send: ['x-moltrust-timestamp', 'x-moltrust-proof'],
  price: 'free',
  register_challenge_url: CHALLENGE_URL,
  docs: 'https://moltrust.ch/developers.html?from=gate',
};

export interface GateBlock {
  reason: string;
  detail: string;
  offers?: Offer[];
  attestation?: AttestationHint;
  invite?: Invite;
}

/**
 * The operator DID from the configuration, or null. A value that is set but
 * not a did:moltrust identifier counts as absent: crediting a typo would
 * attribute every registration it produces to nobody.
 */
export function parseOperatorDid(raw: string | undefined): string | null {
  const value = (raw ?? '').trim();
  return MOLTRUST_DID.test(value) ? value : null;
}

export function inviteFor(gate: Decision, operatorDid: string | null): Invite | null {
  if (!operatorDid || gate.reason !== 'attestation_missing') return null;
  return {
    register_url: REGISTER_URL,
    challenge_url: CHALLENGE_URL,
    referrer_did: operatorDid,
    source: INVITE_SOURCE,
    text: INVITE_TEXT,
  };
}

/** The `moltrustGate` block of a 402: what the gate decided and, for a caller without an identity, the ways in. */
export function gateBlock(gate: Decision, operatorDid: string | null): GateBlock {
  const invite = inviteFor(gate, operatorDid);
  return {
    reason: gate.reason,
    detail: gate.detail,
    ...(gate.reason === 'attestation_missing' ? { offers: OFFERS, attestation: ATTESTATION_HINT } : {}),
    ...(invite ? { invite } : {}),
  };
}
