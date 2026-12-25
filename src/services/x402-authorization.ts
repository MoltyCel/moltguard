// EIP-3009 authorization handling for the x402 "exact" scheme.
//
// The direct-transfer path makes the caller broadcast and pay gas, which means
// an agent holding USDC but no ETH cannot pay us at all. That was not a
// hypothetical: the 2026-09-14 self-test stalled on exactly that until gas was
// topped up by hand.
//
// Here the payer signs a transferWithAuthorization message off-chain and a
// facilitator submits it. Nothing in this file touches the network — it decides
// whether a payload is worth spending a facilitator call on.

import type { Address } from 'viem';
import { PAYMENT_NETWORKS, paymentNetwork } from '../network.js';
import {
  SERVICE_NAME, SERVICE_TAGS, SERVICE_ICON_URL, SERVICE_DESCRIPTION,
  GUARD_PREFIX, bazaarEntryFor, maskAddresses, isValidRouteTemplate,
} from './x402-bazaar.js';

export const USDC_DECIMALS = 6;

/** Clock skew tolerated on validAfter/validBefore, in seconds. */
export const CLOCK_SKEW_SECONDS = 60;

export interface Eip3009Authorization {
  from: string;
  to: string;
  value: string;
  validAfter: string;
  validBefore: string;
  nonce: string;
}

export interface ExactEvmPayload {
  x402Version?: number;
  resource?: { url: string; description: string; mimeType: string; [k: string]: unknown };
  /** The offer the payer took, echoed back from the 402 challenge. */
  accepted: {
    scheme: string;
    network: string;
    asset?: string;
    amount?: string;
    payTo?: string;
    maxTimeoutSeconds?: number;
    extra?: Record<string, unknown>;
  };
  payload: {
    signature: string;
    authorization: Eip3009Authorization;
  };
}

export type AuthorizationCheck =
  | { ok: true; payload: ExactEvmPayload; nonce: string; payer: string; value: bigint }
  | { ok: false; reason: string; detail: string };

const HEX_32 = /^0x[0-9a-fA-F]{64}$/;
const HEX_SIG = /^0x[0-9a-fA-F]{130}$/; // r + s + v
const HEX_ADDR = /^0x[0-9a-fA-F]{40}$/;

/** v1 network names, as X-PAYMENT carries them, to the CAIP-2 ids v2 uses. */
const V1_NETWORKS: Record<string, string> = Object.fromEntries(
  PAYMENT_NETWORKS.map((n) => [n.v1Name, n.id]),
);

/**
 * Bring a v1 PaymentPayload into the v2 shape the checks below read.
 *
 * v1 (X-PAYMENT) states `scheme` and `network` at the top level and names the
 * network ("base"); v2 (PAYMENT-SIGNATURE) echoes the offer it took as
 * `accepted` with a CAIP-2 id. The signed EIP-3009 authorization underneath is
 * the same in both, so only the envelope is rewritten. A payload that already
 * carries `accepted`, or none of the v1 fields, is returned unchanged.
 */
export function normalizePaymentPayload(value: Record<string, unknown>): Record<string, unknown> {
  if ('accepted' in value) return value;
  const scheme = value.scheme;
  const network = value.network;
  if (typeof scheme !== 'string' || typeof network !== 'string') return value;
  const inner = value.payload;
  if (!inner || typeof inner !== 'object' || !('authorization' in (inner as Record<string, unknown>))) {
    return value;
  }
  return {
    ...value,
    accepted: { scheme, network: V1_NETWORKS[network] ?? network },
  };
}

/** Does this decoded receipt carry an authorization rather than a tx hash? */
export function isAuthorizationPayload(value: unknown): boolean {
  if (!value || typeof value !== 'object') return false;
  const inner = (value as { payload?: unknown }).payload;
  if (!inner || typeof inner !== 'object') return false;
  return 'authorization' in (inner as Record<string, unknown>);
}

/**
 * Validate an authorization against what was asked for, before any network call.
 *
 * Every rejection here is one the facilitator would also have made, and each
 * one left to them costs a round trip and a settlement attempt.
 */
export function checkAuthorization(
  decoded: unknown,
  expectedPrice: number,
  recipient: string,
  expectedNetwork: string,
  nowSeconds: number = Math.floor(Date.now() / 1000),
  // For a payment we may already have taken: whether it could still be
  // submitted has no bearing on the answer it paid for.
  ignoreExpiry = false,
): AuthorizationCheck {
  const payload = decoded as ExactEvmPayload;

  // Scheme and network live inside `accepted` in v2: the payer echoes the offer
  // they took rather than restating it at the top level.
  const accepted = payload?.accepted;
  if (!accepted || typeof accepted !== 'object') {
    return {
      ok: false,
      reason: 'malformed_authorization',
      detail: 'payload.accepted is missing — echo back the offer you are paying.',
    };
  }

  if (accepted.scheme !== 'exact') {
    return {
      ok: false,
      reason: 'unsupported_scheme',
      detail: `Only the "exact" scheme is accepted, got "${accepted.scheme ?? 'none'}".`,
    };
  }

  if (accepted.network !== expectedNetwork) {
    return {
      ok: false,
      reason: 'wrong_network',
      detail: `Payments settle on ${expectedNetwork}, got "${accepted.network}".`,
    };
  }

  // The token has to be the offered one too (x402 v2, 5.1.2). Absent on a v1
  // payment, which has no field for it; the signature covers it there.
  const { usdc } = paymentNetwork(expectedNetwork);
  if (accepted.asset !== undefined && String(accepted.asset).toLowerCase() !== usdc.address.toLowerCase()) {
    return {
      ok: false,
      reason: 'wrong_asset',
      detail: `Payments are taken in USDC (${usdc.address}), got "${String(accepted.asset).slice(0, 60)}".`,
    };
  }

  const auth = payload.payload?.authorization;
  const signature = payload.payload?.signature;

  if (!auth || typeof auth !== 'object') {
    return {
      ok: false,
      reason: 'malformed_authorization',
      detail: 'payload.authorization is missing.',
    };
  }
  if (typeof signature !== 'string' || !HEX_SIG.test(signature)) {
    return {
      ok: false,
      reason: 'malformed_signature',
      detail: 'payload.signature must be a 65-byte hex string.',
    };
  }
  if (!HEX_ADDR.test(auth.from ?? '')) {
    return {
      ok: false,
      reason: 'malformed_authorization',
      detail: 'authorization.from is not an address.',
    };
  }
  if (!HEX_ADDR.test(auth.to ?? '')) {
    return {
      ok: false,
      reason: 'malformed_authorization',
      detail: 'authorization.to is not an address.',
    };
  }
  if (!HEX_32.test(auth.nonce ?? '')) {
    return {
      ok: false,
      reason: 'malformed_authorization',
      detail: 'authorization.nonce must be 32 bytes.',
    };
  }

  if (auth.to.toLowerCase() !== recipient.toLowerCase()) {
    return {
      ok: false,
      reason: 'wrong_recipient',
      detail: `Authorization pays ${auth.to}, not ${recipient}.`,
    };
  }

  let value: bigint;
  try {
    value = BigInt(auth.value);
  } catch {
    return {
      ok: false,
      reason: 'malformed_authorization',
      detail: 'authorization.value is not an integer.',
    };
  }

  const required = BigInt(Math.round(expectedPrice * 10 ** USDC_DECIMALS));
  if (value < required) {
    return {
      ok: false,
      reason: 'insufficient_payment',
      detail: `Authorization covers ${value} of ${required} required (USDC base units).`,
    };
  }

  let validAfter: bigint;
  let validBefore: bigint;
  try {
    validAfter = BigInt(auth.validAfter);
    validBefore = BigInt(auth.validBefore);
  } catch {
    return {
      ok: false,
      reason: 'malformed_authorization',
      detail: 'validAfter/validBefore are not integers.',
    };
  }

  const now = BigInt(nowSeconds);
  if (validAfter > now + BigInt(CLOCK_SKEW_SECONDS)) {
    return {
      ok: false,
      reason: 'authorization_not_yet_valid',
      detail: `validAfter is ${validAfter}, now is ${now}.`,
    };
  }
  // The facilitator needs time to land the transaction. An authorization that
  // expires while it is in flight settles as a revert, and the gas for that
  // revert is spent before anyone finds out.
  if (!ignoreExpiry && validBefore <= now + BigInt(CLOCK_SKEW_SECONDS)) {
    return {
      ok: false,
      reason: 'authorization_expired',
      detail: `validBefore is ${validBefore}, now is ${now}; leave at least ${CLOCK_SKEW_SECONDS}s of headroom.`,
    };
  }

  return {
    ok: true,
    payload,
    nonce: auth.nonce.toLowerCase(),
    payer: (auth.from as Address).toLowerCase(),
    value,
  };
}

/**
 * The payment terms for one priced request.
 *
 * The 402 challenge and the settle call must describe the same obligation. They
 * were written out separately at first; one function means they cannot drift
 * into disagreeing about price, recipient or asset.
 *
 * Asset and signing domain follow from `network` (network.ts), so an offer
 * cannot name one chain and the token of another.
 */
export function buildPaymentRequirements(
  path: string,
  price: number,
  network: string,
  payTo: string,
) {
  // Exactly the fields of PaymentRequirements in @x402/core. The earlier shape
  // carried resource, description, mimeType and maxAmountRequired alongside
  // these; in v2 the first three moved into ResourceInfo and the fourth is
  // simply `amount`. CDP validates the payload against this schema and rejects
  // anything else with "must match one of [x402V2PaymentPayload,
  // x402V1PaymentPayload]".
  void path;
  const { usdc } = paymentNetwork(network);
  return {
    scheme: 'exact',
    network,
    asset: usdc.address,
    amount: String(Math.round(price * 10 ** USDC_DECIMALS)),
    payTo,
    maxTimeoutSeconds: 300,
    extra: { name: usdc.name, version: usdc.version },
  };
}

/**
 * ResourceInfo per @x402/core: what is being bought, separate from the terms.
 *
 * `url` is the URL that was called, as @x402/core's own server builds it. Up
 * to 2026-12-13 it was the route template, and a buyer who asked for
 * /score/0xabc… was told to pay for /score/:address (MG-402-ADDRESS).
 *
 * The template went in on 2026-10-05 to keep the payer's address out of the
 * public catalogue entry; ours stood there from 2026-09-23. That protection now
 * rests where the catalogue key is made: the facilitator (@x402/extensions,
 * extractDiscoveryInfo) keys the entry on origin + bazaar `routeTemplate` and
 * takes only the origin from `resource.url`. So the concrete path goes out
 * only where the extension carries a valid template; every other priced path
 * keeps its addresses masked. The description is the table's sentence, never
 * the path. Origin and prefix are fixed, not taken from the Host header; the
 * query string is left off, no priced route reads one.
 */
export function buildResourceInfo(method: string, path: string) {
  const entry = bazaarEntryFor(method, path);
  const keyedByTemplate = entry?.method === 'GET'
    && typeof entry.routeTemplate === 'string'
    && isValidRouteTemplate(entry.routeTemplate);
  const route = `${GUARD_PREFIX}${keyedByTemplate ? encodeURI(path) : maskAddresses(path)}`;
  return {
    url: `https://api.moltrust.ch${route}`,
    description: entry?.description ?? SERVICE_DESCRIPTION,
    mimeType: 'application/json',
    // Service metadata the bazaar extension reads for catalogue display. It is
    // optional and additive: a facilitator that does not know these fields
    // ignores them, and one that does gets a name and tags without an
    // out-of-band admin step. Both stay inside the spec's 32-character
    // printable-ASCII bound, and the icon is a plain https URL — a facilitator
    // silently drops anything else.
    serviceName: entry?.serviceName ?? SERVICE_NAME,
    tags: [...(entry?.tags ?? SERVICE_TAGS)],
    iconUrl: SERVICE_ICON_URL,
  };
}
