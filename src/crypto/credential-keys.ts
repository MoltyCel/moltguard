// The keys MoltGuard signs credentials with. This list is the only place that
// names them (docs/invariants/credential-key-by-kid.md).
//
// A signature is checked with the key its `kid` names, so the signing key can be
// replaced while credentials signed with the old one are still valid. A key whose
// variable is not set counts as unknown. How to replace the key:
// config/key_purposes.json, `credential-signature`.
import { createPublicKey, type KeyObject } from 'node:crypto';
import { CONFIG } from '../config.js';

const DID = 'did:web:moltrust.ch';

/** Name in the DID document, and the public key (PEM, base64) from the configuration. */
const KEYS = [
  { name: 'moltguard-key-1', publicKey: () => CONFIG.publicKey },
  { name: 'moltguard-key-2', publicKey: () => CONFIG.publicKey2 },
];

/**
 * The kid of the key that signs now. MOLTGUARD_SIGNING_KID holds the name without
 * the DID: in a .env file an unquoted `#` starts a comment.
 */
export function signingKid(): string {
  const name = CONFIG.signingKeyName || KEYS[0].name;
  if (!KEYS.some((k) => k.name === name)) {
    throw new Error(`MOLTGUARD_SIGNING_KID must be one of ${KEYS.map((k) => k.name).join(', ')}`);
  }
  return `${DID}#${name}`;
}

/** The public key a `kid` names, or null when it names none of ours. */
export function publicKeyFor(kid: unknown): KeyObject | null {
  const value = KEYS.find((k) => `${DID}#${k.name}` === kid)?.publicKey();
  return value ? createPublicKey(Buffer.from(value, 'base64').toString('utf-8')) : null;
}

/** The raw 32 bytes of that key, as hex. */
export function publicKeyHexFor(kid: string): string | null {
  const der = publicKeyFor(kid)?.export({ type: 'spki', format: 'der' });
  return der ? der.subarray(-32).toString('hex') : null;
}
