import {
  VERSION_HEADER_PARAM,
  isAttestation,
  payloadMatchesVersion,
  versionOf,
  type AttestationEnvelope,
} from './attestation.js';
import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import type { Address } from 'viem';
import { calculateAgentScore, type AgentScore } from './scoring.js';
import { getDecryptedSigningKey } from '../crypto/kms-signer.js';
import { publicKeyFor, signingKid } from '../crypto/credential-keys.js';
import { reserveStatus, STATUS_CONTEXT, type StatusEntry } from './credential-status.js';

// Load signing key — KMS-encrypted or plaintext fallback
async function getSigningKey() {
  try {
    const keyB64 = await getDecryptedSigningKey();
    const pem = Buffer.from(keyB64, 'base64').toString('utf-8');
    return createPrivateKey(pem);
  } catch (e: any) {
    console.warn('[Credential] Signing key unavailable:', e.message);
    return null;
  }
}

/** The `kid` in the header of a compact JWS; undefined when it cannot be read. */
function kidOf(jws: string): unknown {
  try {
    return JSON.parse(Buffer.from(jws.split('.')[0], 'base64url').toString())?.kid;
  } catch {
    return undefined;
  }
}

// JWS Compact Serialization for Ed25519
function base64url(data: Buffer | string): string {
  const buf = typeof data === 'string' ? Buffer.from(data) : data;
  return buf.toString('base64url');
}

export interface CreateJWSOptions {
  /** Stamp the payload version into the JWS header. Only the authorization
   *  attestations use this; every other caller's tokens stay byte-identical. */
  attestationVersion?: number;
}

export async function createJWS(payload: object, opts: CreateJWSOptions = {}): Promise<string> {
  const privateKey = await getSigningKey();
  if (!privateKey) {
    // This used to return `UNSIGNED_${base64url(payload)}` as the jws. The
    // credential then went out with `proof.type: 'JsonWebSignature2020'` and a
    // `verificationMethod` pointing at our did:web key, both claiming a
    // signature that did not exist. The `UNSIGNED_` prefix named it inside the
    // field; the two neighbouring fields contradicted it, and nothing on a
    // verifier's side is obliged to read the prefix before trusting the type.
    // Without a key there is no credential to issue.
    throw new Error('MoltGuard signing key is not configured; refusing to issue '
                  + 'a credential whose proof would claim a signature it has not got');
  }

  // The kid decides which key a verifier takes. Signing under a kid whose public
  // key does not match would issue credentials nobody can verify, which is what a
  // half-done replacement of the key looks like.
  const kid = signingKid();
  if (!publicKeyFor(kid)?.equals(createPublicKey(privateKey))) {
    throw new Error(`the MoltGuard signing key does not belong to ${kid}, `
                  + 'or the public key for it is not configured; refusing to sign');
  }

  // JWS header: Ed25519 with key reference
  const header: Record<string, unknown> = {
    alg: 'EdDSA',
    typ: 'JWT',
    kid,
  };
  // Added only when asked for. A version parameter on every token in the
  // system would change six unrelated callers' output for the benefit of one.
  if (opts.attestationVersion !== undefined) {
    header[VERSION_HEADER_PARAM] = opts.attestationVersion;
  }

  const headerB64 = base64url(JSON.stringify(header));
  const payloadB64 = base64url(JSON.stringify(payload));
  const signingInput = `${headerB64}.${payloadB64}`;

  const signature = sign(null, Buffer.from(signingInput), privateKey);
  const signatureB64 = base64url(signature);

  return `${headerB64}.${payloadB64}.${signatureB64}`;
}

/**
 * Check a signature of ours with the key its `kid` names. A `kid` that names none
 * of our keys is refused, whoever signed. `kid` in the answer is the key used,
 * null when there was none.
 */
export function verifyJWS(jws: string): { valid: boolean; payload: any; kid: string | null } {
  const named = kidOf(jws);
  const publicKey = publicKeyFor(named);
  if (!publicKey) return { valid: false, payload: null, kid: null };
  const kid = named as string;

  try {
    const parts = jws.split('.');
    if (parts.length !== 3) return { valid: false, payload: null, kid };

    const [headerB64, payloadB64, signatureB64] = parts;
    const signingInput = `${headerB64}.${payloadB64}`;
    const signature = Buffer.from(signatureB64, 'base64url');

    const valid = verify(null, Buffer.from(signingInput), publicKey, signature);
    const payload = valid ? JSON.parse(Buffer.from(payloadB64, 'base64url').toString()) : null;

    return { valid, payload, kid };
  } catch {
    return { valid: false, payload: null, kid };
  }
}

/**
 * Verify an authorization attestation and report which version it is.
 *
 * Both versions are accepted. Dropping v1 would break every holder of an
 * attestation issued before the rename, and those stay signed and valid until
 * their own expiry says otherwise.
 */
export function verifyAttestation(jws: string): AttestationEnvelope {
  const parts = (jws || '').split('.');
  if (parts.length !== 3) {
    return { valid: false, version: null, signalType: null, payload: null, reason: 'not a compact JWS' };
  }

  const version = versionOf(parts[0]);
  if (version === null) {
    // An unknown version is refused rather than read as the newest one:
    // guessing forward parses a future payload with today's assumptions.
    return { valid: false, version: null, signalType: null, payload: null, reason: 'unknown attestation version' };
  }

  const { valid, payload } = verifyJWS(jws);
  if (!valid) {
    return { valid: false, version, signalType: null, payload: null, reason: 'signature does not verify' };
  }
  if (!isAttestation(payload)) {
    return { valid: false, version, signalType: payload?.signal_type ?? null, payload, reason: 'not an authorization attestation' };
  }
  if (!payloadMatchesVersion(payload, version)) {
    // The header is what a consumer routes on without reading the payload, so
    // the two disagreeing means one of them is lying.
    return {
      valid: false, version, signalType: payload.signal_type, payload,
      reason: `header declares v${version} but payload carries ${payload.signal_type}`,
    };
  }
  return { valid: true, version, signalType: payload.signal_type, payload };
}

export interface VerifiableCredential {
  '@context': string[];
  type: string[];
  issuer: { id: string; name: string };
  issuanceDate: string;
  expirationDate: string;
  credentialSubject: {
    id: string;
    trustScore: number;
    sybilScore: number;
    erc8004Registered: boolean;
    moltrustVerified: boolean;
    assessedAt: string;
    chain: string;
  };
  credentialStatus: StatusEntry[];
  proof: {
    type: string;
    created: string;
    verificationMethod: string;
    proofPurpose: string;
    jws: string;
  };
}

/** The DID under which a wallet is the subject of a credential. */
export const walletDid = (address: Address) => `did:pkh:eip155:8453:${address}`;

/**
 * `known` is the score read before the payment was settled, `status` the position
 * reserved then. Without them the wallet is read and the position reserved here.
 */
export async function issueCredential(
  address: Address, known?: AgentScore, status?: StatusEntry[],
): Promise<VerifiableCredential> {
  const agentScore = known ?? await calculateAgentScore(address);

  const now = new Date();
  const expiry = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000); // 7 days

  const credentialSubject = {
    id: walletDid(address),
    trustScore: agentScore.score,
    sybilScore: agentScore.signals.sybilScore,
    erc8004Registered: agentScore.signals.erc8004Registered,
    moltrustVerified: agentScore.signals.moltrustVerified,
    assessedAt: now.toISOString(),
    chain: 'base',
  };

  const credentialStatus = status ?? await reserveStatus(credentialSubject.id, 'AgentTrustCredential');

  // Create JWS over the credential payload
  const jws = await createJWS({
    sub: credentialSubject.id,
    iss: 'did:web:moltrust.ch',
    iat: Math.floor(now.getTime() / 1000),
    exp: Math.floor(expiry.getTime() / 1000),
    vc: credentialSubject,
    credentialStatus,
  });

  return {
    '@context': [
      'https://www.w3.org/2018/credentials/v1',
      'https://moltrust.ch/credentials/v1',
      STATUS_CONTEXT,
    ],
    type: ['VerifiableCredential', 'AgentTrustCredential'],
    issuer: {
      id: 'did:web:moltrust.ch',
      name: 'MoltGuard by MolTrust',
    },
    issuanceDate: now.toISOString(),
    expirationDate: expiry.toISOString(),
    credentialSubject,
    credentialStatus,
    proof: {
      type: 'JsonWebSignature2020',
      created: now.toISOString(),
      verificationMethod: signingKid(),
      proofPurpose: 'assertionMethod',
      jws,
    },
  };
}
