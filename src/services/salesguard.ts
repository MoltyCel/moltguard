// MT Salesguard — Business logic: brand registration, product provenance, reseller authorization
import { randomUUID, createHash } from 'node:crypto';
import { signingKid } from '../crypto/credential-keys.js';
import { createJWS } from './credential.js';
import { reserveStatus, revokedReferences, STATUS_CONTEXT } from './credential-status.js';
import { resolveAAE } from '../lib/aae.js';
import { revocationOf, type Revocation } from './revocation.js';
import {
  createBrand, createProduct, getProducts,
  createReseller, getResellerAuthorizations,
  setDomainChallenge, claimDomainCheck, storeDomainProof,
} from './salesguard-db.js';
import {
  brandMark, challengePlaces, newChallenge, whyNotPublished,
  CHALLENGE_DAYS, CHECK_INTERVAL_SECONDS, PROOF_DAYS, type BrandProofRow,
} from './brand-proof.js';
import {
  type ProductProvenanceCredential, type AuthorizedResellerCredential, type ProofMethod,
} from '../schemas/SalesguardCredentials.js';

/** The mark as the public JSON answers carry it (snake_case, like their other fields). */
function publicMark(brand: BrandProofRow, now: Date) {
  const { brandVerified, brandVerificationNote, brandVerification: proof } = brandMark(brand, now);
  return {
    brand_verified: brandVerified,
    brand_verification_note: brandVerificationNote,
    ...(proof && {
      brand_verification: {
        domain: proof.domain, method: proof.method, verified_at: proof.verifiedAt, expires_at: proof.expiresAt,
      },
    }),
  };
}

/** The brand of a joined record, and its mark. A proven domain is given in the spelling that was proven. */
function recordBrand(row: any, now: Date) {
  const mark = publicMark({ ...row, domain: row.brand_domain }, now);
  const domain = mark.brand_verification?.domain ?? row.brand_domain;
  return { brand: { name: row.brand_name, did: row.brand_did, domain }, ...mark };
}

/** The mark beside a list, when no single brand of it is meant. */
const listMark = (allProven: boolean) => ({
  brand_verified: allProven,
  brand_verification_note: 'see brand_verified and the domain of each entry',
});

/** Entries in `records` for a caller who names no domain. */
const MAX_RECORDS = 50;

// ── Brand Registration ──

export async function registerBrand(name: string, domain: string, contactEmail?: string) {
  const id = randomUUID();
  const did = `did:web:api.moltrust.ch:brands:${id}`;
  const apiKey = `sg_${randomUUID().replace(/-/g, '')}`;

  const brand = await createBrand(did, name, domain, apiKey, contactEmail);

  return {
    did: brand.did,
    api_key: brand.api_key,
    name: brand.name,
    domain: brand.domain,
    ...publicMark(brand, new Date()),
    created_at: brand.created_at,
    _meta: { service: 'moltguard', module: 'mt-salesguard' },
  };
}

// ── Proof of the domain ──

/** A new one-time value for the brand and the two places it can be published at. */
export async function challengeDomain(brand: { id: string; did: string }, host: string) {
  const value = newChallenge();
  const row = await setDomainChallenge(brand.id, value, CHALLENGE_DAYS);
  return {
    did: brand.did,
    domain: host,
    expires_at: row.domain_challenge_expires_at,
    publish: challengePlaces(host, value),
    _meta: { service: 'moltguard', module: 'mt-salesguard' },
  };
}

type OpenChallenge = BrandProofRow & {
  id: string; did: string; domain_challenge?: string | null; domain_challenge_expires_at?: string | Date | null;
};
export type DomainCheck =
  | { ok: true; answer: Record<string, unknown> }
  | { ok: false; status: 409 | 422 | 429; error: string; message: string };

const NO_CHALLENGE: DomainCheck = {
  ok: false, status: 409, error: 'no_challenge',
  message: 'There is no open value for this brand. Ask for one with POST /salesguard/brand/domain/challenge.',
};

/** Looks for the brand's one-time value on `host` and stores the proof when it is there. */
export async function verifyDomain(brand: OpenChallenge, host: string, method: ProofMethod): Promise<DomainCheck> {
  const { domain_challenge: value, domain_challenge_expires_at: until } = brand;
  if (!value || !until || new Date(until) <= new Date()) return NO_CHALLENGE;
  if (!(await claimDomainCheck(brand.id, CHECK_INTERVAL_SECONDS))) {
    return {
      ok: false, status: 429, error: 'too_many_checks',
      message: `One check every ${CHECK_INTERVAL_SECONDS} seconds per brand`,
    };
  }
  const missing = await whyNotPublished(host, method, value);
  if (missing) return { ok: false, status: 422, error: 'proof_not_found', message: missing };

  const proven = await storeDomainProof(brand.id, value, host, method, PROOF_DAYS);
  if (!proven) return NO_CHALLENGE; // used, replaced or expired while we looked
  return {
    ok: true,
    answer: {
      did: proven.did,
      domain: host,
      ...publicMark(proven, new Date()),
      _meta: { service: 'moltguard', module: 'mt-salesguard' },
    },
  };
}

// ── Product Registration (issues ProductProvenanceCredential) ──

export async function registerProduct(
  brand: BrandProofRow & { id: string; did: string; name: string },
  productId: string, productName: string,
  authorizationEnvelope?: any,
) {
  const now = new Date();
  const expiry = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000); // 1 year
  const provenDomain = brandMark(brand, now).brandVerification?.domain;

  const credentialSubject = {
    id: brand.did,
    productId,
    productName,
    brand: brand.name,
    brandDid: brand.did,
    brandDomain: provenDomain ?? (brand.domain || ''),
    ...brandMark(brand, now),
    issuedAt: now.toISOString(),
    authorizationEnvelope: resolveAAE('did:web:moltrust.ch', brand.did, authorizationEnvelope, 365 * 86400),
  };

  // The row gets its id here: it keeps only a hash of the credential, and a
  // revocation of the credential is asked for under this id.
  const rowId = randomUUID();
  const credentialStatus = await reserveStatus(brand.did, 'ProductProvenanceCredential', rowId);

  const jws = await createJWS({
    sub: brand.did,
    iss: 'did:web:moltrust.ch',
    iat: Math.floor(now.getTime() / 1000),
    exp: Math.floor(expiry.getTime() / 1000),
    vc: credentialSubject,
    credentialStatus,
    type: 'ProductProvenanceCredential',
  });

  const credential: ProductProvenanceCredential = {
    '@context': [
      'https://www.w3.org/2018/credentials/v1',
      'https://moltrust.ch/schemas/salesguard/v2',
      STATUS_CONTEXT,
    ],
    type: ['VerifiableCredential', 'ProductProvenanceCredential'],
    issuer: { id: 'did:web:moltrust.ch', name: 'MolTrust' },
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

  const credentialHash = `sha256:${createHash('sha256').update(JSON.stringify(credential)).digest('hex')}`;
  // `base_anchor` was sha256 over the product id and the current time, shaped
  // like a Base transaction hash. Two of two live values were not on Base. The
  // column stays and takes null until something actually anchors.
  await createProduct(brand.id, productId, productName, credentialHash, null, rowId);

  return { credential, credential_hash: credentialHash };
}

// ── Reseller Authorization (issues AuthorizedResellerCredential) ──

export async function authorizeReseller(
  brand: BrandProofRow & { id: string; did: string; name: string },
  resellerDid: string, resellerName: string,
  authorizedSkus: string[], expiresAt: string,
  authorizationEnvelope?: any,
) {
  const now = new Date();
  const expiry = new Date(expiresAt);

  const credentialSubject = {
    id: resellerDid,
    authorizedBy: brand.did,
    brandName: brand.name,
    ...brandMark(brand, now),
    authorizedSkus,
    expiresAt: expiry.toISOString(),
    authorizationEnvelope: resolveAAE('did:web:moltrust.ch', resellerDid, authorizationEnvelope, Math.floor((expiry.getTime() - now.getTime()) / 1000)),
  };

  const rowId = randomUUID(); // as in registerProduct()
  const credentialStatus = await reserveStatus(resellerDid, 'AuthorizedResellerCredential', rowId);

  const jws = await createJWS({
    sub: resellerDid,
    iss: 'did:web:moltrust.ch',
    iat: Math.floor(now.getTime() / 1000),
    exp: Math.floor(expiry.getTime() / 1000),
    vc: credentialSubject,
    credentialStatus,
    type: 'AuthorizedResellerCredential',
  });

  const credential: AuthorizedResellerCredential = {
    '@context': [
      'https://www.w3.org/2018/credentials/v1',
      'https://moltrust.ch/schemas/salesguard/v2',
      STATUS_CONTEXT,
    ],
    type: ['VerifiableCredential', 'AuthorizedResellerCredential'],
    issuer: { id: 'did:web:moltrust.ch', name: 'MolTrust' },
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

  const credentialHash = `sha256:${createHash('sha256').update(JSON.stringify(credential)).digest('hex')}`;

  await createReseller(brand.id, resellerDid, resellerName, authorizedSkus, credentialHash, expiresAt, rowId);

  return { credential, credential_hash: credentialHash };
}

// ── Verify Product ──

/**
 * `domain` is the host name of the brand the caller has in mind. Anyone can
 * register any product ID, under any brand name, and prove a domain of their own.
 * So `verified` is true only for a caller who names the domain, and only while the
 * credential of the record is not revoked
 * (docs/invariants/salesguard-brand-mark.md); without it the answer lists who has
 * a record.
 */
export async function verifyProduct(productId: string, domain?: string) {
  const found = await getProducts(productId, MAX_RECORDS + 1, domain);
  const rows = found.slice(0, MAX_RECORDS);

  // No row means that nobody registered this ID. That is no finding about the
  // product, so there is no risk level. The field stays, as null, for callers
  // that read it unconditionally (docs/invariants/salesguard-brand-mark.md).
  if (rows.length === 0) {
    return {
      product_id: productId,
      verified: false,
      status: 'unknown',
      risk_level: null,
      message: domain
        ? `No brand that has proven the domain ${domain} has a record of this product ID. This does not say whether the product is genuine.`
        : 'No provenance record found for this product ID. This does not say whether the product is genuine.',
      records: [],
      _meta: { service: 'moltguard', module: 'mt-salesguard' },
    };
  }

  // The row outlasts a revocation of its credential. No verdict when that cannot
  // be read (docs/invariants/credential-names-status.md).
  let withdrawn: Map<string, Revocation>;
  try {
    withdrawn = await revokedReferences(rows.map((r) => r.id));
  } catch {
    return { product_id: productId, verified: null, error: 'revocation_status_unavailable' };
  }

  const now = new Date();
  const records = rows.map((r) => ({
    ...recordBrand(r, now),
    credential_hash: r.credential_hash,
    registered_at: r.created_at,
    credential_revoked: withdrawn.get(r.id) ?? null,
  }));
  const standing = records.filter((r) => !r.credential_revoked);
  const proven = standing.filter((r) => r.brand_verified);
  const verified = domain !== undefined && proven.length > 0;
  // The single fields speak for a record only when it is the only one in question.
  const inQuestion = verified ? proven : records;
  const only = inQuestion.length === 1 ? inQuestion[0] : null;

  return {
    product_id: productId,
    verified,
    risk_level: verified ? 'LOW' : 'MEDIUM',
    message: verified
      ? `The registrant that proved control of ${domain} has a record of this product ID. `
        + 'The record is about the ID; it does not examine the item.'
      : standing.length === 0
        ? 'The credential of every record found for this product ID has been revoked. '
          + 'This does not say whether the product is genuine.'
      : domain !== undefined
        ? `A record exists, but the proof of the domain ${domain} has expired.`
        : proven.length > 0
          ? 'Anyone can register a product ID. Add ?domain= with the domain of the brand to get a verdict for that brand.'
          : 'A provenance record exists, but the registrant has not proven that it owns this '
            + 'brand. The record does not confirm that the product is genuine.',
    ...(only ?? { brand: null, ...listMark(verified), credential_hash: null, registered_at: null }),
    records,
    ...(found.length > rows.length && { more_records: true }),
    _meta: { service: 'moltguard', module: 'mt-salesguard' },
  };
}

// ── Verify Reseller ──

/**
 * The answer is built per brand: the newest row of a brand is what that brand
 * says today, and no other brand's row replaces it. The single fields (`brand`,
 * `authorized_skus`, ...) speak for a brand only when it is the only one;
 * otherwise they are null and the caller reads `authorizations` or names the
 * brand (docs/invariants/reseller-verify-per-brand.md).
 */
export async function verifyReseller(resellerDid: string, brandDid?: string) {
  const rows = await getResellerAuthorizations(resellerDid, brandDid);

  if (rows.length === 0) {
    return {
      reseller_did: resellerDid,
      authorized: false,
      authorizations: [],
      message: brandDid
        ? 'No authorization record from this brand found for this reseller.'
        : 'No authorization record found for this reseller.',
      _meta: { service: 'moltguard', module: 'mt-salesguard' },
    };
  }

  // The authorization outlasts a revocation of the reseller's DID, and the row one
  // of the credential. No verdict when either cannot be read
  // (docs/invariants/verdict-asks-revocation.md).
  let revoked: Revocation | null;
  let withdrawn: Map<string, Revocation>;
  try {
    revoked = await revocationOf(resellerDid);
    withdrawn = await revokedReferences(rows.map((r) => r.id));
  } catch {
    return { reseller_did: resellerDid, authorized: null, error: 'revocation_status_unavailable' };
  }

  const now = new Date();
  const authorizations = rows.map((r) => {
    const expired = !!r.expires_at && new Date(r.expires_at) < now;
    return {
      authorized: !expired && !revoked && !withdrawn.has(r.id),
      ...recordBrand(r, now),
      reseller_name: r.reseller_name,
      authorized_skus: r.authorized_skus,
      expires_at: r.expires_at,
      expired,
      credential_revoked: withdrawn.get(r.id) ?? null,
    };
  });
  const only = authorizations.length === 1 ? authorizations[0] : null;

  return {
    reseller_did: resellerDid,
    authorized: authorizations.some((a) => a.authorized),
    reseller_revoked: revoked,
    brand: only?.brand ?? null,
    // Anyone can prove a domain of their own under a known name, so the mark beside
    // `authorized` speaks for a brand only when the caller named it.
    ...(only && brandDid ? publicMark({ ...rows[0], domain: rows[0].brand_domain }, now) : listMark(false)),
    reseller_name: only?.reseller_name ?? null,
    authorized_skus: only?.authorized_skus ?? null,
    expires_at: only?.expires_at ?? null,
    expired: authorizations.every((a) => a.expired),
    authorizations,
    _meta: { service: 'moltguard', module: 'mt-salesguard' },
  };
}
