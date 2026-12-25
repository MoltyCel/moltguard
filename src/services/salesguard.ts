// MT Salesguard — Business logic: brand registration, product provenance, reseller authorization
import { randomUUID, createHash } from 'node:crypto';
import { signingKid } from '../crypto/credential-keys.js';
import { createJWS } from './credential.js';
import { reserveStatus, revokedReferences, STATUS_CONTEXT } from './credential-status.js';
import { resolveAAE } from '../lib/aae.js';
import { revocationOf, type Revocation } from './revocation.js';
import {
  createBrand, getBrandByApiKey, createProduct, getProduct,
  createReseller, getResellerAuthorizations,
} from './salesguard-db.js';
import {
  UNPROVEN_BRAND,
  type ProductProvenanceCredential, type AuthorizedResellerCredential,
} from '../schemas/SalesguardCredentials.js';

// The mark as the public JSON answers carry it (snake_case, like their other fields).
const BRAND_MARK = {
  brand_verified: UNPROVEN_BRAND.brandVerified,
  brand_verification_note: UNPROVEN_BRAND.brandVerificationNote,
};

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
    ...BRAND_MARK,
    created_at: brand.created_at,
    _meta: { service: 'moltguard', module: 'mt-salesguard' },
  };
}

// ── Product Registration (issues ProductProvenanceCredential) ──

export async function registerProduct(
  brand: { id: string; did: string; name: string; domain: string },
  productId: string, productName: string,
  authorizationEnvelope?: any,
) {
  const now = new Date();
  const expiry = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000); // 1 year

  const credentialSubject = {
    id: brand.did,
    productId,
    productName,
    brand: brand.name,
    brandDid: brand.did,
    brandDomain: brand.domain || '',
    ...UNPROVEN_BRAND,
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
      'https://moltrust.ch/schemas/salesguard/v1',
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
  brand: { id: string; did: string; name: string },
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
    ...UNPROVEN_BRAND,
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
      'https://moltrust.ch/schemas/salesguard/v1',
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

export async function verifyProduct(productId: string) {
  const product = await getProduct(productId);

  // No row means that nobody registered this ID. That is no finding about the
  // product, so there is no risk level. The field stays, as null, for callers
  // that read it unconditionally (docs/invariants/salesguard-brand-mark.md).
  if (!product) {
    return {
      product_id: productId,
      verified: false,
      status: 'unknown',
      risk_level: null,
      message: 'No provenance record found for this product ID. This does not say whether the product is genuine.',
      _meta: { service: 'moltguard', module: 'mt-salesguard' },
    };
  }

  // A row shows that someone registered this product under this brand name. No
  // check establishes that the registrant is the brand, so the answer is not
  // `verified` (docs/invariants/salesguard-brand-mark.md).
  return {
    product_id: product.product_id,
    verified: false,
    risk_level: 'MEDIUM',
    message: 'A provenance record exists, but the registrant has not proven that it owns this '
      + 'brand. The record does not confirm that the product is genuine.',
    ...BRAND_MARK,
    brand: {
      name: product.brand_name,
      did: product.brand_did,
      domain: product.brand_domain,
    },
    credential_hash: product.credential_hash,
    registered_at: product.created_at,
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
      brand: { name: r.brand_name, did: r.brand_did },
      brand_verified: BRAND_MARK.brand_verified,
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
    ...BRAND_MARK,
    reseller_name: only?.reseller_name ?? null,
    authorized_skus: only?.authorized_skus ?? null,
    expires_at: only?.expires_at ?? null,
    expired: authorizations.every((a) => a.expired),
    authorizations,
    _meta: { service: 'moltguard', module: 'mt-salesguard' },
  };
}
