// MT Salesguard — Database operations
import { lookupForms, storedForm } from '../lib/api-key-store.js';
import { query } from './db.js';

/** The brand next to a record, with the columns brandMark() reads, for a statement that joins `brands b`. */
const BRAND = 'b.name AS brand_name, b.did AS brand_did, b.domain AS brand_domain, '
  + 'b.proven_domain, b.domain_proof_method, b.domain_proven_at, b.domain_proof_expires_at';

// ── Brands ──

export async function createBrand(
  did: string, name: string, domain: string, apiKey: string, contactEmail?: string
) {
  const result = await query(
    `INSERT INTO brands (did, name, domain, api_key, contact_email)
     VALUES ($1, $2, $3, $4, $5)
     RETURNING *`,
    [did, name, domain, storedForm(apiKey), contactEmail || null]
  );
  // The row holds the digest (docs/invariants/stored-keys-digest.md); the caller
  // passes the key on to the brand, this once.
  return { ...result.rows[0], api_key: apiKey };
}

export async function getBrandByApiKey(apiKey: string) {
  const result = await query(
    `SELECT * FROM brands WHERE api_key = ANY($1::text[])`,
    [lookupForms(apiKey)]
  );
  return result.rows[0] || null;
}

export async function getBrandByDid(did: string) {
  const result = await query(
    `SELECT * FROM brands WHERE did = $1`,
    [did]
  );
  return result.rows[0] || null;
}

// ── Proof of the domain (services/brand-proof.ts) ──

/** Stores a new one-time value. It replaces an open one; a proof that still counts stays. */
export async function setDomainChallenge(brandId: string, challenge: string, days: number) {
  const result = await query(
    `UPDATE brands SET domain_challenge = $2, domain_challenge_expires_at = now() + make_interval(days => $3)
     WHERE id = $1
     RETURNING domain_challenge_expires_at`,
    [brandId, challenge, days]
  );
  return result.rows[0];
}

/** Takes the brand's one check per interval; false when it is used up. */
export async function claimDomainCheck(brandId: string, seconds: number): Promise<boolean> {
  const result = await query(
    `UPDATE brands SET domain_checked_at = now()
     WHERE id = $1 AND (domain_checked_at IS NULL OR domain_checked_at <= now() - make_interval(secs => $2))
     RETURNING id`,
    [brandId, seconds]
  );
  return result.rows.length > 0;
}

/**
 * Turns the one-time value into a proof and uses it up. Null when it is used,
 * replaced or too old. A domain has one proven brand: whoever controls it now
 * ends the proof of whoever controlled it before.
 */
export async function storeDomainProof(
  brandId: string, challenge: string, domain: string, method: string, days: number
) {
  const result = await query(
    `WITH proof AS (
       UPDATE brands SET proven_domain = $3, domain_proof_method = $4, domain_proven_at = now(),
         domain_proof_expires_at = now() + make_interval(days => $5),
         domain_challenge = NULL, domain_challenge_expires_at = NULL
       WHERE id = $1 AND domain_challenge = $2 AND domain_challenge_expires_at > now()
       RETURNING *
     ), ended AS (
       UPDATE brands SET proven_domain = NULL, domain_proof_method = NULL, domain_proven_at = NULL,
         domain_proof_expires_at = NULL
       WHERE proven_domain = $3 AND id <> $1 AND EXISTS (SELECT 1 FROM proof)
     )
     SELECT * FROM proof`,
    [brandId, challenge, domain, method, days]
  );
  return result.rows[0] || null;
}

// ── Products ──

export async function createProduct(
  brandId: string, productId: string, name: string,
  credentialHash: string, baseAnchor: string | null, id: string
) {
  const result = await query(
    `INSERT INTO products (brand_id, product_id, name, credential_hash, base_anchor, id)
     VALUES ($1, $2, $3, $4, $5, $6)
     RETURNING *`,
    [brandId, productId, name, credentialHash, baseAnchor, id]
  );
  return result.rows[0];
}

/**
 * The records of this product ID, one per brand, oldest first and at most `limit`,
 * or only those of brands that have proven `domain`. Nobody else can add to the
 * second list, so the limit never decides a verdict.
 */
export async function getProducts(productId: string, limit: number, domain?: string) {
  const result = await query(
    `SELECT p.*, ${BRAND}
     FROM products p
     JOIN brands b ON p.brand_id = b.id
     WHERE p.product_id = $1 AND ($2::text IS NULL OR b.proven_domain = $2::text)
     ORDER BY p.created_at, p.id
     LIMIT $3`,
    [productId, domain ?? null, limit]
  );
  return result.rows;
}

/** The SKUs in `skus` that are not products of this brand. */
export async function skusNotOwnedByBrand(brandId: string, skus: string[]): Promise<string[]> {
  const result = await query(
    `SELECT product_id FROM products WHERE brand_id = $1 AND product_id = ANY($2::text[])`,
    [brandId, skus]
  );
  const owned = new Set(result.rows.map((r: { product_id: string }) => r.product_id));
  return skus.filter((s) => !owned.has(s));
}

// ── Resellers ──

export async function createReseller(
  brandId: string, resellerDid: string, resellerName: string,
  authorizedSkus: string[], credentialHash: string, expiresAt: string, id: string
) {
  const result = await query(
    `INSERT INTO resellers (brand_id, reseller_did, reseller_name, authorized_skus, credential_hash, expires_at, id)
     VALUES ($1, $2, $3, $4, $5, $6, $7)
     RETURNING *`,
    [brandId, resellerDid, resellerName, authorizedSkus, credentialHash, expiresAt, id]
  );
  return result.rows[0];
}

/**
 * The newest authorization of each brand for this reseller, or of `brandDid`
 * only. No LIMIT: anyone can register a brand and enter a row for any DID, so a
 * cut would let one brand hide another (docs/invariants/reseller-verify-per-brand.md).
 */
export async function getResellerAuthorizations(resellerDid: string, brandDid?: string) {
  const result = await query(
    `SELECT DISTINCT ON (b.did) r.*, ${BRAND}
     FROM resellers r
     JOIN brands b ON r.brand_id = b.id
     WHERE r.reseller_did = $1 AND ($2::text IS NULL OR b.did = $2::text)
     ORDER BY b.did, r.created_at DESC NULLS LAST, r.id`,
    [resellerDid, brandDid ?? null]
  );
  return result.rows;
}

export async function getResellersByBrand(brandId: string) {
  const result = await query(
    `SELECT * FROM resellers WHERE brand_id = $1 ORDER BY created_at DESC`,
    [brandId]
  );
  return result.rows;
}
