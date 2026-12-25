// MT Salesguard — Database operations
import { lookupForms, storedForm } from '../lib/api-key-store.js';
import { query } from './db.js';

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

export async function getProduct(productId: string) {
  const result = await query(
    `SELECT p.*, b.name AS brand_name, b.did AS brand_did, b.domain AS brand_domain
     FROM products p
     JOIN brands b ON p.brand_id = b.id
     WHERE p.product_id = $1`,
    [productId]
  );
  return result.rows[0] || null;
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
    `SELECT DISTINCT ON (b.did) r.*, b.name AS brand_name, b.did AS brand_did, b.domain AS brand_domain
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
