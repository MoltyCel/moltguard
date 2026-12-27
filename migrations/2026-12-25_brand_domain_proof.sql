-- 2026-12-25_brand_domain_proof.sql
-- A brand can prove its domain, and two brands can use the same product ID
-- (docs/invariants/salesguard-brand-mark.md, ops SALESGUARD-DOMAIN-NACHWEIS-1223).
--
-- brands gets seven nullable columns; every existing brand stays unproven.
-- products loses the rule "one row per product ID" and gets "one row per brand
-- and product ID". No row changes.
--
-- Needed before the code that uses it is deployed, together with the grants in
-- ops/account/moltguard_role.sql. Both in one transaction, as the database
-- administrator; both can run again at any time:
--
--   sudo -u postgres psql -X -d moltstack -v ON_ERROR_STOP=1 -1 \
--        -f migrations/2026-12-25_brand_domain_proof.sql -f ops/account/moltguard_role.sql

ALTER TABLE brands
    ADD COLUMN IF NOT EXISTS domain_challenge            TEXT,
    ADD COLUMN IF NOT EXISTS domain_challenge_expires_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS domain_checked_at           TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS proven_domain               TEXT,
    ADD COLUMN IF NOT EXISTS domain_proof_method         TEXT,
    ADD COLUMN IF NOT EXISTS domain_proven_at            TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS domain_proof_expires_at     TIMESTAMPTZ;

-- A proof is stored whole or not at all.
ALTER TABLE brands DROP CONSTRAINT IF EXISTS brands_domain_proof_whole;
ALTER TABLE brands ADD CONSTRAINT brands_domain_proof_whole CHECK (
    num_nonnulls(proven_domain, domain_proof_method, domain_proven_at, domain_proof_expires_at) IN (0, 4)
    AND (domain_proof_method IS NULL OR domain_proof_method IN ('dns-txt', 'well-known'))
);
CREATE INDEX IF NOT EXISTS idx_brands_proven_domain ON brands (proven_domain);

-- The new rule first, so that there is no moment without one.
CREATE UNIQUE INDEX IF NOT EXISTS products_brand_id_product_id_key ON products (brand_id, product_id);
ALTER TABLE products DROP CONSTRAINT IF EXISTS products_product_id_key;
DROP INDEX IF EXISTS products_product_id_key;
