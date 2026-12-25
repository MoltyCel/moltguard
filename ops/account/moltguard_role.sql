-- moltguard_role.sql
-- The database role MoltGuard logs in with, and everything it may do. MoltGuard
-- shares the database with moltrust-api; this role reaches the tables MoltGuard's
-- own statements name and nothing else (docs/invariants/db-role.md).
--
-- Apply as the database administrator, because some of the tables belong to
-- `postgres` and the rest to `moltstack`:
--
--   sudo -u postgres psql -d moltstack -v ON_ERROR_STOP=1 -1 -f ops/account/moltguard_role.sql
--
-- It names columns of migrations/2026-12-25_brand_domain_proof.sql, so that file
-- comes first. The file can run again at any time: it takes every right back first and grants
-- the list below. It ends with an error, and changes nothing, if the role could
-- reach a table that is not on the list.
--
-- No password: PostgreSQL recognises the operating system account `moltguard`
-- on the local socket (`peer`).

DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'moltguard') THEN
    CREATE ROLE moltguard;
  END IF;
END $$;
ALTER ROLE moltguard WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM moltguard;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM moltguard;
REVOKE ALL ON SCHEMA public FROM moltguard;
GRANT USAGE ON SCHEMA public TO moltguard;

-- Tables of moltrust-api that MoltGuard only reads. Where a table holds more
-- than MoltGuard asks for, the grant names the columns.
GRANT SELECT (did, public_key_hex, wallet_address, revoked_at, revocation_reason) ON agents TO moltguard;
GRANT SELECT (key, owner_did) ON api_keys TO moltguard;
GRANT SELECT (did, payer_ref) ON agent_payer TO moltguard;
GRANT SELECT (payer_ref, active, tier) ON billing_subscriptions TO moltguard;
GRANT SELECT ON credentials TO moltguard;
GRANT SELECT ON did_bridges TO moltguard;
GRANT SELECT ON ip_geo_cache TO moltguard;
GRANT SELECT ON outcome_records TO moltguard;

-- Shared tables MoltGuard writes. SELECT on single columns is what PostgreSQL
-- asks for in the WHERE of a DELETE and in ON CONFLICT.
GRANT INSERT ON request_log TO moltguard;
GRANT INSERT ON webhook_events TO moltguard;
GRANT INSERT, SELECT (tx_hash) ON payment_events TO moltguard;
GRANT DELETE, SELECT (did) ON trust_score_cache TO moltguard;
GRANT SELECT, DELETE, UPDATE (weight, evidence_timestamp) ON endorsements TO moltguard;
GRANT INSERT, DELETE, SELECT (ts) ON gate_decisions TO moltguard;
GRANT SELECT, INSERT ON graph_edges TO moltguard;
GRANT SELECT, INSERT, DELETE, UPDATE (used) ON vc_challenges TO moltguard;
GRANT SELECT, INSERT, UPDATE ON wallet_attestations TO moltguard;

-- MoltGuard's own products.
GRANT SELECT, INSERT, UPDATE (domain_challenge, domain_challenge_expires_at, domain_checked_at,
  proven_domain, domain_proof_method, domain_proven_at, domain_proof_expires_at) ON brands TO moltguard;
GRANT SELECT, INSERT ON products TO moltguard;
GRANT SELECT, INSERT ON resellers TO moltguard;
GRANT SELECT, INSERT ON flag_records TO moltguard;
GRANT SELECT, INSERT ON hackathon_keys TO moltguard;
GRANT SELECT, INSERT ON sas_events TO moltguard;
GRANT SELECT, INSERT, UPDATE ON prediction_wallets TO moltguard;
GRANT SELECT, INSERT, UPDATE ON prediction_market_events TO moltguard;
GRANT SELECT, INSERT, UPDATE (anchor_tx, anchor_block) ON skill_credentials TO moltguard;

-- The tables of migrations/2026-09-19_skill_audits.sql and
-- migrations/2026-12-24_moltguard_tables.sql.
GRANT SELECT, INSERT, UPDATE ON skill_audits TO moltguard;
GRANT INSERT, SELECT (payload_sha256) ON aeoess_webhook_seen TO moltguard;
GRANT INSERT, DELETE, SELECT (ts) ON gate_sources TO moltguard;
GRANT SELECT, INSERT, UPDATE ON plan_guard_usage TO moltguard;
GRANT SELECT, INSERT, UPDATE, DELETE ON x402_receipts TO moltguard;
GRANT SELECT, INSERT, UPDATE, DELETE ON x402_authorizations TO moltguard;
GRANT SELECT, INSERT, DELETE ON x402_free_calls TO moltguard;

-- Numbered rows: an INSERT also needs the counter behind the number.
DO $$
DECLARE s regclass;
BEGIN
  FOR s IN
    SELECT DISTINCT q.oid::regclass
      FROM pg_attrdef d
      JOIN pg_depend p ON p.classid = 'pg_attrdef'::regclass AND p.objid = d.oid AND p.refclassid = 'pg_class'::regclass
      JOIN pg_class q ON q.oid = p.refobjid AND q.relkind = 'S'
      JOIN pg_class t ON t.oid = d.adrelid AND t.relnamespace = 'public'::regnamespace
     WHERE has_table_privilege('moltguard', t.oid, 'INSERT')
  LOOP
    EXECUTE format('GRANT USAGE ON SEQUENCE %s TO moltguard', s);
  END LOOP;
END $$;

-- What the role can reach without a grant of its own comes from a grant to
-- everyone or from a membership. Neither may exist.
DO $$
DECLARE extra text;
BEGIN
  SELECT string_agg(c.relname, ', ' ORDER BY c.relname) INTO extra
    FROM pg_class c
   WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
     AND (has_any_column_privilege('moltguard', c.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
          OR has_table_privilege('moltguard', c.oid, 'DELETE, TRUNCATE, TRIGGER'))
     AND NOT EXISTS (SELECT FROM aclexplode(c.relacl) a WHERE a.grantee = 'moltguard'::regrole)
     AND NOT EXISTS (SELECT FROM pg_attribute t, aclexplode(t.attacl) a
                      WHERE t.attrelid = c.oid AND a.grantee = 'moltguard'::regrole);
  IF extra IS NOT NULL THEN
    RAISE EXCEPTION 'role moltguard also reaches: %', extra;
  END IF;
  IF has_schema_privilege('moltguard', 'public', 'CREATE') THEN
    RAISE EXCEPTION 'role moltguard may create tables in schema public';
  END IF;
  IF EXISTS (SELECT FROM pg_auth_members WHERE member = 'moltguard'::regrole) THEN
    RAISE EXCEPTION 'role moltguard is a member of another role';
  END IF;
END $$;
