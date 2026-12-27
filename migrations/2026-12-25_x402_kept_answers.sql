-- 2026-12-25_x402_kept_answers.sql
-- What MoltGuard has to remember about a signed payment so that it never charges
-- twice for one request: which request it belongs to, whether it was handed to the
-- facilitator, and the answer it paid for (docs/invariants/paid-answer-kept.md,
-- docs/invariants/settlement-outcome-unknown.md).
--
-- Needed before the code that uses it. The old code ignores the new columns, so
-- the file can run while the service is up, and again at any time:
--
--   psql -h /var/run/postgresql -U moltstack -d moltstack -v ON_ERROR_STOP=1 -1 \
--        -f migrations/2026-12-25_x402_kept_answers.sql
--
-- No new right: the role moltguard may already read and write this table
-- (ops/account/moltguard_role.sql).

ALTER TABLE x402_authorizations
    ADD COLUMN IF NOT EXISTS route        TEXT,         -- entry of X402_PRICES
    ADD COLUMN IF NOT EXISTS payment_id   TEXT,         -- payment-identifier of the caller, dropped with the answer
    ADD COLUMN IF NOT EXISTS fingerprint  TEXT,         -- digest of method, path and body, without the holder proof
    ADD COLUMN IF NOT EXISTS proof_digest TEXT,         -- digest of the holder proof, issuance routes only
    ADD COLUMN IF NOT EXISTS valid_before BIGINT,       -- validBefore of the authorization, unix seconds
    ADD COLUMN IF NOT EXISTS lease_until  TIMESTAMPTZ,  -- a request is working on this payment until then
    ADD COLUMN IF NOT EXISTS submitted_at TIMESTAMPTZ,  -- last handed to the facilitator
    ADD COLUMN IF NOT EXISTS settled_at   TIMESTAMPTZ,  -- transaction known since
    ADD COLUMN IF NOT EXISTS runs         INTEGER NOT NULL DEFAULT 0,  -- handler runs after settlement
    ADD COLUMN IF NOT EXISTS answer       TEXT;         -- the paid answer as JSON, dropped an hour after settlement

CREATE UNIQUE INDEX IF NOT EXISTS x402_authorizations_payment_id
    ON x402_authorizations (payer, route, payment_id) WHERE payment_id IS NOT NULL;
