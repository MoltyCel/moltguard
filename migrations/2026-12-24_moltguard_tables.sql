-- 2026-12-24_moltguard_tables.sql
-- The tables only MoltGuard writes. Until 2026-12-24 the service created them
-- itself on first use, which needed the right to create tables in the shared
-- schema. The service no longer does that (docs/invariants/db-role.md).
-- skill_audits, the seventh of these tables, has its own file:
-- 2026-09-19_skill_audits.sql.
--
-- A database that MoltGuard has used before has all of them, and this file
-- changes nothing there. A new database needs it before the first start:
--
--   psql -h /var/run/postgresql -U moltstack -d moltstack -v ON_ERROR_STOP=1 -1 \
--        -f migrations/2026-12-24_moltguard_tables.sql

CREATE TABLE IF NOT EXISTS aeoess_webhook_seen (
    payload_sha256 TEXT PRIMARY KEY,
    event_at       TIMESTAMPTZ NOT NULL,
    seen_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
COMMENT ON TABLE aeoess_webhook_seen IS
    'One row per applied aeoess webhook event (K6-10, ops KLASSEN-SWEEP-1219). Written by moltguard src/routes/webhooks.ts.';

CREATE TABLE IF NOT EXISTS gate_sources (
    ts     TIMESTAMPTZ NOT NULL DEFAULT now(),
    net    TEXT NOT NULL,
    reason TEXT NOT NULL,
    did    TEXT
);
CREATE INDEX IF NOT EXISTS gate_sources_net_ts ON gate_sources (net, ts);
COMMENT ON TABLE gate_sources IS
    'One row per gate decision with the caller network (ops ADOPT-6-NUDGE). Written by moltguard src/services/gateLog.ts.';

CREATE TABLE IF NOT EXISTS plan_guard_usage (
    payer_ref TEXT NOT NULL,
    did       TEXT NOT NULL,
    month     DATE NOT NULL,
    calls     BIGINT NOT NULL DEFAULT 0,
    last_call TIMESTAMPTZ,
    PRIMARY KEY (payer_ref, did, month)
);

CREATE TABLE IF NOT EXISTS x402_receipts (
    tx_hash     TEXT PRIMARY KEY,
    path        TEXT NOT NULL,
    amount_usdc NUMERIC NOT NULL,
    seen_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- An EIP-3009 nonce is single-use on-chain, so this table is not what makes a
-- replay impossible. It stops the second attempt before it costs a facilitator
-- call and a reverted settlement.
CREATE TABLE IF NOT EXISTS x402_authorizations (
    nonce       TEXT PRIMARY KEY,
    payer       TEXT,
    path        TEXT NOT NULL,
    amount_usdc NUMERIC NOT NULL,
    tx_hash     TEXT,
    seen_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS x402_free_calls (
    id            BIGSERIAL PRIMARY KEY,
    ts            TIMESTAMPTZ NOT NULL DEFAULT now(),
    identity_kind TEXT NOT NULL CHECK (identity_kind IN ('wallet', 'did')),
    identity      TEXT NOT NULL,
    via           TEXT NOT NULL,
    net           TEXT NOT NULL,
    path          TEXT NOT NULL,
    price_key     TEXT NOT NULL,
    list_amount   BIGINT NOT NULL,
    proof_sha256  TEXT UNIQUE
);
CREATE INDEX IF NOT EXISTS x402_free_calls_identity_ts ON x402_free_calls (identity, ts);
CREATE INDEX IF NOT EXISTS x402_free_calls_net_ts ON x402_free_calls (net, ts);
COMMENT ON TABLE x402_free_calls IS
    'One row per free x402 call (ops ADOPT-2-FREETIER). Written by moltguard src/services/free-tier.ts.';
