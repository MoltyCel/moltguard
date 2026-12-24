-- The tables of the shared database that MoltGuard uses and does not create, for
-- db-role.test.ts. Column names and types follow the definitions in moltrust-api
-- (init_db.sql, migrations/, app/migrations/, app/billing.py). Left out: columns
-- no statement of MoltGuard names, unless a test needs one to be refused.
-- When a statement uses a new column or table, add it here and in
-- ops/account/moltguard_role.sql.

-- Owned by the administrator, like some of the tables in production.
CREATE TABLE agents (
    did               TEXT PRIMARY KEY,
    public_key_hex    VARCHAR,
    wallet_address    TEXT,
    revoked_at        TIMESTAMP,
    revocation_reason VARCHAR,
    registration_ip   TEXT
);
CREATE TABLE api_keys (
    id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    key       TEXT UNIQUE NOT NULL,
    owner_did TEXT,
    email     TEXT
);
CREATE TABLE credentials (
    id                     SERIAL PRIMARY KEY,
    subject_did            TEXT REFERENCES agents (did),
    issued_at              TIMESTAMPTZ,
    expires_at             TIMESTAMPTZ,
    revoked                BOOLEAN DEFAULT FALSE,
    authorization_envelope JSONB
);
CREATE TABLE payment_events (
    id           SERIAL PRIMARY KEY,
    tx_hash      VARCHAR(66) UNIQUE,
    from_address VARCHAR(64),
    to_address   VARCHAR(64),
    amount_usdc  NUMERIC(18,6),
    token        VARCHAR(20),
    received_at  TIMESTAMP DEFAULT now(),
    path         TEXT
);
CREATE TABLE request_log (
    id          BIGSERIAL PRIMARY KEY,
    ts          TIMESTAMPTZ NOT NULL DEFAULT now(),
    endpoint    VARCHAR(200) NOT NULL,
    method      VARCHAR(10) NOT NULL,
    status_code INTEGER NOT NULL,
    ip          VARCHAR(50),
    user_agent  VARCHAR(500),
    response_ms INTEGER,
    source      VARCHAR(20) DEFAULT 'fastapi',
    agent_did   VARCHAR(100),
    ip_org      VARCHAR(200),
    ip_country  VARCHAR(100)
);
-- A table MoltGuard has nothing to do with.
CREATE TABLE foreign_table (a INTEGER);

SET ROLE moltstack;

CREATE TABLE agent_payer (did TEXT PRIMARY KEY, payer_ref TEXT NOT NULL);
CREATE TABLE billing_subscriptions (
    stripe_subscription_id TEXT PRIMARY KEY,
    payer_ref              TEXT,
    tier                   TEXT NOT NULL,
    active                 BOOLEAN NOT NULL DEFAULT TRUE
);
CREATE TABLE did_bridges (
    id             SERIAL PRIMARY KEY,
    external_did   VARCHAR(256) NOT NULL UNIQUE,
    moltrust_did   VARCHAR(40) NOT NULL,
    chain          VARCHAR(20) NOT NULL,
    wallet_address VARCHAR(64) NOT NULL
);
CREATE TABLE ip_geo_cache (ip_prefix VARCHAR(45) PRIMARY KEY, ip_org VARCHAR(200), ip_country VARCHAR(100));
CREATE TABLE trust_score_cache (did TEXT PRIMARY KEY, score REAL NOT NULL);
CREATE TABLE endorsements (
    id                 SERIAL PRIMARY KEY,
    endorser_did       TEXT NOT NULL,
    endorsed_did       TEXT NOT NULL,
    skill              TEXT NOT NULL,
    evidence_timestamp TIMESTAMPTZ NOT NULL,
    weight             REAL NOT NULL DEFAULT 1.0
);
CREATE TABLE webhook_events (
    id          SERIAL PRIMARY KEY,
    event       TEXT NOT NULL,
    agent_id    TEXT,
    payload     JSONB,
    received_at TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE gate_decisions (
    id      BIGSERIAL PRIMARY KEY,
    ts      TIMESTAMPTZ NOT NULL DEFAULT now(),
    did     TEXT,
    path    TEXT NOT NULL,
    amount  INTEGER,
    reason  TEXT NOT NULL,
    via     TEXT,
    detail  TEXT,
    invited BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE TABLE graph_edges (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    from_did       TEXT NOT NULL,
    to_did         TEXT NOT NULL,
    context        TEXT DEFAULT 'general',
    outcome_score  DOUBLE PRECISION,
    interaction_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    source         TEXT
);
CREATE TABLE vc_challenges (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    nonce      VARCHAR(64) NOT NULL UNIQUE,
    did        VARCHAR(255),
    expires_at TIMESTAMPTZ NOT NULL,
    used       BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE TABLE wallet_attestations (
    did          VARCHAR(64) PRIMARY KEY,
    wallet       VARCHAR(42) NOT NULL,
    total_usdc   NUMERIC(12,2) NOT NULL DEFAULT 0,
    wallet_score INTEGER NOT NULL DEFAULT 0,
    attested_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE hackathon_keys (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    api_key      VARCHAR(64) NOT NULL UNIQUE,
    email        VARCHAR(255) NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    call_count   INTEGER NOT NULL DEFAULT 0,
    last_used_at TIMESTAMPTZ,
    active       BOOLEAN NOT NULL DEFAULT TRUE
);
CREATE TABLE sas_events (
    id                SERIAL PRIMARY KEY,
    did               VARCHAR(200),
    session_id        VARCHAR(100),
    verdict           VARCHAR(10) NOT NULL,
    residual          NUMERIC(6,3) NOT NULL,
    proposed_type     VARCHAR(50),
    proposed_resource TEXT,
    conflict_type     VARCHAR(50),
    conflict_resource TEXT,
    reason            TEXT,
    created_at        TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE skill_credentials (
    id                     TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
    skill_hash             TEXT NOT NULL UNIQUE,
    agent_did              TEXT NOT NULL,
    skill_name             TEXT NOT NULL,
    skill_version          TEXT NOT NULL,
    github_url             TEXT NOT NULL,
    audit_score            INTEGER NOT NULL,
    audit_findings         JSONB NOT NULL DEFAULT '[]',
    credential             JSONB NOT NULL,
    anchor_tx              TEXT,
    anchor_block           TEXT,
    issued_at              TIMESTAMPTZ DEFAULT now(),
    authorization_envelope JSONB
);
CREATE TABLE brands (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    did           TEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL,
    domain        TEXT,
    api_key       TEXT NOT NULL,
    contact_email TEXT,
    created_at    TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE products (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    brand_id        UUID NOT NULL REFERENCES brands (id),
    product_id      TEXT NOT NULL UNIQUE,
    name            TEXT NOT NULL,
    credential_hash TEXT,
    base_anchor     TEXT
);
CREATE TABLE resellers (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    brand_id        UUID NOT NULL REFERENCES brands (id),
    reseller_did    TEXT NOT NULL,
    reseller_name   TEXT NOT NULL,
    authorized_skus TEXT[] DEFAULT '{}',
    credential_hash TEXT,
    expires_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE prediction_wallets (
    id               SERIAL PRIMARY KEY,
    address          TEXT NOT NULL UNIQUE,
    platform         TEXT NOT NULL DEFAULT 'polymarket',
    linked_did       TEXT,
    linked_at        TIMESTAMPTZ,
    total_bets       INT NOT NULL DEFAULT 0,
    total_volume     NUMERIC(18,6) NOT NULL DEFAULT 0,
    net_pnl          NUMERIC(18,6) NOT NULL DEFAULT 0,
    prediction_score INT NOT NULL DEFAULT 0,
    score_breakdown  JSONB NOT NULL DEFAULT '{}',
    last_synced      TIMESTAMPTZ,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE prediction_market_events (
    id              SERIAL PRIMARY KEY,
    wallet_address  TEXT NOT NULL REFERENCES prediction_wallets (address),
    market_id       TEXT NOT NULL,
    market_question TEXT,
    platform        TEXT NOT NULL DEFAULT 'polymarket',
    outcome         TEXT,
    amount_in       NUMERIC(18,6),
    position        TEXT,
    event_timestamp TIMESTAMPTZ
);
CREATE TABLE flag_records (
    flag_id          VARCHAR(100) PRIMARY KEY,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    market_id        VARCHAR(200) NOT NULL,
    market_question  TEXT,
    market_url       TEXT,
    polymarket_slug  VARCHAR(200),
    anomaly_type     VARCHAR(50),
    anomaly_score    INTEGER,
    price_at_flag    DECIMAL(10,4),
    volume_24h_usd   BIGINT,
    signals          JSONB,
    status           VARCHAR(20) DEFAULT 'pending',
    created_tweet_id VARCHAR(100)
);
CREATE TABLE outcome_records (
    flag_id                 VARCHAR(100) PRIMARY KEY REFERENCES flag_records (flag_id),
    settled_at              TIMESTAMPTZ,
    settlement_outcome      VARCHAR(10),
    price_at_settlement     DECIMAL(10,4),
    price_movement_pct      DECIMAL(10,2),
    verdict                 VARCHAR(20),
    flag_score_contribution DECIMAL(5,2),
    on_chain_anchor         VARCHAR(200),
    outcome_tweet_id        VARCHAR(100)
);

RESET ROLE;
