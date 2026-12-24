-- 2026-09-19_skill_audits.sql
-- Free audit verdicts, kept against the canonical skill hash so /skill/vet-free
-- can answer for exactly those bytes without a second GitHub fetch.
--
-- Apply by hand, before the first start on a new database:
--   psql -h /var/run/postgresql -U moltstack -d moltstack -v ON_ERROR_STOP=1 -1 \
--        -f migrations/2026-09-19_skill_audits.sql
--
-- Until 2026-12-24 src/services/skill.ts created the same table on first use.
-- The service creates no tables any more (docs/invariants/db-role.md).

CREATE TABLE IF NOT EXISTS skill_audits (
    skill_hash      TEXT PRIMARY KEY,
    skill_name      TEXT,
    skill_version   TEXT,
    github_url      TEXT,
    profile         TEXT NOT NULL,
    score           INTEGER NOT NULL,
    passed          BOOLEAN NOT NULL,
    findings        JSONB NOT NULL DEFAULT '[]'::jsonb,
    auditor_version TEXT NOT NULL,
    audited_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_skill_audits_audited_at ON skill_audits (audited_at DESC);
