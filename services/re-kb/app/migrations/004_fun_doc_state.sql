-- 004_fun_doc_state.sql
-- Move fun-doc's per-function workflow state from state.json (~77 MB JSON)
-- to a Postgres schema. This is the L1 architectural fix for dashboard
-- performance + worker concurrency + data scale.
--
-- Sibling to re_kb (cross-version doc archive). Each fun_doc.functions
-- row optionally pairs with a re_kb.functions row at the same
-- (program, address) — they describe orthogonal concerns:
--   re_kb.functions      = "what's documented" (cross-version archive)
--   fun_doc.functions    = "where in fun-doc's workflow this entry sits"
--                          (score, last_processed, audit_count, deductions)
--
-- Database: bsim (existing)
-- Requires: 001_create_schema.sql + 003_function_doc_archive.sql applied
-- Run:      psql -h 10.0.10.30 -U ben -d bsim -f 004_fun_doc_state.sql

BEGIN;

CREATE SCHEMA IF NOT EXISTS fun_doc;

-- =========================================================================
-- 1. fun_doc.functions  --  per-function workflow state
-- =========================================================================
--
-- One row per (program, address) tracked by fun-doc. Identity key matches
-- the legacy state.json dict key format ("<program_path>::<address>") so
-- cross-references between PG and any remaining JSON fixtures are trivial.
--
-- 100%-present fields are first-class columns; sparse fields (audit/cost/
-- escalation) live in JSONB `extra` for flexibility without table churn.

CREATE TABLE IF NOT EXISTS fun_doc.functions (
    key                  TEXT PRIMARY KEY,        -- "<program>::<address>"
    program              TEXT NOT NULL,           -- "/Mods/PD2-S12/D2Game.dll"
    program_name         TEXT NOT NULL,           -- "D2Game.dll"
    address              TEXT NOT NULL,           -- "6fc21000"
    name                 TEXT NOT NULL,           -- current Ghidra symbol

    -- Scoring (100% present in state.json sample)
    score                INTEGER,                 -- 0-100; NULL = unscored
    fixable              NUMERIC,                 -- deductable points
    has_custom_name      BOOLEAN NOT NULL DEFAULT FALSE,
    has_plate_comment    BOOLEAN NOT NULL DEFAULT FALSE,
    is_thunk             BOOLEAN NOT NULL DEFAULT FALSE,
    is_external          BOOLEAN NOT NULL DEFAULT FALSE,
    is_leaf              BOOLEAN NOT NULL DEFAULT FALSE,
    classification       TEXT,

    -- Workflow
    last_result          TEXT,
    last_processed       TIMESTAMPTZ,

    -- Call graph
    caller_count         INTEGER NOT NULL DEFAULT 0,
    call_graph_layer     INTEGER,
    callees              JSONB NOT NULL DEFAULT '[]'::jsonb,

    -- Score detail
    deductions           JSONB NOT NULL DEFAULT '[]'::jsonb,

    -- Sparse / optional / future fields (audit_count, escalation_count,
    -- consecutive_fails, stagnation_runs, attempts, cost tracking, etc.)
    extra                JSONB NOT NULL DEFAULT '{}'::jsonb,

    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Indexes — covering the dashboard's common queries.
CREATE INDEX IF NOT EXISTS idx_funcs_program_name
    ON fun_doc.functions (program_name);
CREATE INDEX IF NOT EXISTS idx_funcs_score
    ON fun_doc.functions (score);
CREATE INDEX IF NOT EXISTS idx_funcs_program_score
    ON fun_doc.functions (program_name, score);
CREATE INDEX IF NOT EXISTS idx_funcs_last_processed
    ON fun_doc.functions (last_processed DESC NULLS LAST);
CREATE INDEX IF NOT EXISTS idx_funcs_scoreable
    ON fun_doc.functions (program_name, score)
    WHERE NOT is_thunk AND NOT is_external;
CREATE INDEX IF NOT EXISTS idx_funcs_address
    ON fun_doc.functions (program_name, address);

-- Lightweight trigger: keep updated_at fresh on any row modification.
CREATE OR REPLACE FUNCTION fun_doc.set_updated_at()
RETURNS TRIGGER AS $$ BEGIN NEW.updated_at = NOW(); RETURN NEW; END $$
LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_funcs_updated_at ON fun_doc.functions;
CREATE TRIGGER trg_funcs_updated_at
    BEFORE UPDATE ON fun_doc.functions
    FOR EACH ROW EXECUTE FUNCTION fun_doc.set_updated_at();

-- =========================================================================
-- 2. fun_doc.queue  --  priority queue (pinned functions)
-- =========================================================================
--
-- Replaces priority_queue.json's 'pinned' list. References functions by key
-- with cascade delete so cleaning state stays consistent.

CREATE TABLE IF NOT EXISTS fun_doc.queue (
    function_key         TEXT PRIMARY KEY
                              REFERENCES fun_doc.functions(key) ON DELETE CASCADE,
    pinned_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    pinned_by            TEXT,                    -- user / source
    pinned_reason        TEXT
);

CREATE INDEX IF NOT EXISTS idx_queue_pinned_at
    ON fun_doc.queue (pinned_at);

-- =========================================================================
-- 3. fun_doc.config  --  singleton workspace config
-- =========================================================================
--
-- Replaces state.json top-level fields (project_folder, active_binary,
-- last_scan) plus priority_queue.json's 'config' and 'meta' blobs.
-- Single row, enforced by CHECK constraint.

CREATE TABLE IF NOT EXISTS fun_doc.config (
    id                   INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    project_folder       TEXT,
    active_binary        TEXT,
    last_scan            TIMESTAMPTZ,
    queue_config         JSONB NOT NULL DEFAULT '{}'::jsonb,
    queue_meta           JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

DROP TRIGGER IF EXISTS trg_config_updated_at ON fun_doc.config;
CREATE TRIGGER trg_config_updated_at
    BEFORE UPDATE ON fun_doc.config
    FOR EACH ROW EXECUTE FUNCTION fun_doc.set_updated_at();

-- Ensure the singleton row exists (idempotent).
INSERT INTO fun_doc.config (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

-- =========================================================================
-- 4. fun_doc.sessions  --  worker session log (replaces state.json sessions)
-- =========================================================================

CREATE TABLE IF NOT EXISTS fun_doc.sessions (
    id                   BIGSERIAL PRIMARY KEY,
    session_id           TEXT,
    started_at           TIMESTAMPTZ,
    ended_at             TIMESTAMPTZ,
    worker_id            TEXT,
    binary_name          TEXT,
    function_count       INTEGER,
    tool_calls           INTEGER,
    cost_usd             NUMERIC,
    metadata             JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sessions_started_at
    ON fun_doc.sessions (started_at DESC NULLS LAST);
CREATE INDEX IF NOT EXISTS idx_sessions_session_id
    ON fun_doc.sessions (session_id);

-- =========================================================================
-- 5. Verification
-- =========================================================================

SELECT tablename FROM pg_tables
WHERE schemaname = 'fun_doc'
ORDER BY tablename;

SELECT 'fun_doc.functions cols' AS k, COUNT(*)::text AS v
FROM information_schema.columns
WHERE table_schema = 'fun_doc' AND table_name = 'functions';

COMMIT;
