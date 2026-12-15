-- 003_function_doc_archive.sql
-- Extend re_kb.functions to act as the cross-version function-documentation
-- archive that fun-doc workers and the Ghidra merge tool both read/write.
--
-- Per the Q1-Q6 design:
--   Q1 storage:    extend existing re_kb.functions in bsim Postgres
--   Q2 matching:   opcode hash + BSim LSH signature columns indexed for cascade
--   Q3 collisions: field-level provenance + conflict queue tables
--   Q4 schema:     full mirror of merge_program_documentation categories +
--                  linked data type definitions
--   Q5 lifecycle:  no schema change — handled by API layer
--   Q6 AI judge:   re_kb.doc_conflict_queue table + heuristics resolution log
--
-- Database: bsim
-- Requires: 001_create_schema.sql applied
-- Run with: psql -h 10.0.10.30 -U ben -d bsim -f 003_function_doc_archive.sql

BEGIN;

-- Required: lshvector extension provides the LSHVECTOR type and the
-- lshvector_compare(a, b) -> (sim, sig) function used by tier 2.
-- The bsim-postgres-v2 image already builds and installs this extension.
CREATE EXTENSION IF NOT EXISTS lshvector;

-- =========================================================================
-- 1. Augment re_kb.functions with matching keys + full doc payload
-- =========================================================================

-- Matching keys for the Q2 cascade. NULL until populated by an ingest run
-- that has access to the binary. Indexed for fast tier-1/tier-2 lookup.
ALTER TABLE re_kb.functions
    ADD COLUMN IF NOT EXISTS opcode_hash       VARCHAR(64),
    ADD COLUMN IF NOT EXISTS bsim_signature    LSHVECTOR,
    ADD COLUMN IF NOT EXISTS function_size_bytes INTEGER,
    ADD COLUMN IF NOT EXISTS instruction_count  INTEGER,
    ADD COLUMN IF NOT EXISTS basic_block_count  INTEGER;

-- Function metadata fields not yet present (mirror merge_program_documentation
-- categories beyond what 001 already covered)
ALTER TABLE re_kb.functions
    ADD COLUMN IF NOT EXISTS no_return        BOOLEAN     DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS is_thunk         BOOLEAN     DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS function_tags    TEXT[]      DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS source_archive   VARCHAR(100); -- e.g., 'NTAPI', 'D2_DataTypes'

-- Rich payload as JSONB blobs. Each is a structured representation that
-- merge_program_documentation can write and read back symmetrically.
--
--   locals: [{name, data_type, storage, source_type}]
--   instruction_comments: [{address_offset, type: 'EOL'|'PRE'|'POST'|'REPEATABLE', text}]
--                          (offset relative to function entry, so portable across
--                           same-content-different-base copies)
--   referenced_data_types: [{name, kind: 'struct'|'enum'|'typedef'|...,
--                             definition_json: {...}, category_path}]
--   referenced_globals:    [{name, address_offset, data_type, plate_comment}]
--                          (offset is relative to image base)
--   referenced_labels:     [{name, address_offset, namespace}]
--   equates_referenced:    [{operand_index, name, value, address_offset}]
ALTER TABLE re_kb.functions
    ADD COLUMN IF NOT EXISTS locals                 JSONB DEFAULT '[]',
    ADD COLUMN IF NOT EXISTS instruction_comments   JSONB DEFAULT '[]',
    ADD COLUMN IF NOT EXISTS referenced_data_types  JSONB DEFAULT '[]',
    ADD COLUMN IF NOT EXISTS referenced_globals     JSONB DEFAULT '[]',
    ADD COLUMN IF NOT EXISTS referenced_labels      JSONB DEFAULT '[]',
    ADD COLUMN IF NOT EXISTS equates_referenced     JSONB DEFAULT '[]';

-- Score/quality tracking
ALTER TABLE re_kb.functions
    ADD COLUMN IF NOT EXISTS score_effective    INTEGER,
    ADD COLUMN IF NOT EXISTS last_match_tier    VARCHAR(10), -- 'hash' | 'bsim' | 'fuzzy' | 'manual'
    ADD COLUMN IF NOT EXISTS last_match_score   FLOAT;       -- confidence 0.0-1.0

-- Provenance: which fun-doc run / merge / manual edit produced this record
ALTER TABLE re_kb.functions
    ADD COLUMN IF NOT EXISTS source_run_id      VARCHAR(64),
    ADD COLUMN IF NOT EXISTS source_tool        VARCHAR(40); -- 'fun_doc' | 'merge' | 'manual' | 'propagation'

-- =========================================================================
-- 2. Indexes on matching keys (Q2 cascade tiers)
-- =========================================================================

-- Tier 1 (hash exact)
CREATE INDEX IF NOT EXISTS idx_functions_opcode_hash
    ON re_kb.functions (opcode_hash) WHERE opcode_hash IS NOT NULL;

-- Tier 2 (BSim LSH similarity) — GIN index on the LSHVECTOR column using
-- the lshvector extension's `%` overlap operator. Candidate filtering uses
-- `WHERE bsim_signature % $1` which the GIN index serves; final scoring
-- uses lshvector_compare(a, b).sim against the threshold.
CREATE INDEX IF NOT EXISTS idx_functions_bsim_signature_gin
    ON re_kb.functions USING gin (bsim_signature gin_lshvector_ops)
    WHERE bsim_signature IS NOT NULL;

-- Tier 3 (fuzzy heuristics) - composite index on shape signals
CREATE INDEX IF NOT EXISTS idx_functions_shape
    ON re_kb.functions (function_size_bytes, instruction_count, basic_block_count)
    WHERE function_size_bytes IS NOT NULL;

-- Score-gating index for Q5-D fast lookup ("only auto-apply if score >= 80")
CREATE INDEX IF NOT EXISTS idx_functions_score_effective
    ON re_kb.functions (score_effective DESC) WHERE score_effective IS NOT NULL;

-- =========================================================================
-- 3. Per-field provenance map (Q3 D — provenance per field is the killer feature)
-- =========================================================================
--
-- One row per (function_id, field_name) pair tracking where the current value
-- of that field came from. When the AI judge picks "version A's plate" +
-- "version B's signature" + "version C's locals", three rows describe each
-- decision so audit/revert is precise.

CREATE TABLE IF NOT EXISTS re_kb.doc_field_provenance (
    id                 SERIAL PRIMARY KEY,
    function_id        INTEGER       NOT NULL REFERENCES re_kb.functions(id) ON DELETE CASCADE,
    field_name         VARCHAR(60)   NOT NULL,         -- 'plate_comment' | 'prototype' | 'locals' | ...
    source_binary      VARCHAR(100),
    source_version     VARCHAR(20),
    source_address     VARCHAR(20),
    source_score       INTEGER,
    source_run_id      VARCHAR(64),
    source_tool        VARCHAR(40),
    decision_method    VARCHAR(80)   NOT NULL,         -- 'first_write' | 'overwrite_empty' |
                                                       -- 'heuristic_<rule>' | 'ai_judge' | 'manual'
    decision_reason    TEXT,                           -- human-readable rationale
    confidence         FLOAT,
    set_at             TIMESTAMPTZ   DEFAULT NOW(),
    UNIQUE(function_id, field_name)
);

CREATE INDEX IF NOT EXISTS idx_field_provenance_function
    ON re_kb.doc_field_provenance (function_id);
CREATE INDEX IF NOT EXISTS idx_field_provenance_method
    ON re_kb.doc_field_provenance (decision_method);

-- =========================================================================
-- 4. Conflict queue (Q6 E — async AI judge backlog)
-- =========================================================================
--
-- When heuristics can't resolve a field-level conflict, an entry lands here.
-- A background worker (re-universe/scripts/doc_conflict_worker.py) drains
-- the queue, calls an AI provider per fun-doc's provider_models config, and
-- updates re_kb.functions + re_kb.doc_field_provenance with the decision.

CREATE TABLE IF NOT EXISTS re_kb.doc_conflict_queue (
    id                 SERIAL PRIMARY KEY,
    function_id        INTEGER       NOT NULL REFERENCES re_kb.functions(id) ON DELETE CASCADE,
    field_name         VARCHAR(60)   NOT NULL,
    existing_value     JSONB         NOT NULL,          -- structured: {value, source_*, score}
    incoming_value     JSONB         NOT NULL,
    function_context   JSONB         DEFAULT '{}',       -- decompiled body excerpt, callers, callees
    status             VARCHAR(20)   DEFAULT 'pending',  -- pending | in_progress | resolved | failed | skipped
    assigned_provider  VARCHAR(20),                       -- 'gemini' | 'claude' | 'codex' | 'minimax'
    decision           JSONB,                              -- {chosen: 'existing'|'incoming'|'merged', value, rationale}
    error              TEXT,
    enqueued_at        TIMESTAMPTZ   DEFAULT NOW(),
    started_at         TIMESTAMPTZ,
    resolved_at        TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_conflict_queue_status
    ON re_kb.doc_conflict_queue (status, enqueued_at);
CREATE INDEX IF NOT EXISTS idx_conflict_queue_function
    ON re_kb.doc_conflict_queue (function_id);

-- =========================================================================
-- 5. Match history (audit log — what the cascade returned for each lookup)
-- =========================================================================
--
-- Records every archive-lookup performed by a fun-doc worker or merge run.
-- Useful for: tuning the cascade thresholds, attribution ("how often did
-- the archive save us an LLM call?"), debugging false matches.

CREATE TABLE IF NOT EXISTS re_kb.doc_match_log (
    id                 SERIAL PRIMARY KEY,
    requested_at       TIMESTAMPTZ   DEFAULT NOW(),
    requester_tool     VARCHAR(40),                       -- 'fun_doc' | 'merge' | 'manual'
    requester_run_id   VARCHAR(64),
    query_binary       VARCHAR(100),
    query_version      VARCHAR(20),
    query_address      VARCHAR(20),
    query_opcode_hash  VARCHAR(64),
    matched_function_id INTEGER REFERENCES re_kb.functions(id) ON DELETE SET NULL,
    match_tier         VARCHAR(10),                       -- 'hash' | 'bsim' | 'fuzzy' | 'none'
    match_confidence   FLOAT,
    match_score        INTEGER,                            -- score of matched archive entry
    gated_pass         BOOLEAN,                            -- did it pass Q5-D gate (auto-apply allowed)?
    gate_reason        VARCHAR(80)                         -- 'hash_exact' | 'bsim_high_score_high' |
                                                          -- 'bsim_low' | 'score_low' | 'no_match'
);

CREATE INDEX IF NOT EXISTS idx_match_log_requested_at
    ON re_kb.doc_match_log (requested_at DESC);
CREATE INDEX IF NOT EXISTS idx_match_log_query
    ON re_kb.doc_match_log (query_binary, query_version, query_address);

-- =========================================================================
-- 6. Verification
-- =========================================================================
SELECT
    'functions columns added' AS check,
    COUNT(*) AS new_columns
FROM information_schema.columns
WHERE table_schema = 're_kb'
  AND table_name = 'functions'
  AND column_name IN ('opcode_hash', 'bsim_signature', 'locals',
                      'referenced_data_types', 'no_return',
                      'last_match_tier', 'source_run_id');

SELECT tablename FROM pg_tables
WHERE schemaname = 're_kb'
  AND tablename IN ('functions', 'doc_field_provenance',
                    'doc_conflict_queue', 'doc_match_log')
ORDER BY tablename;

COMMIT;
