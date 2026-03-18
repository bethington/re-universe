-- 001_create_schema.sql
-- RE Knowledge Base schema for the bsim database
-- Requires: PostgreSQL 15+, pgvector 0.6.0+
-- Database: bsim (existing)

BEGIN;

-- Ensure pgvector is available
CREATE EXTENSION IF NOT EXISTS vector;

-- Create dedicated schema
CREATE SCHEMA IF NOT EXISTS re_kb;

-------------------------------------------------------------------------------
-- Utility: updated_at trigger function
-------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION re_kb.set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-------------------------------------------------------------------------------
-- Notes (general-purpose, syncs from Obsidian vault)
-------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS re_kb.notes (
    id             SERIAL PRIMARY KEY,
    title          VARCHAR(500)  NOT NULL,
    file_path      VARCHAR(1000) UNIQUE,
    content        TEXT          NOT NULL,
    content_hash   VARCHAR(64)   NOT NULL,
    folder         VARCHAR(500),
    tags           TEXT[]        DEFAULT '{}',
    wikilinks      TEXT[]        DEFAULT '{}',
    frontmatter    JSONB         DEFAULT '{}',
    source         VARCHAR(50)   DEFAULT 'obsidian',
    embedding      vector(1536),
    search_vector  tsvector,
    created_at     TIMESTAMPTZ   DEFAULT NOW(),
    updated_at     TIMESTAMPTZ   DEFAULT NOW()
);

CREATE OR REPLACE FUNCTION re_kb.notes_search_vector_update()
RETURNS TRIGGER AS $$
BEGIN
    NEW.search_vector :=
        setweight(to_tsvector('english', COALESCE(NEW.title, '')), 'A') ||
        setweight(to_tsvector('english', COALESCE(NEW.content, '')), 'B') ||
        setweight(to_tsvector('english', COALESCE(array_to_string(NEW.tags, ' '), '')), 'C');
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_notes_search_vector ON re_kb.notes;
CREATE TRIGGER trg_notes_search_vector
    BEFORE INSERT OR UPDATE ON re_kb.notes
    FOR EACH ROW EXECUTE FUNCTION re_kb.notes_search_vector_update();

DROP TRIGGER IF EXISTS trg_notes_updated_at ON re_kb.notes;
CREATE TRIGGER trg_notes_updated_at
    BEFORE UPDATE ON re_kb.notes
    FOR EACH ROW EXECUTE FUNCTION re_kb.set_updated_at();

-------------------------------------------------------------------------------
-- Structs
-------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS re_kb.structs (
    id             SERIAL PRIMARY KEY,
    name           VARCHAR(200)  NOT NULL,
    binary_name    VARCHAR(100),
    version        VARCHAR(20),
    size_bytes     INTEGER,
    source_file    VARCHAR(200),
    notes          TEXT,
    embedding      vector(1536),
    search_vector  tsvector,
    created_at     TIMESTAMPTZ   DEFAULT NOW(),
    updated_at     TIMESTAMPTZ   DEFAULT NOW(),
    UNIQUE(name, binary_name, version)
);

CREATE OR REPLACE FUNCTION re_kb.structs_search_vector_update()
RETURNS TRIGGER AS $$
BEGIN
    NEW.search_vector :=
        setweight(to_tsvector('english', COALESCE(NEW.name, '')), 'A') ||
        setweight(to_tsvector('english', COALESCE(NEW.notes, '')), 'B');
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_structs_search_vector ON re_kb.structs;
CREATE TRIGGER trg_structs_search_vector
    BEFORE INSERT OR UPDATE ON re_kb.structs
    FOR EACH ROW EXECUTE FUNCTION re_kb.structs_search_vector_update();

DROP TRIGGER IF EXISTS trg_structs_updated_at ON re_kb.structs;
CREATE TRIGGER trg_structs_updated_at
    BEFORE UPDATE ON re_kb.structs
    FOR EACH ROW EXECUTE FUNCTION re_kb.set_updated_at();

-------------------------------------------------------------------------------
-- Struct fields
-------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS re_kb.struct_fields (
    id             SERIAL PRIMARY KEY,
    struct_id      INTEGER       NOT NULL REFERENCES re_kb.structs(id) ON DELETE CASCADE,
    offset_bytes   INTEGER       NOT NULL,
    name           VARCHAR(200)  NOT NULL,
    data_type      VARCHAR(100)  NOT NULL,
    size_bytes     INTEGER,
    notes          TEXT,
    UNIQUE(struct_id, offset_bytes)
);

-------------------------------------------------------------------------------
-- Functions (augments existing public.documented_functions)
-------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS re_kb.functions (
    id                  SERIAL PRIMARY KEY,
    address             VARCHAR(20)   NOT NULL,
    binary_name         VARCHAR(100)  NOT NULL,
    version             VARCHAR(20)   NOT NULL,
    name                VARCHAR(200)  NOT NULL,
    prototype           TEXT,
    decompiled_code     TEXT,
    plate_comment       TEXT,
    game_system         VARCHAR(100),
    classification      VARCHAR(20),
    score               INTEGER,
    ordinal             INTEGER,
    calling_convention  VARCHAR(20),
    embedding           vector(1536),
    search_vector       tsvector,
    created_at          TIMESTAMPTZ   DEFAULT NOW(),
    updated_at          TIMESTAMPTZ   DEFAULT NOW(),
    UNIQUE(address, binary_name, version)
);

CREATE OR REPLACE FUNCTION re_kb.functions_search_vector_update()
RETURNS TRIGGER AS $$
BEGIN
    NEW.search_vector :=
        setweight(to_tsvector('english', COALESCE(NEW.name, '')), 'A') ||
        setweight(to_tsvector('english', COALESCE(NEW.prototype, '')), 'B') ||
        setweight(to_tsvector('english', COALESCE(NEW.plate_comment, '')), 'C') ||
        setweight(to_tsvector('english', COALESCE(NEW.game_system, '')), 'D');
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_functions_search_vector ON re_kb.functions;
CREATE TRIGGER trg_functions_search_vector
    BEFORE INSERT OR UPDATE ON re_kb.functions
    FOR EACH ROW EXECUTE FUNCTION re_kb.functions_search_vector_update();

DROP TRIGGER IF EXISTS trg_functions_updated_at ON re_kb.functions;
CREATE TRIGGER trg_functions_updated_at
    BEFORE UPDATE ON re_kb.functions
    FOR EACH ROW EXECUTE FUNCTION re_kb.set_updated_at();

-------------------------------------------------------------------------------
-- Xrefs
-------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS re_kb.xrefs (
    id             SERIAL PRIMARY KEY,
    from_address   VARCHAR(20)   NOT NULL,
    to_address     VARCHAR(20)   NOT NULL,
    binary_name    VARCHAR(100)  NOT NULL,
    version        VARCHAR(20)   NOT NULL,
    xref_type      VARCHAR(20)   NOT NULL,
    created_at     TIMESTAMPTZ   DEFAULT NOW(),
    UNIQUE(from_address, to_address, binary_name, version, xref_type)
);

-------------------------------------------------------------------------------
-- Call graph
-------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS re_kb.call_graph (
    id               SERIAL PRIMARY KEY,
    caller_address   VARCHAR(20)   NOT NULL,
    callee_address   VARCHAR(20)   NOT NULL,
    binary_name      VARCHAR(100)  NOT NULL,
    version          VARCHAR(20)   NOT NULL,
    call_count       INTEGER       DEFAULT 1,
    UNIQUE(caller_address, callee_address, binary_name, version)
);

-------------------------------------------------------------------------------
-- Data tables (game data table definitions like sgptDataTables)
-------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS re_kb.data_tables (
    id              SERIAL PRIMARY KEY,
    name            VARCHAR(200)  NOT NULL,
    base_address    VARCHAR(20),
    binary_name     VARCHAR(100),
    version         VARCHAR(20),
    stride          INTEGER,
    record_count    INTEGER,
    count_address   VARCHAR(20),
    notes           TEXT,
    embedding       vector(1536),
    search_vector   tsvector,
    created_at      TIMESTAMPTZ   DEFAULT NOW(),
    updated_at      TIMESTAMPTZ   DEFAULT NOW(),
    UNIQUE(name, binary_name, version)
);

CREATE OR REPLACE FUNCTION re_kb.data_tables_search_vector_update()
RETURNS TRIGGER AS $$
BEGIN
    NEW.search_vector :=
        setweight(to_tsvector('english', COALESCE(NEW.name, '')), 'A') ||
        setweight(to_tsvector('english', COALESCE(NEW.notes, '')), 'B');
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_data_tables_search_vector ON re_kb.data_tables;
CREATE TRIGGER trg_data_tables_search_vector
    BEFORE INSERT OR UPDATE ON re_kb.data_tables
    FOR EACH ROW EXECUTE FUNCTION re_kb.data_tables_search_vector_update();

DROP TRIGGER IF EXISTS trg_data_tables_updated_at ON re_kb.data_tables;
CREATE TRIGGER trg_data_tables_updated_at
    BEFORE UPDATE ON re_kb.data_tables
    FOR EACH ROW EXECUTE FUNCTION re_kb.set_updated_at();

-------------------------------------------------------------------------------
-- Indexes: HNSW on embedding columns (vector_cosine_ops)
-------------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_notes_embedding
    ON re_kb.notes USING hnsw (embedding vector_cosine_ops);

CREATE INDEX IF NOT EXISTS idx_structs_embedding
    ON re_kb.structs USING hnsw (embedding vector_cosine_ops);

CREATE INDEX IF NOT EXISTS idx_functions_embedding
    ON re_kb.functions USING hnsw (embedding vector_cosine_ops);

CREATE INDEX IF NOT EXISTS idx_data_tables_embedding
    ON re_kb.data_tables USING hnsw (embedding vector_cosine_ops);

-------------------------------------------------------------------------------
-- Indexes: GIN on search_vector columns
-------------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_notes_search_vector
    ON re_kb.notes USING gin (search_vector);

CREATE INDEX IF NOT EXISTS idx_structs_search_vector
    ON re_kb.structs USING gin (search_vector);

CREATE INDEX IF NOT EXISTS idx_functions_search_vector
    ON re_kb.functions USING gin (search_vector);

CREATE INDEX IF NOT EXISTS idx_data_tables_search_vector
    ON re_kb.data_tables USING gin (search_vector);

-------------------------------------------------------------------------------
-- Indexes: GIN on tags array
-------------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_notes_tags
    ON re_kb.notes USING gin (tags);

-------------------------------------------------------------------------------
-- Indexes: B-tree on frequently queried columns
-------------------------------------------------------------------------------
-- Notes
CREATE INDEX IF NOT EXISTS idx_notes_folder
    ON re_kb.notes (folder);

CREATE INDEX IF NOT EXISTS idx_notes_source
    ON re_kb.notes (source);

-- Structs
CREATE INDEX IF NOT EXISTS idx_structs_binary_name
    ON re_kb.structs (binary_name);

CREATE INDEX IF NOT EXISTS idx_structs_version
    ON re_kb.structs (version);

-- Functions
CREATE INDEX IF NOT EXISTS idx_functions_binary_name
    ON re_kb.functions (binary_name);

CREATE INDEX IF NOT EXISTS idx_functions_version
    ON re_kb.functions (version);

CREATE INDEX IF NOT EXISTS idx_functions_game_system
    ON re_kb.functions (game_system);

CREATE INDEX IF NOT EXISTS idx_functions_ordinal
    ON re_kb.functions (ordinal);

CREATE INDEX IF NOT EXISTS idx_functions_classification
    ON re_kb.functions (classification);

-- Xrefs
CREATE INDEX IF NOT EXISTS idx_xrefs_binary_name
    ON re_kb.xrefs (binary_name);

CREATE INDEX IF NOT EXISTS idx_xrefs_version
    ON re_kb.xrefs (version);

CREATE INDEX IF NOT EXISTS idx_xrefs_from_address
    ON re_kb.xrefs (from_address);

CREATE INDEX IF NOT EXISTS idx_xrefs_to_address
    ON re_kb.xrefs (to_address);

-- Call graph
CREATE INDEX IF NOT EXISTS idx_call_graph_binary_name
    ON re_kb.call_graph (binary_name);

CREATE INDEX IF NOT EXISTS idx_call_graph_version
    ON re_kb.call_graph (version);

CREATE INDEX IF NOT EXISTS idx_call_graph_caller
    ON re_kb.call_graph (caller_address);

CREATE INDEX IF NOT EXISTS idx_call_graph_callee
    ON re_kb.call_graph (callee_address);

-- Data tables
CREATE INDEX IF NOT EXISTS idx_data_tables_binary_name
    ON re_kb.data_tables (binary_name);

CREATE INDEX IF NOT EXISTS idx_data_tables_version
    ON re_kb.data_tables (version);

-- Struct fields
CREATE INDEX IF NOT EXISTS idx_struct_fields_struct_id
    ON re_kb.struct_fields (struct_id);

COMMIT;
