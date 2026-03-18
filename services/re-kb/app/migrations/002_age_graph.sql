-- 002_age_graph.sql
-- Apache AGE graph schema for the RE Knowledge Base
-- Requires: Apache AGE extension (skips gracefully if not installed)

DO $$
DECLARE
    age_available BOOLEAN;
BEGIN
    -- Check if AGE extension is available (installed or installable)
    SELECT EXISTS(
        SELECT 1 FROM pg_available_extensions WHERE name = 'age'
    ) INTO age_available;

    IF NOT age_available THEN
        RAISE NOTICE '========================================================';
        RAISE NOTICE 'Apache AGE extension is not available on this server.';
        RAISE NOTICE 'Graph schema creation skipped.';
        RAISE NOTICE 'Install AGE and re-run this migration to enable graphs.';
        RAISE NOTICE '========================================================';
        RETURN;
    END IF;

    -- Create the extension if not already loaded
    CREATE EXTENSION IF NOT EXISTS age;

    -- AGE requires ag_catalog in search_path for SQL interop
    EXECUTE 'SET search_path = ag_catalog, "$user", public';

    -- Create the graph (idempotent: skip if already exists)
    IF NOT EXISTS (
        SELECT 1 FROM ag_catalog.ag_graph WHERE name = 're_knowledge'
    ) THEN
        PERFORM create_graph('re_knowledge');
        RAISE NOTICE 'Created graph: re_knowledge';
    ELSE
        RAISE NOTICE 'Graph re_knowledge already exists, skipping creation.';
    END IF;

    ---------------------------------------------------------------------------
    -- Vertex labels
    ---------------------------------------------------------------------------
    -- Function: represents a reverse-engineered function
    IF NOT EXISTS (
        SELECT 1 FROM ag_catalog.ag_label
        WHERE name = 'Function' AND graph = (
            SELECT graphid FROM ag_catalog.ag_graph WHERE name = 're_knowledge'
        )
    ) THEN
        PERFORM create_vlabel('re_knowledge', 'Function');
        RAISE NOTICE 'Created vertex label: Function';
    END IF;

    -- Struct: represents a data structure
    IF NOT EXISTS (
        SELECT 1 FROM ag_catalog.ag_label
        WHERE name = 'Struct' AND graph = (
            SELECT graphid FROM ag_catalog.ag_graph WHERE name = 're_knowledge'
        )
    ) THEN
        PERFORM create_vlabel('re_knowledge', 'Struct');
        RAISE NOTICE 'Created vertex label: Struct';
    END IF;

    -- Note: represents an Obsidian/API note
    IF NOT EXISTS (
        SELECT 1 FROM ag_catalog.ag_label
        WHERE name = 'Note' AND graph = (
            SELECT graphid FROM ag_catalog.ag_graph WHERE name = 're_knowledge'
        )
    ) THEN
        PERFORM create_vlabel('re_knowledge', 'Note');
        RAISE NOTICE 'Created vertex label: Note';
    END IF;

    -- DataTable: represents a game data table definition
    IF NOT EXISTS (
        SELECT 1 FROM ag_catalog.ag_label
        WHERE name = 'DataTable' AND graph = (
            SELECT graphid FROM ag_catalog.ag_graph WHERE name = 're_knowledge'
        )
    ) THEN
        PERFORM create_vlabel('re_knowledge', 'DataTable');
        RAISE NOTICE 'Created vertex label: DataTable';
    END IF;

    -- Binary: represents a binary/executable
    IF NOT EXISTS (
        SELECT 1 FROM ag_catalog.ag_label
        WHERE name = 'Binary' AND graph = (
            SELECT graphid FROM ag_catalog.ag_graph WHERE name = 're_knowledge'
        )
    ) THEN
        PERFORM create_vlabel('re_knowledge', 'Binary');
        RAISE NOTICE 'Created vertex label: Binary';
    END IF;

    -- GameSystem: represents a game subsystem (e.g., inventory, quest, AI)
    IF NOT EXISTS (
        SELECT 1 FROM ag_catalog.ag_label
        WHERE name = 'GameSystem' AND graph = (
            SELECT graphid FROM ag_catalog.ag_graph WHERE name = 're_knowledge'
        )
    ) THEN
        PERFORM create_vlabel('re_knowledge', 'GameSystem');
        RAISE NOTICE 'Created vertex label: GameSystem';
    END IF;

    -- Field: represents a struct field
    IF NOT EXISTS (
        SELECT 1 FROM ag_catalog.ag_label
        WHERE name = 'Field' AND graph = (
            SELECT graphid FROM ag_catalog.ag_graph WHERE name = 're_knowledge'
        )
    ) THEN
        PERFORM create_vlabel('re_knowledge', 'Field');
        RAISE NOTICE 'Created vertex label: Field';
    END IF;

    ---------------------------------------------------------------------------
    -- Edge labels
    ---------------------------------------------------------------------------
    -- CALLS: Function -> Function
    IF NOT EXISTS (
        SELECT 1 FROM ag_catalog.ag_label
        WHERE name = 'CALLS' AND graph = (
            SELECT graphid FROM ag_catalog.ag_graph WHERE name = 're_knowledge'
        )
    ) THEN
        PERFORM create_elabel('re_knowledge', 'CALLS');
        RAISE NOTICE 'Created edge label: CALLS';
    END IF;

    -- REFERENCES: Function -> DataTable, Function -> Struct, Note -> Note
    IF NOT EXISTS (
        SELECT 1 FROM ag_catalog.ag_label
        WHERE name = 'REFERENCES' AND graph = (
            SELECT graphid FROM ag_catalog.ag_graph WHERE name = 're_knowledge'
        )
    ) THEN
        PERFORM create_elabel('re_knowledge', 'REFERENCES');
        RAISE NOTICE 'Created edge label: REFERENCES';
    END IF;

    -- USES_STRUCT: Function -> Struct
    IF NOT EXISTS (
        SELECT 1 FROM ag_catalog.ag_label
        WHERE name = 'USES_STRUCT' AND graph = (
            SELECT graphid FROM ag_catalog.ag_graph WHERE name = 're_knowledge'
        )
    ) THEN
        PERFORM create_elabel('re_knowledge', 'USES_STRUCT');
        RAISE NOTICE 'Created edge label: USES_STRUCT';
    END IF;

    -- BELONGS_TO: Function -> Binary, Struct -> Binary, DataTable -> Binary
    IF NOT EXISTS (
        SELECT 1 FROM ag_catalog.ag_label
        WHERE name = 'BELONGS_TO' AND graph = (
            SELECT graphid FROM ag_catalog.ag_graph WHERE name = 're_knowledge'
        )
    ) THEN
        PERFORM create_elabel('re_knowledge', 'BELONGS_TO');
        RAISE NOTICE 'Created edge label: BELONGS_TO';
    END IF;

    -- DOCUMENTS: Note -> Function, Note -> Struct, Note -> DataTable
    IF NOT EXISTS (
        SELECT 1 FROM ag_catalog.ag_label
        WHERE name = 'DOCUMENTS' AND graph = (
            SELECT graphid FROM ag_catalog.ag_graph WHERE name = 're_knowledge'
        )
    ) THEN
        PERFORM create_elabel('re_knowledge', 'DOCUMENTS');
        RAISE NOTICE 'Created edge label: DOCUMENTS';
    END IF;

    -- SIMILAR_TO: Function -> Function (BSim / hash similarity)
    IF NOT EXISTS (
        SELECT 1 FROM ag_catalog.ag_label
        WHERE name = 'SIMILAR_TO' AND graph = (
            SELECT graphid FROM ag_catalog.ag_graph WHERE name = 're_knowledge'
        )
    ) THEN
        PERFORM create_elabel('re_knowledge', 'SIMILAR_TO');
        RAISE NOTICE 'Created edge label: SIMILAR_TO';
    END IF;

    -- CONTAINS_FIELD: Struct -> Field
    IF NOT EXISTS (
        SELECT 1 FROM ag_catalog.ag_label
        WHERE name = 'CONTAINS_FIELD' AND graph = (
            SELECT graphid FROM ag_catalog.ag_graph WHERE name = 're_knowledge'
        )
    ) THEN
        PERFORM create_elabel('re_knowledge', 'CONTAINS_FIELD');
        RAISE NOTICE 'Created edge label: CONTAINS_FIELD';
    END IF;

    -- EXPORTS: Binary -> Function (exported/ordinal functions)
    IF NOT EXISTS (
        SELECT 1 FROM ag_catalog.ag_label
        WHERE name = 'EXPORTS' AND graph = (
            SELECT graphid FROM ag_catalog.ag_graph WHERE name = 're_knowledge'
        )
    ) THEN
        PERFORM create_elabel('re_knowledge', 'EXPORTS');
        RAISE NOTICE 'Created edge label: EXPORTS';
    END IF;

    RAISE NOTICE 'Apache AGE graph schema setup complete.';
END $$;
