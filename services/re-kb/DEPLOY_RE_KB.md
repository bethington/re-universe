# RE Knowledge Base — Deployment Guide

Deploy the RE-KB unified knowledge base service on your Docker host.

## Prerequisites

- Docker and Docker Compose on the target server
- PostgreSQL with pgvector already running (the existing `bsim-postgres` container)
- OpenAI API key (for embedding generation)
- The ghidra-mcp repo cloned on the server

## Architecture

```
┌──────────────┐     ┌──────────────┐     ┌──────────────────┐
│  MCP Bridge  │────>│   RE-KB API  │────>│  PostgreSQL +    │
│  (ghidra-mcp)│     │  :8422       │     │  pgvector        │
└──────────────┘     └──────────────┘     │  (bsim-postgres) │
                           │              └──────────────────┘
                     ┌─────┴─────┐
                     │  OpenAI   │
                     │  Embeddings│
                     └───────────┘
```

## Step 1: Pull Latest Code

```bash
cd /path/to/ghidra-mcp
git pull origin main
```

The RE-KB service code is **not in this repo** — it lives in the re-universe Docker stack:
```
re-universe/services/re-kb/
```

If deploying from the ghidra-mcp repo, copy the relevant Docker files:
```bash
# The vault-writer sidecar compose file is at:
# docker/docker-compose.knowledge.yml
```

## Step 2: Configure Environment

Create a `.env` file in the `services/re-kb/` directory:

```bash
# Database connection (same PostgreSQL as BSim)
DB_HOST=bsim-postgres      # container name on Docker network
DB_PORT=5432
DB_NAME=bsim
DB_USER=your_db_user
DB_PASSWORD=your_db_password

# OpenAI (for vector embeddings)
OPENAI_API_KEY=sk-your-key-here

# Obsidian vault mount (optional, for vault sync)
# VAULT_PATH=/vault
```

## Step 3: Build and Start

```bash
cd re-universe/services/re-kb
docker compose up -d --build
```

Verify it started:
```bash
curl http://localhost:8422/health
# Expected: {"status":"ok","database":true,"embedding_service":true,...}
```

If the database is unreachable, the service starts in degraded mode:
```json
{"status":"degraded","database":false,"embedding_service":true,...}
```

## Step 4: Run Migrations (Automatic)

The service auto-runs SQL migrations on first startup if the `re_kb` schema doesn't exist. This creates:

- `re_kb.notes` — Knowledge notes with FTS + vector search
- `re_kb.structs` / `re_kb.struct_fields` — RE struct definitions
- `re_kb.functions` — Documented function metadata
- `re_kb.xrefs` / `re_kb.call_graph` — Cross-references
- `re_kb.data_tables` — Data table documentation
- HNSW indexes on vector columns
- GIN indexes on tsvector columns

## Step 5: Import Data (Optional)

```bash
# Import Obsidian vault notes (874 notes)
python scripts/import_obsidian.py --url http://localhost:8422

# Migrate RE data from existing knowledge DB tables
python scripts/migrate_re_data.py --url http://localhost:8422

# Import D2 research markdown files
python scripts/import_d2_vault_notes.py --url http://localhost:8422
```

## Step 6: Configure MCP Bridge

On the machine running the MCP bridge (`bridge_mcp_ghidra.py`), set the RE-KB URL in `.env`:

```bash
RE_KB_URL=http://your-server-ip:8422
```

Restart the MCP bridge. The 5 knowledge tools activate automatically:
- `search_knowledge` — Hybrid FTS + semantic search
- `store_knowledge_note` — Save research findings
- `store_re_struct` — Persist struct definitions
- `get_re_struct` — Retrieve struct layouts
- `query_knowledge_graph` — Cypher graph queries (requires Apache AGE)

## Step 7: Deploy Vault Writer Sidecar (Optional)

The vault-writer allows writing markdown files to the Obsidian vault via HTTP:

```bash
# Set the vault path environment variable
export OBSIDIAN_NOTES_PATH=/path/to/your/obsidian/Notes

docker compose -f docker/docker-compose.knowledge.yml up -d
```

## Step 8: Install Apache AGE (Optional)

For graph query support, rebuild the PostgreSQL container with AGE:

```bash
docker build -f docker/Dockerfile.bsim-postgres-v2 -t bsim-postgres-age .
# Then update your compose to use bsim-postgres-age image
```

## Verification

Run the integration test suite:
```bash
python tests/test_integration.py --url http://localhost:8422
```

Expected: 22 tests pass (health, CRUD for notes/structs/functions, search, graph, embeddings).

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Service health + DB status |
| GET | `/stats` | Aggregate counts |
| GET/POST | `/v1/notes/` | Notes CRUD |
| GET/POST | `/v1/structs/` | Structs CRUD |
| GET/POST | `/v1/functions/` | Functions CRUD |
| GET/POST | `/v1/search/` | Hybrid search |
| POST | `/v1/graph/query` | Cypher queries |
| GET | `/v1/embeddings` | Embedding generation |
| GET | `/docs` | OpenAPI documentation |

## Troubleshooting

| Issue | Fix |
|-------|-----|
| `"status":"degraded"` | Check DB_HOST, DB_PASSWORD, verify PostgreSQL is running |
| Migration errors | Ensure pgvector extension is installed: `CREATE EXTENSION IF NOT EXISTS vector` |
| Embedding failures | Verify OPENAI_API_KEY is set and valid |
| Graph queries return 503 | Apache AGE not installed (optional feature) |
| Port 8422 in use | Change port in docker-compose.yml |
