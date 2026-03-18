#!/usr/bin/env python3
"""
Offline tests that validate code correctness WITHOUT a database or running service.
Run from the re-kb directory: python tests/test_offline.py
"""

import sys
import os
import importlib
import ast
from pathlib import Path

PASS = 0
FAIL = 0

def test(name, fn):
    global PASS, FAIL
    try:
        result = fn()
        if result is None:
            PASS += 1
            print(f"  PASS  {name}")
        else:
            FAIL += 1
            print(f"  FAIL  {name}: {result}")
    except Exception as e:
        FAIL += 1
        print(f"  FAIL  {name}: {type(e).__name__}: {e}")


def run_tests():
    global PASS, FAIL

    root = Path(__file__).parent.parent
    os.chdir(root)
    sys.path.insert(0, str(root))

    print(f"\n{'='*60}")
    print(f"RE-KB Offline Tests")
    print(f"Root: {root}")
    print(f"{'='*60}\n")

    # ── 1. Syntax check ────────────────────────────────────────
    print("[Syntax Check]")
    py_files = sorted(root.rglob("*.py"))
    py_files = [f for f in py_files if ".venv" not in str(f) and "__pycache__" not in str(f)]

    for f in py_files:
        rel = f.relative_to(root)
        def check(path=f):
            with open(path) as fh:
                ast.parse(fh.read())
        test(f"Syntax: {rel}", check)

    # ── 2. SQL Migration validation ────────────────────────────
    print("\n[SQL Migration Files]")

    def t_sql_001():
        sql = (root / "app/migrations/001_create_schema.sql").read_text()
        required = ["CREATE SCHEMA", "re_kb.notes", "re_kb.structs", "re_kb.struct_fields",
                     "re_kb.functions", "re_kb.xrefs", "re_kb.call_graph", "re_kb.data_tables",
                     "vector(1536)", "tsvector", "HNSW", "gin"]
        missing = [r for r in required if r.lower() not in sql.lower()]
        if missing:
            return f"Missing: {missing}"
    test("001_create_schema.sql completeness", t_sql_001)

    def t_sql_002():
        sql = (root / "app/migrations/002_age_graph.sql").read_text()
        if "create_graph" not in sql.lower():
            return "Missing create_graph"
        if "age" not in sql.lower():
            return "Missing AGE reference"
    test("002_age_graph.sql completeness", t_sql_002)

    # ── 3. Pydantic model validation ───────────────────────────
    print("\n[Pydantic Models]")

    def t_note_models():
        from app.models.notes import NoteCreate, NoteUpdate, NoteResponse, NoteListResponse
        n = NoteCreate(title="Test", content="Content")
        assert n.title == "Test"
        assert n.source is None
        u = NoteUpdate(title="Updated")
        assert u.content is None
    test("Note models instantiate", t_note_models)

    def t_re_models():
        from app.models.re_tables import StructCreate, StructFieldCreate, FunctionCreate
        s = StructCreate(name="TestStruct", fields=[
            StructFieldCreate(offset_bytes=0, name="f1", data_type="uint", size_bytes=4)
        ])
        assert len(s.fields) == 1
        f = FunctionCreate(
            address="0x401000", binary_name="test.dll",
            version="1.0", name="TestFunc"
        )
        assert f.score is None
    test("RE models instantiate", t_re_models)

    def t_search_models():
        from app.models.search import SearchQuery, SearchResult, SearchResponse
        q = SearchQuery(query="test")
        assert q.limit == 10
        assert q.types is None
        r = SearchResult(id=1, type="note", title="Test", snippet="...", score=0.9, metadata={})
        assert r.score == 0.9
    test("Search models instantiate", t_search_models)

    # ── 4. Config validation ───────────────────────────────────
    print("\n[Config]")

    def t_config():
        os.environ.setdefault("DB_HOST", "localhost")
        os.environ.setdefault("DB_PASSWORD", "test")
        from app.config import Settings
        s = Settings()
        assert s.port == 8422
        assert s.vector_dimension == 1536
        assert s.embedding_model == "text-embedding-3-small"
        assert "postgresql://" in s.database_url
    test("Config defaults", t_config)

    # ── 5. Cross-reference validation ──────────────────────────
    print("\n[Cross-References]")

    def t_imports():
        """Verify all internal imports resolve to actual files."""
        import_map = {
            "app.config": "app/config.py",
            "app.database": "app/database.py",
            "app.embeddings": "app/embeddings.py",
            "app.models.notes": "app/models/notes.py",
            "app.models.re_tables": "app/models/re_tables.py",
            "app.models.search": "app/models/search.py",
            "app.services.note_service": "app/services/note_service.py",
            "app.services.re_service": "app/services/re_service.py",
            "app.services.search_service": "app/services/search_service.py",
            "app.services.sync_service": "app/services/sync_service.py",
        }
        missing = []
        for module, path in import_map.items():
            if not (root / path).exists():
                missing.append(f"{module} -> {path}")
        if missing:
            return f"Missing files: {missing}"
    test("All internal imports resolve to files", t_imports)

    def t_route_files():
        """Verify all route files referenced in main.py exist."""
        main_src = (root / "app/main.py").read_text()
        routes = ["notes", "structs", "functions", "search", "graph"]
        missing = [r for r in routes if not (root / f"app/routes/{r}.py").exists()]
        if missing:
            return f"Missing route files: {missing}"
    test("All route files exist", t_route_files)

    # ── 6. Docker validation ───────────────────────────────────
    print("\n[Docker]")

    def t_dockerfile():
        content = (root / "Dockerfile").read_text()
        checks = ["requirements.txt", "EXPOSE 8422", "app/"]
        missing = [c for c in checks if c not in content]
        if missing:
            return f"Missing in Dockerfile: {missing}"
    test("Dockerfile references", t_dockerfile)

    def t_requirements():
        req = (root / "requirements.txt").read_text()
        required = ["fastapi", "uvicorn", "asyncpg", "pydantic", "openai", "tenacity", "pyyaml"]
        missing = [r for r in required if r not in req.lower()]
        if missing:
            return f"Missing packages: {missing}"
    test("requirements.txt completeness", t_requirements)

    def t_compose():
        import yaml
        with open(root / "docker-compose.yml") as f:
            compose = yaml.safe_load(f)
        services = compose.get("services", {})
        if "re-kb" not in services:
            return "Missing 're-kb' service"
        rekb = services["re-kb"]
        if "8422:8422" not in rekb.get("ports", []):
            return "Port 8422 not exposed"
    test("docker-compose.yml structure", t_compose)

    # ── 7. Bridge integration ──────────────────────────────────
    print("\n[Bridge Integration]")

    def t_bridge_tools():
        bridge_path = Path("C:/Users/benam/source/mcp/ghidra-mcp/bridge_mcp_ghidra.py")
        if not bridge_path.exists():
            return "SKIP - bridge file not found"
        src = bridge_path.read_text()
        tools = ["search_knowledge", "store_knowledge_note", "store_re_struct",
                 "get_re_struct", "query_knowledge_graph"]
        missing_static = [t for t in tools if f'"{t}"' not in src]
        missing_func = [t for t in tools if f"def {t}(" not in src]
        issues = []
        if missing_static:
            issues.append(f"Not in STATIC_TOOL_NAMES: {missing_static}")
        if missing_func:
            issues.append(f"Missing @mcp.tool function: {missing_func}")
        if issues:
            return "; ".join(issues)
    test("Bridge tools registered", t_bridge_tools)

    def t_bridge_urls():
        bridge_path = Path("C:/Users/benam/source/mcp/ghidra-mcp/bridge_mcp_ghidra.py")
        if not bridge_path.exists():
            return "SKIP"
        src = bridge_path.read_text()
        if "http://localhost" in src:
            return "Hardcoded IP found in bridge (should be localhost)"
        if 'RE_KB_URL' not in src:
            return "RE_KB_URL config not found"
    test("Bridge uses env var, no hardcoded IPs", t_bridge_urls)

    def t_bridge_paths():
        bridge_path = Path("C:/Users/benam/source/mcp/ghidra-mcp/bridge_mcp_ghidra.py")
        if not bridge_path.exists():
            return "SKIP"
        src = bridge_path.read_text()
        # Check that bridge URLs match main.py router prefixes
        expected_paths = ["/v1/search", "/v1/notes", "/v1/structs", "/v1/graph"]
        missing = [p for p in expected_paths if p not in src]
        if missing:
            return f"Bridge missing API paths: {missing}"
    test("Bridge URL paths match API routes", t_bridge_paths)

    # ── 8. Security checks ─────────────────────────────────────
    print("\n[Security]")

    def t_no_secrets():
        """Ensure no hardcoded secrets in committed files."""
        for f in py_files:
            if "test_" in f.name:
                continue  # skip test files (they contain detection strings)
            content = f.read_text()
            if "GMkiYyzX" in content and "password" in str(f).lower():
                return f"Hardcoded password in {f.relative_to(root)}"
            if "sk-" in content and "openai" in content.lower():
                return f"Possible API key in {f.relative_to(root)}"
    test("No hardcoded secrets in Python files", t_no_secrets)

    def t_no_secrets_sql():
        for f in (root / "app/migrations").glob("*.sql"):
            content = f.read_text()
            if "password" in content.lower() and "GMk" in content:
                return f"Password in {f.name}"
    test("No hardcoded secrets in SQL files", t_no_secrets_sql)

    def t_no_ip_leak():
        for f in py_files:
            if "test_" in f.name:
                continue  # skip test files themselves
            content = f.read_text()
            if "localhost" in content:
                return f"Hardcoded IP in {f.relative_to(root)}"
    test("No hardcoded IPs in app/script Python files", t_no_ip_leak)

    # ── Summary ─────────────────────────────────────────────────
    total = PASS + FAIL
    print(f"\n{'='*60}")
    print(f"Results: {PASS} passed, {FAIL} failed ({total} total)")
    print(f"{'='*60}")
    return FAIL == 0


if __name__ == "__main__":
    success = run_tests()
    sys.exit(0 if success else 1)
