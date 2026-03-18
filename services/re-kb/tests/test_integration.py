#!/usr/bin/env python3
"""
Integration test suite for the RE Knowledge Base API.

Run with the service already started:
    python tests/test_integration.py --url http://localhost:8422

Or against a remote instance:
    python tests/test_integration.py --url http://localhost:8422
"""

import argparse
import json
import sys
import time
import requests

PASS = 0
FAIL = 0
SKIP = 0


def test(name, fn):
    global PASS, FAIL, SKIP
    try:
        result = fn()
        if result is None:
            PASS += 1
            print(f"  PASS  {name}")
        elif result == "SKIP":
            SKIP += 1
            print(f"  SKIP  {name}")
        else:
            FAIL += 1
            print(f"  FAIL  {name}: {result}")
    except Exception as e:
        FAIL += 1
        print(f"  FAIL  {name}: {type(e).__name__}: {e}")


def run_tests(base_url):
    global PASS, FAIL, SKIP
    s = requests.Session()
    s.headers["Content-Type"] = "application/json"

    print(f"\n{'='*60}")
    print(f"RE-KB Integration Tests")
    print(f"Target: {base_url}")
    print(f"{'='*60}\n")

    # ── Health & Stats ──────────────────────────────────────────
    print("[Health & Stats]")

    def t_health():
        r = s.get(f"{base_url}/health", timeout=5)
        if r.status_code != 200:
            return f"HTTP {r.status_code}"
        d = r.json()
        if "database" not in d:
            return f"Missing 'database' key: {d}"
    test("GET /health", t_health)

    def t_stats():
        r = s.get(f"{base_url}/stats", timeout=5)
        if r.status_code != 200:
            return f"HTTP {r.status_code}"
        d = r.json()
        for key in ["notes", "functions", "structs"]:
            if key not in d:
                return f"Missing '{key}' key"
    test("GET /stats", t_stats)

    def t_docs():
        r = s.get(f"{base_url}/docs", timeout=5)
        if r.status_code != 200:
            return f"HTTP {r.status_code}"
    test("GET /docs (OpenAPI)", t_docs)

    # ── Notes CRUD ──────────────────────────────────────────────
    print("\n[Notes CRUD]")
    note_id = None

    def t_create_note():
        nonlocal note_id
        r = s.post(f"{base_url}/v1/notes/", json={
            "title": "Test Note",
            "content": "This is a test note for integration testing.\n\n#test #integration",
            "folder": "Tests",
            "tags": ["test", "integration"],
            "source": "test"
        }, timeout=10)
        if r.status_code not in (200, 201):
            return f"HTTP {r.status_code}: {r.text[:200]}"
        d = r.json()
        note_id = d.get("id")
        if not note_id:
            return f"No id returned: {d}"
    test("POST /v1/notes/ (create)", t_create_note)

    def t_get_note():
        if not note_id:
            return "SKIP"
        r = s.get(f"{base_url}/v1/notes/{note_id}", timeout=5)
        if r.status_code != 200:
            return f"HTTP {r.status_code}"
        d = r.json()
        if d.get("title") != "Test Note":
            return f"Wrong title: {d.get('title')}"
    test("GET /v1/notes/{id}", t_get_note)

    def t_list_notes():
        r = s.get(f"{base_url}/v1/notes/", params={"limit": 5}, timeout=5)
        if r.status_code != 200:
            return f"HTTP {r.status_code}"
        d = r.json()
        if "notes" not in d or "total" not in d:
            return f"Missing keys: {list(d.keys())}"
    test("GET /v1/notes/ (list)", t_list_notes)

    def t_list_folders():
        r = s.get(f"{base_url}/v1/notes/folders", timeout=5)
        if r.status_code != 200:
            return f"HTTP {r.status_code}"
    test("GET /v1/notes/folders", t_list_folders)

    def t_update_note():
        if not note_id:
            return "SKIP"
        r = s.put(f"{base_url}/v1/notes/{note_id}", json={
            "title": "Updated Test Note",
            "content": "Updated content for testing."
        }, timeout=10)
        if r.status_code != 200:
            return f"HTTP {r.status_code}: {r.text[:200]}"
        d = r.json()
        if d.get("title") != "Updated Test Note":
            return f"Title not updated: {d.get('title')}"
    test("PUT /v1/notes/{id} (update)", t_update_note)

    def t_delete_note():
        if not note_id:
            return "SKIP"
        r = s.delete(f"{base_url}/v1/notes/{note_id}", timeout=5)
        if r.status_code != 200:
            return f"HTTP {r.status_code}"
        # Verify deleted
        r2 = s.get(f"{base_url}/v1/notes/{note_id}", timeout=5)
        if r2.status_code != 404:
            return f"Note still exists after delete: HTTP {r2.status_code}"
    test("DELETE /v1/notes/{id}", t_delete_note)

    # ── Structs CRUD ────────────────────────────────────────────
    print("\n[Structs CRUD]")
    struct_id = None

    def t_create_struct():
        nonlocal struct_id
        r = s.post(f"{base_url}/v1/structs/", json={
            "name": "TestStruct",
            "binary_name": "test.dll",
            "version": "1.0",
            "size_bytes": 64,
            "notes": "Test struct for integration testing",
            "fields": [
                {"offset_bytes": 0, "name": "dwType", "data_type": "uint", "size_bytes": 4},
                {"offset_bytes": 4, "name": "dwFlags", "data_type": "uint", "size_bytes": 4},
                {"offset_bytes": 8, "name": "pNext", "data_type": "void*", "size_bytes": 4}
            ]
        }, timeout=10)
        if r.status_code not in (200, 201):
            return f"HTTP {r.status_code}: {r.text[:200]}"
        d = r.json()
        struct_id = d.get("id")
        if not struct_id:
            return f"No id: {d}"
    test("POST /v1/structs/ (create with fields)", t_create_struct)

    def t_get_struct():
        if not struct_id:
            return "SKIP"
        r = s.get(f"{base_url}/v1/structs/{struct_id}", timeout=5)
        if r.status_code != 200:
            return f"HTTP {r.status_code}"
        d = r.json()
        if d.get("name") != "TestStruct":
            return f"Wrong name: {d.get('name')}"
        fields = d.get("fields", [])
        if len(fields) != 3:
            return f"Expected 3 fields, got {len(fields)}"
    test("GET /v1/structs/{id} (with fields)", t_get_struct)

    def t_list_structs():
        r = s.get(f"{base_url}/v1/structs/", timeout=5)
        if r.status_code != 200:
            return f"HTTP {r.status_code}"
    test("GET /v1/structs/ (list)", t_list_structs)

    def t_list_structs_by_name():
        r = s.get(f"{base_url}/v1/structs/", params={"name": "TestStruct"}, timeout=5)
        if r.status_code != 200:
            return f"HTTP {r.status_code}"
        d = r.json()
        if not d:
            return "Name filter returned no results"
    test("GET /v1/structs/?name=TestStruct", t_list_structs_by_name)

    def t_add_field():
        if not struct_id:
            return "SKIP"
        r = s.post(f"{base_url}/v1/structs/{struct_id}/fields", json={
            "offset_bytes": 12,
            "name": "dwSize",
            "data_type": "uint",
            "size_bytes": 4
        }, timeout=5)
        if r.status_code not in (200, 201):
            return f"HTTP {r.status_code}: {r.text[:200]}"
    test("POST /v1/structs/{id}/fields (add field)", t_add_field)

    def t_delete_struct():
        if not struct_id:
            return "SKIP"
        r = s.delete(f"{base_url}/v1/structs/{struct_id}", timeout=5)
        if r.status_code != 200:
            return f"HTTP {r.status_code}"
    test("DELETE /v1/structs/{id}", t_delete_struct)

    # ── Functions CRUD ──────────────────────────────────────────
    print("\n[Functions CRUD]")
    func_id = None

    def t_create_function():
        nonlocal func_id
        r = s.post(f"{base_url}/v1/functions/", json={
            "address": "0x6fd50000",
            "binary_name": "test.dll",
            "version": "1.0",
            "name": "TestFunction",
            "prototype": "int __stdcall TestFunction(int param1, void* param2)",
            "plate_comment": "Test function for integration testing",
            "game_system": "test",
            "classification": "utility",
            "score": 85
        }, timeout=10)
        if r.status_code not in (200, 201):
            return f"HTTP {r.status_code}: {r.text[:200]}"
        d = r.json()
        func_id = d.get("id")
        if not func_id:
            return f"No id: {d}"
    test("POST /v1/functions/ (create)", t_create_function)

    def t_get_function():
        if not func_id:
            return "SKIP"
        r = s.get(f"{base_url}/v1/functions/{func_id}", timeout=5)
        if r.status_code != 200:
            return f"HTTP {r.status_code}"
        d = r.json()
        if d.get("name") != "TestFunction":
            return f"Wrong name: {d.get('name')}"
    test("GET /v1/functions/{id}", t_get_function)

    def t_list_functions():
        r = s.get(f"{base_url}/v1/functions/", params={"binary_name": "test.dll"}, timeout=5)
        if r.status_code != 200:
            return f"HTTP {r.status_code}"
    test("GET /v1/functions/?binary_name=test.dll", t_list_functions)

    def t_bulk_functions():
        r = s.post(f"{base_url}/v1/functions/bulk", json=[
            {"address": "0x6fd50100", "binary_name": "test.dll", "version": "1.0",
             "name": "BulkFunc1", "game_system": "test"},
            {"address": "0x6fd50200", "binary_name": "test.dll", "version": "1.0",
             "name": "BulkFunc2", "game_system": "test"},
        ], timeout=15)
        if r.status_code not in (200, 201):
            return f"HTTP {r.status_code}: {r.text[:200]}"
    test("POST /v1/functions/bulk (upsert)", t_bulk_functions)

    # ── Search ──────────────────────────────────────────────────
    print("\n[Search]")

    def t_search_get():
        r = s.get(f"{base_url}/v1/search/", params={
            "query": "test function",
            "limit": 5
        }, timeout=15)
        if r.status_code != 200:
            return f"HTTP {r.status_code}: {r.text[:200]}"
        d = r.json()
        if "results" not in d:
            return f"Missing 'results': {list(d.keys())}"
    test("GET /v1/search/?query=test+function", t_search_get)

    def t_search_post():
        r = s.post(f"{base_url}/v1/search/", json={
            "query": "struct layout fields",
            "limit": 5,
            "types": ["structs", "notes"]
        }, timeout=15)
        if r.status_code != 200:
            return f"HTTP {r.status_code}: {r.text[:200]}"
    test("POST /v1/search/ (filtered by type)", t_search_post)

    def t_search_binary_filter():
        r = s.get(f"{base_url}/v1/search/", params={
            "query": "function",
            "binary_name": "test.dll",
            "limit": 5
        }, timeout=15)
        if r.status_code != 200:
            return f"HTTP {r.status_code}: {r.text[:200]}"
    test("GET /v1/search/?binary_name=test.dll", t_search_binary_filter)

    # ── Graph ───────────────────────────────────────────────────
    print("\n[Graph]")

    def t_graph_query():
        r = s.post(f"{base_url}/v1/graph/query", json={
            "cypher": "MATCH (n) RETURN count(n) AS total",
            "params": {}
        }, timeout=10)
        # 503 is expected if AGE not installed
        if r.status_code == 503:
            return "SKIP"
        if r.status_code != 200:
            return f"HTTP {r.status_code}: {r.text[:200]}"
    test("POST /v1/graph/query (Cypher)", t_graph_query)

    # ── Embeddings Compatibility ────────────────────────────────
    print("\n[Embeddings]")

    def t_embeddings():
        r = s.post(f"{base_url}/v1/embeddings", json={
            "input": "test embedding query"
        }, timeout=15)
        if r.status_code != 200:
            return f"HTTP {r.status_code}: {r.text[:200]}"
        d = r.json()
        if "data" not in d:
            return f"Missing 'data': {list(d.keys())}"
        if not d["data"] or "embedding" not in d["data"][0]:
            return f"No embedding in response"
        emb = d["data"][0]["embedding"]
        if len(emb) != 1536:
            return f"Expected 1536 dims, got {len(emb)}"
    test("POST /v1/embeddings (compatibility)", t_embeddings)

    # ── Cleanup ─────────────────────────────────────────────────
    print("\n[Cleanup]")

    def t_cleanup():
        # Delete test functions
        for addr in ["0x6fd50000", "0x6fd50100", "0x6fd50200"]:
            r = s.get(f"{base_url}/v1/functions/", params={
                "binary_name": "test.dll", "limit": 100
            }, timeout=5)
            if r.status_code == 200:
                for f in r.json():
                    if isinstance(f, dict) and f.get("binary_name") == "test.dll":
                        s.delete(f"{base_url}/v1/functions/{f['id']}", timeout=5)
    test("Cleanup test data", t_cleanup)

    # ── Summary ─────────────────────────────────────────────────
    total = PASS + FAIL + SKIP
    print(f"\n{'='*60}")
    print(f"Results: {PASS} passed, {FAIL} failed, {SKIP} skipped ({total} total)")
    print(f"{'='*60}")

    return FAIL == 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="RE-KB Integration Tests")
    parser.add_argument("--url", default="http://localhost:8422",
                        help="RE-KB API base URL")
    args = parser.parse_args()

    success = run_tests(args.url)
    sys.exit(0 if success else 1)
