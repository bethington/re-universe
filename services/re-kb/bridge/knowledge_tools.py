"""
RE Knowledge Base MCP tools — extracted from ghidra-mcp bridge.

These tools connect to:
1. PostgreSQL knowledge DB (ordinal mappings, documented functions)
2. RE-KB REST API (unified notes, structs, functions, search, graph)

To use: import and register with your MCP server instance, or run standalone.

Environment variables:
  KNOWLEDGE_DB_HOST, KNOWLEDGE_DB_PORT, KNOWLEDGE_DB_NAME,
  KNOWLEDGE_DB_USER, KNOWLEDGE_DB_PASSWORD
  RE_KB_URL (default: http://localhost:8422)
"""

import json
import logging
import os
import threading
from typing import Any, Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logger = logging.getLogger(__name__)

# Optional psycopg2 for PostgreSQL knowledge database
try:
    import psycopg2
    import psycopg2.pool
    import psycopg2.extras
    HAS_PSYCOPG2 = True
except ImportError:
    HAS_PSYCOPG2 = False
    logger.warning("psycopg2 not installed — PostgreSQL knowledge DB tools disabled")

# Configuration
RE_KB_URL = os.getenv("RE_KB_URL", "http://localhost:8422")
KNOWLEDGE_DB_HOST = os.getenv("KNOWLEDGE_DB_HOST", "localhost")
KNOWLEDGE_DB_PORT = int(os.getenv("KNOWLEDGE_DB_PORT", "5432"))
KNOWLEDGE_DB_NAME = os.getenv("KNOWLEDGE_DB_NAME", "bsim")
KNOWLEDGE_DB_USER = os.getenv("KNOWLEDGE_DB_USER", "")
KNOWLEDGE_DB_PASSWORD = os.getenv("KNOWLEDGE_DB_PASSWORD", "")
KNOWLEDGE_DB_TIMEOUT = float(os.getenv("KNOWLEDGE_DB_TIMEOUT", "2.0"))
KNOWLEDGE_DB_READ_TIMEOUT = float(os.getenv("KNOWLEDGE_DB_READ_TIMEOUT", "0.5"))

# HTTP session with retries
session = requests.Session()
retry_strategy = Retry(total=2, backoff_factor=0.5, status_forcelist=[429, 500, 502, 503, 504])
adapter = HTTPAdapter(max_retries=retry_strategy)
session.mount("http://", adapter)
session.mount("https://", adapter)


class KnowledgeDB:
    """Connection pool + circuit breaker for the knowledge PostgreSQL database."""

    def __init__(self):
        self._pool = None
        self._lock = threading.Lock()
        self._consecutive_failures = 0
        self._circuit_open = False
        self._max_failures = 3

    def _get_pool(self):
        if self._pool is not None:
            return self._pool
        with self._lock:
            if self._pool is not None:
                return self._pool
            if not HAS_PSYCOPG2:
                return None
            try:
                self._pool = psycopg2.pool.ThreadedConnectionPool(
                    minconn=1, maxconn=5,
                    host=KNOWLEDGE_DB_HOST, port=KNOWLEDGE_DB_PORT,
                    dbname=KNOWLEDGE_DB_NAME, user=KNOWLEDGE_DB_USER,
                    password=KNOWLEDGE_DB_PASSWORD or None,
                    connect_timeout=int(KNOWLEDGE_DB_TIMEOUT),
                    options=f"-c statement_timeout={int(KNOWLEDGE_DB_READ_TIMEOUT * 1000)}",
                )
                logger.info("Knowledge DB pool created: %s:%s/%s",
                            KNOWLEDGE_DB_HOST, KNOWLEDGE_DB_PORT, KNOWLEDGE_DB_NAME)
                self._consecutive_failures = 0
                self._circuit_open = False
                return self._pool
            except Exception as e:
                logger.warning("Knowledge DB connection failed: %s", e)
                return None

    def _record_failure(self):
        self._consecutive_failures += 1
        if self._consecutive_failures >= self._max_failures:
            self._circuit_open = True
            logger.warning("Knowledge DB circuit breaker OPEN — disabling for this session")

    def _record_success(self):
        self._consecutive_failures = 0

    def execute_read(self, query, params=None):
        if self._circuit_open or not HAS_PSYCOPG2:
            return None
        pool = self._get_pool()
        if not pool:
            return None
        conn = None
        try:
            conn = pool.getconn()
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(query, params)
                rows = cur.fetchall()
            conn.rollback()
            self._record_success()
            return [dict(r) for r in rows]
        except Exception as e:
            logger.warning("Knowledge DB read failed: %s", e)
            self._record_failure()
            if conn:
                try: conn.rollback()
                except Exception: pass
            return None
        finally:
            if conn and pool:
                try: pool.putconn(conn)
                except Exception: pass

    def execute_write(self, query, params=None):
        if self._circuit_open or not HAS_PSYCOPG2:
            return False
        pool = self._get_pool()
        if not pool:
            return False
        conn = None
        try:
            conn = pool.getconn()
            with conn.cursor() as cur:
                cur.execute(query, params)
            conn.commit()
            self._record_success()
            return True
        except Exception as e:
            logger.warning("Knowledge DB write failed: %s", e)
            self._record_failure()
            if conn:
                try: conn.rollback()
                except Exception: pass
            return False
        finally:
            if conn and pool:
                try: pool.putconn(conn)
                except Exception: pass

    @property
    def available(self):
        return HAS_PSYCOPG2 and not self._circuit_open


knowledge_db = KnowledgeDB()


# ========== TOOL NAMES (for STATIC_TOOL_NAMES if integrating with a bridge) ==========

KNOWLEDGE_TOOL_NAMES = {
    # PostgreSQL-backed
    "store_function_knowledge",
    "query_knowledge_context",
    "store_ordinal_mapping",
    "get_ordinal_mapping",
    "export_system_knowledge",
    # RE-KB REST API-backed
    "search_knowledge",
    "store_knowledge_note",
    "store_re_struct",
    "get_re_struct",
    "query_knowledge_graph",
}


def register_tools(mcp):
    """Register all knowledge tools with an MCP server instance."""

    # ── PostgreSQL Knowledge DB Tools ──

    @mcp.tool()
    def store_function_knowledge(
        address: str, binary_name: str, version: str, new_name: str,
        old_name: str = None, score: int = None, status: str = "complete",
        classification: str = None, iteration: int = None, strategy: str = None,
        plate_comment: str = None, prototype: str = None, deductions: str = None,
        game_system: str = None,
    ) -> str:
        """Store a documented function in the knowledge database."""
        if not knowledge_db.available:
            return json.dumps({"available": False, "error": "Knowledge DB not available"})
        deductions_json = deductions if deductions else "[]"
        try:
            json.loads(deductions_json)
        except (json.JSONDecodeError, TypeError):
            deductions_json = "[]"
        success = knowledge_db.execute_write(
            """INSERT INTO documented_functions
               (address, binary_name, version, old_name, new_name, score, status,
                classification, iteration, strategy, plate_comment, prototype,
                deductions, game_system)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s)
               ON CONFLICT (address, binary_name, version)
               DO UPDATE SET
                   new_name = EXCLUDED.new_name, score = EXCLUDED.score,
                   status = EXCLUDED.status, classification = EXCLUDED.classification,
                   iteration = EXCLUDED.iteration, strategy = EXCLUDED.strategy,
                   plate_comment = EXCLUDED.plate_comment, prototype = EXCLUDED.prototype,
                   deductions = EXCLUDED.deductions,
                   game_system = COALESCE(EXCLUDED.game_system, documented_functions.game_system)
            """,
            (address, binary_name, version, old_name, new_name, score, status,
             classification, iteration, strategy, plate_comment, prototype, deductions_json, game_system),
        )
        if success:
            return json.dumps({"success": True, "stored": new_name})
        return json.dumps({"success": False, "error": "Write failed (logged)"})

    @mcp.tool()
    def query_knowledge_context(
        description: str = None, binary_name: str = None, version: str = None,
        game_system: str = None, limit: int = 10,
    ) -> str:
        """Query the knowledge database for context about functions."""
        if not knowledge_db.available:
            return json.dumps({"available": False, "error": "Knowledge DB not available"})
        conditions, params = [], []
        if description:
            conditions.append("(search_vector @@ plainto_tsquery('english', %s) OR new_name ILIKE %s OR plate_comment ILIKE %s)")
            like_pattern = f"%{description}%"
            params.extend([description, like_pattern, like_pattern])
        if binary_name:
            conditions.append("binary_name = %s"); params.append(binary_name)
        if version:
            conditions.append("version = %s"); params.append(version)
        if game_system:
            conditions.append("game_system = %s"); params.append(game_system)
        where_clause = " AND ".join(conditions) if conditions else "TRUE"
        params.append(min(limit, 50))
        query = f"""SELECT address, binary_name, version, old_name, new_name, score,
                           status, classification, plate_comment, prototype, game_system
                    FROM documented_functions WHERE {where_clause}
                    ORDER BY score DESC NULLS LAST, updated_at DESC LIMIT %s"""
        rows = knowledge_db.execute_read(query, params)
        if rows is None:
            return json.dumps({"available": False, "error": "Query failed"})
        return json.dumps({"success": True, "count": len(rows), "functions": rows}, default=str)

    @mcp.tool()
    def store_ordinal_mapping(
        ordinal: int, binary_name: str, version: str, function_name: str,
        calling_convention: str = None, parameter_count: int = None,
        source: str = "re_loop", confidence: float = 1.0, notes: str = None,
    ) -> str:
        """Store an ordinal-to-function-name mapping in the knowledge database."""
        if not knowledge_db.available:
            return json.dumps({"available": False, "error": "Knowledge DB not available"})
        success = knowledge_db.execute_write(
            """INSERT INTO ordinal_mappings
               (ordinal, binary_name, version, function_name, calling_convention,
                parameter_count, source, confidence, notes)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
               ON CONFLICT (ordinal, binary_name, version)
               DO UPDATE SET
                   function_name = EXCLUDED.function_name,
                   calling_convention = COALESCE(EXCLUDED.calling_convention, ordinal_mappings.calling_convention),
                   parameter_count = COALESCE(EXCLUDED.parameter_count, ordinal_mappings.parameter_count),
                   confidence = GREATEST(EXCLUDED.confidence, ordinal_mappings.confidence),
                   notes = COALESCE(EXCLUDED.notes, ordinal_mappings.notes)
            """,
            (ordinal, binary_name, version, function_name, calling_convention,
             parameter_count, source, confidence, notes),
        )
        if success:
            return json.dumps({"success": True, "stored": f"Ordinal_{ordinal} -> {function_name}"})
        return json.dumps({"success": False, "error": "Write failed (logged)"})

    @mcp.tool()
    def get_ordinal_mapping(
        ordinal: int = None, binary_name: str = None, version: str = None,
        function_name: str = None,
    ) -> str:
        """Look up ordinal-to-function-name mappings from the knowledge database."""
        if not knowledge_db.available:
            return json.dumps({"available": False, "error": "Knowledge DB not available"})
        conditions, params = [], []
        if ordinal is not None:
            conditions.append("ordinal = %s"); params.append(ordinal)
        if binary_name:
            conditions.append("binary_name = %s"); params.append(binary_name)
        if version:
            conditions.append("version = %s"); params.append(version)
        if function_name:
            conditions.append("function_name ILIKE %s"); params.append(f"%{function_name}%")
        if not conditions:
            return json.dumps({"success": False, "error": "At least one filter required"})
        where_clause = " AND ".join(conditions)
        query = f"""SELECT ordinal, binary_name, version, function_name,
                           calling_convention, parameter_count, source, confidence, notes
                    FROM ordinal_mappings WHERE {where_clause}
                    ORDER BY binary_name, version, ordinal LIMIT 100"""
        rows = knowledge_db.execute_read(query, params)
        if rows is None:
            return json.dumps({"available": False, "error": "Query failed"})
        return json.dumps({"success": True, "count": len(rows), "mappings": rows}, default=str)

    @mcp.tool()
    def export_system_knowledge(
        game_system: str = None, binary_name: str = None,
        version: str = None, format: str = "markdown",
    ) -> str:
        """Export documented knowledge for content creation (books, articles)."""
        if not knowledge_db.available:
            return json.dumps({"available": False, "error": "Knowledge DB not available"})
        conditions, params = [], []
        if game_system and game_system != "all":
            conditions.append("df.game_system = %s"); params.append(game_system)
        if binary_name:
            conditions.append("df.binary_name = %s"); params.append(binary_name)
        if version:
            conditions.append("df.version = %s"); params.append(version)
        where_clause = " AND ".join(conditions) if conditions else "TRUE"
        query = f"""SELECT df.address, df.binary_name, df.version, df.new_name,
                           df.score, df.classification, df.plate_comment, df.prototype,
                           df.game_system, om.ordinal, om.calling_convention
                    FROM documented_functions df
                    LEFT JOIN ordinal_mappings om
                        ON df.new_name = om.function_name
                        AND df.binary_name = om.binary_name AND df.version = om.version
                    WHERE {where_clause}
                    ORDER BY df.game_system NULLS LAST, df.new_name"""
        rows = knowledge_db.execute_read(query, params)
        if rows is None:
            return json.dumps({"available": False, "error": "Query failed"})
        if format == "json":
            return json.dumps({"success": True, "count": len(rows), "functions": rows}, default=str)
        systems = {}
        for row in rows:
            sys_name = row.get("game_system") or "Unclassified"
            systems.setdefault(sys_name, []).append(row)
        lines = ["# Function Knowledge Export", ""]
        binary_label = binary_name or "All binaries"
        version_label = version or "all versions"
        lines.append(f"**Binary:** {binary_label} | **Version:** {version_label} | **Functions:** {len(rows)}")
        lines.append("")
        for sys_name, funcs in sorted(systems.items()):
            lines.append(f"## {sys_name.replace('_', ' ').title()}")
            lines.append("")
            for f in sorted(funcs, key=lambda x: x.get("new_name", "")):
                ordinal_str = f" (Ordinal {f['ordinal']})" if f.get("ordinal") else ""
                lines.append(f"### {f['new_name']}{ordinal_str}")
                if f.get("prototype"):
                    lines.append(f"```c\n{f['prototype']}\n```")
                if f.get("plate_comment"):
                    lines.append(f"{f['plate_comment']}")
                lines.append(f"*Address: {f['address']} | Score: {f.get('score', 'N/A')} | Type: {f.get('classification', 'N/A')}*")
                lines.append("")
        return "\n".join(lines)

    # ── RE-KB REST API Tools ──

    @mcp.tool()
    def search_knowledge(
        query: str, limit: int = 10, types: Optional[str] = None,
        folder: Optional[str] = None, binary: Optional[str] = None,
        version: Optional[str] = None, tags: Optional[str] = None,
    ) -> str:
        """Unified search across all knowledge (notes, functions, structs, data tables)."""
        try:
            params = {"query": query, "limit": limit}
            if types: params["types"] = types
            if folder: params["folder"] = folder
            if binary: params["binary_name"] = binary
            if version: params["version"] = version
            if tags: params["tags"] = tags
            resp = session.get(f"{RE_KB_URL}/v1/search", params=params, timeout=10)
            resp.raise_for_status()
            return json.dumps(resp.json(), default=str)
        except Exception as e:
            return json.dumps({"error": str(e), "url": RE_KB_URL})

    @mcp.tool()
    def store_knowledge_note(
        title: str, content: str, folder: str = "",
        tags: Optional[str] = None, source: str = "mcp",
    ) -> str:
        """Create a note in the knowledge base."""
        if not content:
            return json.dumps({"error": "content is required"})
        try:
            payload = {"title": title, "content": content, "folder": folder, "source": source}
            if tags:
                payload["tags"] = [t.strip() for t in tags.split(",")]
            resp = session.post(f"{RE_KB_URL}/v1/notes", json=payload, timeout=15)
            resp.raise_for_status()
            return json.dumps(resp.json(), default=str)
        except Exception as e:
            return json.dumps({"error": str(e), "url": RE_KB_URL})

    @mcp.tool()
    def store_re_struct(
        name: str, binary_name: str, version: str,
        size_bytes: Optional[int] = None, notes: Optional[str] = None,
        fields: Optional[str] = None,
    ) -> str:
        """Store a struct definition with field offsets in the knowledge base."""
        try:
            payload: dict[str, Any] = {"name": name, "binary_name": binary_name, "version": version}
            if size_bytes is not None: payload["size_bytes"] = size_bytes
            if notes: payload["notes"] = notes
            if fields: payload["fields"] = json.loads(fields)
            resp = session.post(f"{RE_KB_URL}/v1/structs", json=payload, timeout=15)
            resp.raise_for_status()
            return json.dumps(resp.json(), default=str)
        except json.JSONDecodeError as e:
            return json.dumps({"error": f"Invalid fields JSON: {e}"})
        except Exception as e:
            return json.dumps({"error": str(e), "url": RE_KB_URL})

    @mcp.tool()
    def get_re_struct(
        name: Optional[str] = None, struct_id: Optional[str] = None,
        binary_name: Optional[str] = None, version: Optional[str] = None,
    ) -> str:
        """Get a struct definition with all fields from the knowledge base."""
        if not name and not struct_id:
            return json.dumps({"error": "Either name or struct_id is required"})
        try:
            if struct_id:
                resp = session.get(f"{RE_KB_URL}/v1/structs/{struct_id}", timeout=10)
                resp.raise_for_status()
                return json.dumps(resp.json(), default=str)
            params: dict[str, str] = {"name": name}
            if binary_name: params["binary_name"] = binary_name
            if version: params["version"] = version
            resp = session.get(f"{RE_KB_URL}/v1/structs", params=params, timeout=10)
            resp.raise_for_status()
            data = resp.json()
            if isinstance(data, list) and data:
                return json.dumps(data[0], default=str)
            return json.dumps(data, default=str)
        except Exception as e:
            return json.dumps({"error": str(e), "url": RE_KB_URL})

    @mcp.tool()
    def query_knowledge_graph(
        cypher: str, params: Optional[str] = None,
    ) -> str:
        """Execute a Cypher query against the knowledge graph."""
        try:
            payload: dict[str, Any] = {"cypher": cypher}
            if params:
                payload["params"] = json.loads(params)
            resp = session.post(f"{RE_KB_URL}/v1/graph/query", json=payload, timeout=30)
            resp.raise_for_status()
            return json.dumps(resp.json(), default=str)
        except json.JSONDecodeError as e:
            return json.dumps({"error": f"Invalid params JSON: {e}"})
        except Exception as e:
            return json.dumps({"error": str(e), "url": RE_KB_URL})
