"""Hybrid search (FTS + semantic) across all knowledge base content."""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any

from app.config import settings
from app.database import get_pool
from app.embeddings import embedding_service

logger = logging.getLogger(__name__)


@dataclass
class SearchQuery:
    """Parameters for a hybrid search request."""

    query: str
    limit: int = 20
    offset: int = 0
    alpha: float | None = None  # None = use settings default
    # Filters
    folder: str | None = None
    binary_name: str | None = None
    version: str | None = None
    tags: list[str] | None = None
    types: list[str] | None = None  # subset of note/function/struct/data_table


@dataclass
class SearchResult:
    """A single search hit."""

    id: int
    type: str
    title: str
    snippet: str
    score: float
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class SearchResponse:
    """Complete search response with timing."""

    results: list[SearchResult]
    total: int
    query: str
    elapsed_ms: float


def _build_fts_union(
    query_param_idx: int,
    types: list[str] | None,
    filters: dict[str, Any],
) -> tuple[str, list[Any]]:
    """Build the FTS UNION ALL query across requested types."""
    parts: list[str] = []
    params: list[Any] = []
    allowed = types or ["note", "function", "struct", "data_table"]

    # Track param index (query text is $query_param_idx)
    idx = query_param_idx + 1

    if "note" in allowed:
        conditions = [f"search_vector @@ plainto_tsquery('english', ${query_param_idx})"]
        if filters.get("folder"):
            conditions.append(f"folder = ${idx}")
            params.append(filters["folder"])
            idx += 1
        if filters.get("tags"):
            conditions.append(f"tags @> ${idx}::text[]")
            params.append(filters["tags"])
            idx += 1
        where = " AND ".join(conditions)
        parts.append(f"""
            SELECT id, 'note'::text AS type, title,
                   LEFT(content, 200) AS snippet,
                   ts_rank(search_vector, plainto_tsquery('english', ${query_param_idx})) AS score,
                   jsonb_build_object('folder', folder, 'source', source, 'tags', tags) AS metadata
            FROM re_kb.notes WHERE {where}
        """)

    if "function" in allowed:
        conditions = [f"search_vector @@ plainto_tsquery('english', ${query_param_idx})"]
        if filters.get("binary_name"):
            conditions.append(f"binary_name = ${idx}")
            params.append(filters["binary_name"])
            idx += 1
        if filters.get("version"):
            conditions.append(f"version = ${idx}")
            params.append(filters["version"])
            idx += 1
        where = " AND ".join(conditions)
        parts.append(f"""
            SELECT id, 'function'::text AS type, name AS title,
                   LEFT(COALESCE(plate_comment, prototype, ''), 200) AS snippet,
                   ts_rank(search_vector, plainto_tsquery('english', ${query_param_idx})) AS score,
                   jsonb_build_object('binary_name', binary_name, 'version', version,
                                      'address', address, 'game_system', game_system) AS metadata
            FROM re_kb.functions WHERE {where}
        """)

    if "struct" in allowed:
        conditions = [f"search_vector @@ plainto_tsquery('english', ${query_param_idx})"]
        if filters.get("binary_name"):
            conditions.append(f"binary_name = ${idx}")
            params.append(filters["binary_name"])
            idx += 1
        if filters.get("version"):
            conditions.append(f"version = ${idx}")
            params.append(filters["version"])
            idx += 1
        where = " AND ".join(conditions)
        parts.append(f"""
            SELECT id, 'struct'::text AS type, name AS title,
                   LEFT(COALESCE(notes, ''), 200) AS snippet,
                   ts_rank(search_vector, plainto_tsquery('english', ${query_param_idx})) AS score,
                   jsonb_build_object('binary_name', binary_name, 'version', version,
                                      'size_bytes', size_bytes) AS metadata
            FROM re_kb.structs WHERE {where}
        """)

    if "data_table" in allowed:
        conditions = [f"search_vector @@ plainto_tsquery('english', ${query_param_idx})"]
        if filters.get("binary_name"):
            conditions.append(f"binary_name = ${idx}")
            params.append(filters["binary_name"])
            idx += 1
        if filters.get("version"):
            conditions.append(f"version = ${idx}")
            params.append(filters["version"])
            idx += 1
        where = " AND ".join(conditions)
        parts.append(f"""
            SELECT id, 'data_table'::text AS type, name AS title,
                   LEFT(COALESCE(notes, ''), 200) AS snippet,
                   ts_rank(search_vector, plainto_tsquery('english', ${query_param_idx})) AS score,
                   jsonb_build_object('binary_name', binary_name, 'version', version,
                                      'stride', stride) AS metadata
            FROM re_kb.data_tables WHERE {where}
        """)

    if not parts:
        return "SELECT NULL::int AS id, NULL::text AS type, NULL::text AS title, NULL::text AS snippet, 0.0::float AS score, '{}'::jsonb AS metadata WHERE FALSE", params

    return " UNION ALL ".join(parts), params


def _build_semantic_union(
    embedding_param_idx: int,
    types: list[str] | None,
    filters: dict[str, Any],
) -> tuple[str, list[Any]]:
    """Build the semantic (vector cosine) UNION ALL query."""
    parts: list[str] = []
    params: list[Any] = []
    allowed = types or ["note", "function", "struct", "data_table"]

    idx = embedding_param_idx + 1

    if "note" in allowed:
        conditions = ["embedding IS NOT NULL"]
        if filters.get("folder"):
            conditions.append(f"folder = ${idx}")
            params.append(filters["folder"])
            idx += 1
        if filters.get("tags"):
            conditions.append(f"tags @> ${idx}::text[]")
            params.append(filters["tags"])
            idx += 1
        where = " AND ".join(conditions)
        parts.append(f"""
            SELECT id, 'note'::text AS type, title,
                   LEFT(content, 200) AS snippet,
                   1 - (embedding <=> ${embedding_param_idx}::vector) AS score,
                   jsonb_build_object('folder', folder, 'source', source, 'tags', tags) AS metadata
            FROM re_kb.notes WHERE {where}
        """)

    if "function" in allowed:
        conditions = ["embedding IS NOT NULL"]
        if filters.get("binary_name"):
            conditions.append(f"binary_name = ${idx}")
            params.append(filters["binary_name"])
            idx += 1
        if filters.get("version"):
            conditions.append(f"version = ${idx}")
            params.append(filters["version"])
            idx += 1
        where = " AND ".join(conditions)
        parts.append(f"""
            SELECT id, 'function'::text AS type, name AS title,
                   LEFT(COALESCE(plate_comment, prototype, ''), 200) AS snippet,
                   1 - (embedding <=> ${embedding_param_idx}::vector) AS score,
                   jsonb_build_object('binary_name', binary_name, 'version', version,
                                      'address', address, 'game_system', game_system) AS metadata
            FROM re_kb.functions WHERE {where}
        """)

    if "struct" in allowed:
        conditions = ["embedding IS NOT NULL"]
        if filters.get("binary_name"):
            conditions.append(f"binary_name = ${idx}")
            params.append(filters["binary_name"])
            idx += 1
        if filters.get("version"):
            conditions.append(f"version = ${idx}")
            params.append(filters["version"])
            idx += 1
        where = " AND ".join(conditions)
        parts.append(f"""
            SELECT id, 'struct'::text AS type, name AS title,
                   LEFT(COALESCE(notes, ''), 200) AS snippet,
                   1 - (embedding <=> ${embedding_param_idx}::vector) AS score,
                   jsonb_build_object('binary_name', binary_name, 'version', version,
                                      'size_bytes', size_bytes) AS metadata
            FROM re_kb.structs WHERE {where}
        """)

    if "data_table" in allowed:
        conditions = ["embedding IS NOT NULL"]
        if filters.get("binary_name"):
            conditions.append(f"binary_name = ${idx}")
            params.append(filters["binary_name"])
            idx += 1
        if filters.get("version"):
            conditions.append(f"version = ${idx}")
            params.append(filters["version"])
            idx += 1
        where = " AND ".join(conditions)
        parts.append(f"""
            SELECT id, 'data_table'::text AS type, name AS title,
                   LEFT(COALESCE(notes, ''), 200) AS snippet,
                   1 - (embedding <=> ${embedding_param_idx}::vector) AS score,
                   jsonb_build_object('binary_name', binary_name, 'version', version,
                                      'stride', stride) AS metadata
            FROM re_kb.data_tables WHERE {where}
        """)

    if not parts:
        return "SELECT NULL::int AS id, NULL::text AS type, NULL::text AS title, NULL::text AS snippet, 0.0::float AS score, '{}'::jsonb AS metadata WHERE FALSE", params

    return " UNION ALL ".join(parts), params


async def search(query: SearchQuery) -> SearchResponse:
    """Execute hybrid FTS + semantic search, merge results, return ranked list."""
    t0 = time.monotonic()
    pool = get_pool()
    alpha = query.alpha if query.alpha is not None else settings.search_alpha

    filters = {
        "folder": query.folder,
        "binary_name": query.binary_name,
        "version": query.version,
        "tags": query.tags,
    }

    # Generate query embedding
    query_embedding = await embedding_service.generate(query.query)
    embedding_str = str(query_embedding)

    # Build FTS query: $1 = query text
    fts_sql, fts_extra_params = _build_fts_union(1, query.types, filters)
    fts_params = [query.query] + fts_extra_params

    # Build semantic query: $1 = embedding vector string
    sem_sql, sem_extra_params = _build_semantic_union(1, query.types, filters)
    sem_params = [embedding_str] + sem_extra_params

    # Run both queries in parallel
    async def run_fts():
        return await pool.fetch(fts_sql, *fts_params)

    async def run_semantic():
        return await pool.fetch(sem_sql, *sem_params)

    fts_rows, sem_rows = await asyncio.gather(run_fts(), run_semantic())

    # Merge results: key = (type, id)
    merged: dict[tuple[str, int], dict[str, Any]] = {}

    for row in fts_rows:
        key = (row["type"], row["id"])
        merged[key] = {
            "id": row["id"],
            "type": row["type"],
            "title": row["title"],
            "snippet": row["snippet"] or "",
            "fts_score": float(row["score"]),
            "sem_score": 0.0,
            "metadata": dict(row["metadata"]) if row["metadata"] else {},
        }

    for row in sem_rows:
        key = (row["type"], row["id"])
        if key in merged:
            merged[key]["sem_score"] = float(row["score"])
        else:
            merged[key] = {
                "id": row["id"],
                "type": row["type"],
                "title": row["title"],
                "snippet": row["snippet"] or "",
                "fts_score": 0.0,
                "sem_score": float(row["score"]),
                "metadata": dict(row["metadata"]) if row["metadata"] else {},
            }

    # Combine scores
    for item in merged.values():
        item["score"] = alpha * item["fts_score"] + (1 - alpha) * item["sem_score"]

    # Sort and paginate
    all_results = sorted(merged.values(), key=lambda x: x["score"], reverse=True)
    total = len(all_results)
    page = all_results[query.offset : query.offset + query.limit]

    results = [
        SearchResult(
            id=r["id"],
            type=r["type"],
            title=r["title"],
            snippet=r["snippet"],
            score=r["score"],
            metadata=r["metadata"],
        )
        for r in page
    ]

    elapsed_ms = (time.monotonic() - t0) * 1000
    return SearchResponse(
        results=results,
        total=total,
        query=query.query,
        elapsed_ms=round(elapsed_ms, 2),
    )
