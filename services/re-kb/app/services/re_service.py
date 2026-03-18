"""CRUD for reverse-engineering tables: structs, functions, data tables, xrefs."""

from __future__ import annotations

import logging
from typing import Any

from app.database import get_pool
from app.embeddings import embedding_service

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Structs
# ---------------------------------------------------------------------------

async def create_struct(data: dict[str, Any]) -> dict:
    """Create a struct, optionally with fields. Returns the created struct."""
    pool = get_pool()
    fields = data.pop("fields", None) or []

    # Build embedding text
    field_names = ", ".join(f.get("name", "") for f in fields) if fields else ""
    embed_text = (
        f"struct {data['name']} in {data.get('binary_name', '')}: "
        f"{data.get('notes', '')} fields: {field_names}"
    )
    embedding = await embedding_service.generate(embed_text)

    async with pool.acquire() as conn:
        async with conn.transaction():
            row = await conn.fetchrow(
                """
                INSERT INTO re_kb.structs
                    (name, binary_name, version, size_bytes, source_file, notes, embedding)
                VALUES ($1, $2, $3, $4, $5, $6, $7::vector)
                RETURNING *
                """,
                data["name"],
                data.get("binary_name"),
                data.get("version"),
                data.get("size_bytes"),
                data.get("source_file"),
                data.get("notes"),
                str(embedding),
            )
            struct = dict(row)

            if fields:
                for f in fields:
                    await conn.execute(
                        """
                        INSERT INTO re_kb.struct_fields
                            (struct_id, offset_bytes, name, data_type, size_bytes, notes)
                        VALUES ($1, $2, $3, $4, $5, $6)
                        """,
                        struct["id"],
                        f["offset_bytes"],
                        f["name"],
                        f["data_type"],
                        f.get("size_bytes"),
                        f.get("notes"),
                    )

    struct["fields"] = fields
    return struct


async def get_struct(struct_id: int) -> dict | None:
    """Fetch a struct with all its fields."""
    pool = get_pool()
    row = await pool.fetchrow(
        "SELECT * FROM re_kb.structs WHERE id = $1", struct_id
    )
    if not row:
        return None
    struct = dict(row)
    field_rows = await pool.fetch(
        """
        SELECT * FROM re_kb.struct_fields
        WHERE struct_id = $1 ORDER BY offset_bytes
        """,
        struct_id,
    )
    struct["fields"] = [dict(f) for f in field_rows]
    return struct


async def list_structs(
    name: str | None = None,
    binary_name: str | None = None,
    version: str | None = None,
    offset: int = 0,
    limit: int = 50,
) -> tuple[list[dict], int]:
    """List structs with optional filters."""
    pool = get_pool()
    conditions: list[str] = []
    params: list[Any] = []
    idx = 1

    if name is not None:
        conditions.append(f"name ILIKE ${idx}")
        params.append(f"%{name}%")
        idx += 1
    if binary_name is not None:
        conditions.append(f"binary_name = ${idx}")
        params.append(binary_name)
        idx += 1
    if version is not None:
        conditions.append(f"version = ${idx}")
        params.append(version)
        idx += 1

    where = "WHERE " + " AND ".join(conditions) if conditions else ""

    count = await pool.fetchval(
        f"SELECT COUNT(*) FROM re_kb.structs {where}", *params
    )

    params.append(limit)
    params.append(offset)
    rows = await pool.fetch(
        f"""
        SELECT id, name, binary_name, version, size_bytes, source_file,
               created_at, updated_at
        FROM re_kb.structs {where}
        ORDER BY name
        LIMIT ${idx} OFFSET ${idx + 1}
        """,
        *params,
    )
    return [dict(r) for r in rows], count


async def add_struct_field(struct_id: int, field: dict[str, Any]) -> dict:
    """Add a single field to an existing struct."""
    pool = get_pool()
    row = await pool.fetchrow(
        """
        INSERT INTO re_kb.struct_fields
            (struct_id, offset_bytes, name, data_type, size_bytes, notes)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING *
        """,
        struct_id,
        field["offset_bytes"],
        field["name"],
        field["data_type"],
        field.get("size_bytes"),
        field.get("notes"),
    )
    return dict(row)


async def delete_struct(struct_id: int) -> bool:
    """Delete a struct and its fields (CASCADE). Returns True if deleted."""
    pool = get_pool()
    status = await pool.execute(
        "DELETE FROM re_kb.structs WHERE id = $1", struct_id
    )
    return status == "DELETE 1"


# ---------------------------------------------------------------------------
# Functions
# ---------------------------------------------------------------------------

def _function_embed_text(data: dict[str, Any]) -> str:
    """Build embedding text for a function."""
    parts = [
        data.get("name", ""),
        data.get("prototype", "") or "",
        data.get("plate_comment", "") or "",
        data.get("game_system", "") or "",
    ]
    return " ".join(p for p in parts if p)


async def create_function(data: dict[str, Any]) -> dict:
    """Insert a new function record."""
    pool = get_pool()
    embedding = await embedding_service.generate(_function_embed_text(data))

    row = await pool.fetchrow(
        """
        INSERT INTO re_kb.functions
            (address, binary_name, version, name, prototype, decompiled_code,
             plate_comment, game_system, classification, score, ordinal,
             calling_convention, embedding)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::vector)
        RETURNING *
        """,
        data["address"],
        data["binary_name"],
        data["version"],
        data["name"],
        data.get("prototype"),
        data.get("decompiled_code"),
        data.get("plate_comment"),
        data.get("game_system"),
        data.get("classification"),
        data.get("score"),
        data.get("ordinal"),
        data.get("calling_convention"),
        str(embedding),
    )
    return dict(row)


async def get_function(function_id: int) -> dict | None:
    """Fetch a single function by id."""
    pool = get_pool()
    row = await pool.fetchrow(
        "SELECT * FROM re_kb.functions WHERE id = $1", function_id
    )
    return dict(row) if row else None


async def list_functions(
    binary_name: str | None = None,
    version: str | None = None,
    game_system: str | None = None,
    offset: int = 0,
    limit: int = 50,
) -> tuple[list[dict], int]:
    """List functions with optional filters."""
    pool = get_pool()
    conditions: list[str] = []
    params: list[Any] = []
    idx = 1

    if binary_name is not None:
        conditions.append(f"binary_name = ${idx}")
        params.append(binary_name)
        idx += 1
    if version is not None:
        conditions.append(f"version = ${idx}")
        params.append(version)
        idx += 1
    if game_system is not None:
        conditions.append(f"game_system = ${idx}")
        params.append(game_system)
        idx += 1

    where = "WHERE " + " AND ".join(conditions) if conditions else ""

    count = await pool.fetchval(
        f"SELECT COUNT(*) FROM re_kb.functions {where}", *params
    )

    params.append(limit)
    params.append(offset)
    rows = await pool.fetch(
        f"""
        SELECT id, address, binary_name, version, name, prototype,
               game_system, classification, score, ordinal,
               created_at, updated_at
        FROM re_kb.functions {where}
        ORDER BY address
        LIMIT ${idx} OFFSET ${idx + 1}
        """,
        *params,
    )
    return [dict(r) for r in rows], count


async def upsert_function(data: dict[str, Any]) -> dict:
    """Insert or update a function by (address, binary_name, version)."""
    pool = get_pool()
    embedding = await embedding_service.generate(_function_embed_text(data))

    row = await pool.fetchrow(
        """
        INSERT INTO re_kb.functions
            (address, binary_name, version, name, prototype, decompiled_code,
             plate_comment, game_system, classification, score, ordinal,
             calling_convention, embedding)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::vector)
        ON CONFLICT (address, binary_name, version) DO UPDATE SET
            name = EXCLUDED.name,
            prototype = EXCLUDED.prototype,
            decompiled_code = EXCLUDED.decompiled_code,
            plate_comment = EXCLUDED.plate_comment,
            game_system = EXCLUDED.game_system,
            classification = EXCLUDED.classification,
            score = EXCLUDED.score,
            ordinal = EXCLUDED.ordinal,
            calling_convention = EXCLUDED.calling_convention,
            embedding = EXCLUDED.embedding
        RETURNING *
        """,
        data["address"],
        data["binary_name"],
        data["version"],
        data["name"],
        data.get("prototype"),
        data.get("decompiled_code"),
        data.get("plate_comment"),
        data.get("game_system"),
        data.get("classification"),
        data.get("score"),
        data.get("ordinal"),
        data.get("calling_convention"),
        str(embedding),
    )
    return dict(row)


async def bulk_upsert_functions(functions: list[dict[str, Any]]) -> int:
    """Bulk upsert functions. Returns count of rows affected."""
    pool = get_pool()
    if not functions:
        return 0

    # Generate embeddings in batch
    texts = [_function_embed_text(f) for f in functions]
    embeddings = await embedding_service.generate_batch(texts)

    async with pool.acquire() as conn:
        async with conn.transaction():
            count = 0
            for func, emb in zip(functions, embeddings):
                await conn.execute(
                    """
                    INSERT INTO re_kb.functions
                        (address, binary_name, version, name, prototype,
                         decompiled_code, plate_comment, game_system,
                         classification, score, ordinal, calling_convention,
                         embedding)
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::vector)
                    ON CONFLICT (address, binary_name, version) DO UPDATE SET
                        name = EXCLUDED.name,
                        prototype = EXCLUDED.prototype,
                        decompiled_code = EXCLUDED.decompiled_code,
                        plate_comment = EXCLUDED.plate_comment,
                        game_system = EXCLUDED.game_system,
                        classification = EXCLUDED.classification,
                        score = EXCLUDED.score,
                        ordinal = EXCLUDED.ordinal,
                        calling_convention = EXCLUDED.calling_convention,
                        embedding = EXCLUDED.embedding
                    """,
                    func["address"],
                    func["binary_name"],
                    func["version"],
                    func["name"],
                    func.get("prototype"),
                    func.get("decompiled_code"),
                    func.get("plate_comment"),
                    func.get("game_system"),
                    func.get("classification"),
                    func.get("score"),
                    func.get("ordinal"),
                    func.get("calling_convention"),
                    str(emb),
                )
                count += 1

    logger.info("Bulk upserted %d functions", count)
    return count


# ---------------------------------------------------------------------------
# Data Tables
# ---------------------------------------------------------------------------

async def create_data_table(data: dict[str, Any]) -> dict:
    """Insert a new data table record."""
    pool = get_pool()
    embed_text = f"{data['name']} {data.get('notes', '') or ''}"
    embedding = await embedding_service.generate(embed_text)

    row = await pool.fetchrow(
        """
        INSERT INTO re_kb.data_tables
            (name, base_address, binary_name, version, stride,
             record_count, count_address, notes, embedding)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::vector)
        RETURNING *
        """,
        data["name"],
        data.get("base_address"),
        data.get("binary_name"),
        data.get("version"),
        data.get("stride"),
        data.get("record_count"),
        data.get("count_address"),
        data.get("notes"),
        str(embedding),
    )
    return dict(row)


async def get_data_table(table_id: int) -> dict | None:
    """Fetch a single data table by id."""
    pool = get_pool()
    row = await pool.fetchrow(
        "SELECT * FROM re_kb.data_tables WHERE id = $1", table_id
    )
    return dict(row) if row else None


async def list_data_tables(
    binary_name: str | None = None,
    version: str | None = None,
    offset: int = 0,
    limit: int = 50,
) -> tuple[list[dict], int]:
    """List data tables with optional filters."""
    pool = get_pool()
    conditions: list[str] = []
    params: list[Any] = []
    idx = 1

    if binary_name is not None:
        conditions.append(f"binary_name = ${idx}")
        params.append(binary_name)
        idx += 1
    if version is not None:
        conditions.append(f"version = ${idx}")
        params.append(version)
        idx += 1

    where = "WHERE " + " AND ".join(conditions) if conditions else ""

    count = await pool.fetchval(
        f"SELECT COUNT(*) FROM re_kb.data_tables {where}", *params
    )

    params.append(limit)
    params.append(offset)
    rows = await pool.fetch(
        f"""
        SELECT id, name, base_address, binary_name, version, stride,
               record_count, created_at, updated_at
        FROM re_kb.data_tables {where}
        ORDER BY name
        LIMIT ${idx} OFFSET ${idx + 1}
        """,
        *params,
    )
    return [dict(r) for r in rows], count


# ---------------------------------------------------------------------------
# Xrefs
# ---------------------------------------------------------------------------

async def bulk_create_xrefs(xrefs: list[dict[str, Any]]) -> int:
    """Bulk insert xrefs, skipping duplicates. Returns count inserted."""
    pool = get_pool()
    if not xrefs:
        return 0

    async with pool.acquire() as conn:
        async with conn.transaction():
            count = 0
            for x in xrefs:
                status = await conn.execute(
                    """
                    INSERT INTO re_kb.xrefs
                        (from_address, to_address, binary_name, version, xref_type)
                    VALUES ($1, $2, $3, $4, $5)
                    ON CONFLICT DO NOTHING
                    """,
                    x["from_address"],
                    x["to_address"],
                    x["binary_name"],
                    x["version"],
                    x["xref_type"],
                )
                if status == "INSERT 0 1":
                    count += 1

    logger.info("Bulk created %d xrefs", count)
    return count


async def get_xrefs_from(
    address: str, binary_name: str, version: str
) -> list[dict]:
    """Get all xrefs originating from an address."""
    pool = get_pool()
    rows = await pool.fetch(
        """
        SELECT * FROM re_kb.xrefs
        WHERE from_address = $1 AND binary_name = $2 AND version = $3
        ORDER BY to_address
        """,
        address, binary_name, version,
    )
    return [dict(r) for r in rows]


async def get_xrefs_to(
    address: str, binary_name: str, version: str
) -> list[dict]:
    """Get all xrefs pointing to an address."""
    pool = get_pool()
    rows = await pool.fetch(
        """
        SELECT * FROM re_kb.xrefs
        WHERE to_address = $1 AND binary_name = $2 AND version = $3
        ORDER BY from_address
        """,
        address, binary_name, version,
    )
    return [dict(r) for r in rows]
