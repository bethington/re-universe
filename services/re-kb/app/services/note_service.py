"""CRUD operations for notes."""

from __future__ import annotations

import hashlib
import logging
from typing import Any

from app.database import get_pool
from app.embeddings import embedding_service

logger = logging.getLogger(__name__)


async def _generate_embedding(title: str, content: str) -> list[float]:
    """Generate an embedding from title + truncated content."""
    text = f"{title}\n\n{content[:2000]}"
    return await embedding_service.generate(text)


async def create_note(data: dict[str, Any]) -> dict:
    """Insert a new note, auto-generating embedding and search_vector."""
    pool = get_pool()
    title = data["title"]
    content = data["content"]
    content_hash = hashlib.sha256(content.encode()).hexdigest()
    embedding = await _generate_embedding(title, content)

    row = await pool.fetchrow(
        """
        INSERT INTO re_kb.notes
            (title, file_path, content, content_hash, folder, tags, wikilinks,
             frontmatter, source, embedding)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::vector)
        RETURNING *
        """,
        title,
        data.get("file_path"),
        content,
        content_hash,
        data.get("folder"),
        data.get("tags", []),
        data.get("wikilinks", []),
        data.get("frontmatter", {}),
        data.get("source", "api"),
        str(embedding),
    )
    return dict(row)


async def get_note(note_id: int) -> dict | None:
    """Fetch a single note by id."""
    pool = get_pool()
    row = await pool.fetchrow(
        "SELECT * FROM re_kb.notes WHERE id = $1", note_id
    )
    return dict(row) if row else None


async def list_notes(
    offset: int = 0,
    limit: int = 50,
    folder: str | None = None,
    source: str | None = None,
    tags: list[str] | None = None,
) -> tuple[list[dict], int]:
    """List notes with optional filters. Returns (rows, total_count)."""
    pool = get_pool()

    conditions: list[str] = []
    params: list[Any] = []
    idx = 1

    if folder is not None:
        conditions.append(f"folder = ${idx}")
        params.append(folder)
        idx += 1
    if source is not None:
        conditions.append(f"source = ${idx}")
        params.append(source)
        idx += 1
    if tags:
        conditions.append(f"tags @> ${idx}::text[]")
        params.append(tags)
        idx += 1

    where = "WHERE " + " AND ".join(conditions) if conditions else ""

    count = await pool.fetchval(
        f"SELECT COUNT(*) FROM re_kb.notes {where}", *params
    )

    params.append(limit)
    params.append(offset)
    rows = await pool.fetch(
        f"""
        SELECT id, title, file_path, folder, tags, source, created_at, updated_at
        FROM re_kb.notes {where}
        ORDER BY updated_at DESC
        LIMIT ${idx} OFFSET ${idx + 1}
        """,
        *params,
    )
    return [dict(r) for r in rows], count


async def update_note(note_id: int, data: dict[str, Any]) -> dict | None:
    """Update a note. Re-generates embedding if content or title changed."""
    pool = get_pool()

    existing = await pool.fetchrow(
        "SELECT * FROM re_kb.notes WHERE id = $1", note_id
    )
    if not existing:
        return None

    title = data.get("title", existing["title"])
    content = data.get("content", existing["content"])
    content_changed = content != existing["content"] or title != existing["title"]

    content_hash = (
        hashlib.sha256(content.encode()).hexdigest()
        if content != existing["content"]
        else existing["content_hash"]
    )

    embedding_val = existing["embedding"]
    if content_changed:
        embedding_val = str(await _generate_embedding(title, content))

    row = await pool.fetchrow(
        """
        UPDATE re_kb.notes SET
            title = $2, content = $3, content_hash = $4,
            folder = $5, tags = $6, wikilinks = $7,
            frontmatter = $8, source = $9, embedding = $10::vector
        WHERE id = $1
        RETURNING *
        """,
        note_id,
        title,
        content,
        content_hash,
        data.get("folder", existing["folder"]),
        data.get("tags", existing["tags"]),
        data.get("wikilinks", existing["wikilinks"]),
        data.get("frontmatter", existing["frontmatter"]),
        data.get("source", existing["source"]),
        embedding_val if isinstance(embedding_val, str) else str(list(embedding_val)),
    )
    return dict(row) if row else None


async def delete_note(note_id: int) -> bool:
    """Delete a note by id. Returns True if a row was deleted."""
    pool = get_pool()
    status = await pool.execute(
        "DELETE FROM re_kb.notes WHERE id = $1", note_id
    )
    return status == "DELETE 1"


async def upsert_from_file(
    file_path: str,
    content: str,
    title: str,
    folder: str | None = None,
    tags: list[str] | None = None,
    wikilinks: list[str] | None = None,
    frontmatter: dict | None = None,
) -> dict:
    """Upsert a note from a vault file. Skips re-embed if content_hash unchanged."""
    pool = get_pool()
    content_hash = hashlib.sha256(content.encode()).hexdigest()

    existing = await pool.fetchrow(
        "SELECT id, content_hash FROM re_kb.notes WHERE file_path = $1",
        file_path,
    )

    if existing and existing["content_hash"] == content_hash:
        # Content unchanged -- just update metadata if needed
        row = await pool.fetchrow(
            """
            UPDATE re_kb.notes SET
                title = $2, folder = $3, tags = $4,
                wikilinks = $5, frontmatter = $6
            WHERE id = $1
            RETURNING *
            """,
            existing["id"],
            title,
            folder,
            tags or [],
            wikilinks or [],
            frontmatter or {},
        )
        return dict(row)

    embedding = await _generate_embedding(title, content)

    row = await pool.fetchrow(
        """
        INSERT INTO re_kb.notes
            (title, file_path, content, content_hash, folder, tags, wikilinks,
             frontmatter, source, embedding)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'obsidian', $9::vector)
        ON CONFLICT (file_path) DO UPDATE SET
            title = EXCLUDED.title,
            content = EXCLUDED.content,
            content_hash = EXCLUDED.content_hash,
            folder = EXCLUDED.folder,
            tags = EXCLUDED.tags,
            wikilinks = EXCLUDED.wikilinks,
            frontmatter = EXCLUDED.frontmatter,
            embedding = EXCLUDED.embedding
        RETURNING *
        """,
        title,
        file_path,
        content,
        content_hash,
        folder,
        tags or [],
        wikilinks or [],
        frontmatter or {},
        str(embedding),
    )
    return dict(row)
