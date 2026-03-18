"""Note CRUD routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from app.services import note_service

router = APIRouter(tags=["notes"])


# ---------------------------------------------------------------------------
# Request / Response models
# ---------------------------------------------------------------------------

class NoteCreate(BaseModel):
    title: str
    content: str
    file_path: str | None = None
    folder: str | None = None
    tags: list[str] = Field(default_factory=list)
    wikilinks: list[str] = Field(default_factory=list)
    frontmatter: dict[str, Any] = Field(default_factory=dict)
    source: str = "api"


class NoteUpdate(BaseModel):
    title: str | None = None
    content: str | None = None
    folder: str | None = None
    tags: list[str] | None = None
    wikilinks: list[str] | None = None
    frontmatter: dict[str, Any] | None = None
    source: str | None = None


class NoteOut(BaseModel):
    id: int
    title: str
    file_path: str | None = None
    folder: str | None = None
    tags: list[str] = Field(default_factory=list)
    source: str | None = None
    created_at: Any = None
    updated_at: Any = None

    model_config = {"from_attributes": True}


class NoteDetail(NoteOut):
    content: str = ""
    content_hash: str = ""
    wikilinks: list[str] = Field(default_factory=list)
    frontmatter: dict[str, Any] = Field(default_factory=dict)


class NoteListResponse(BaseModel):
    items: list[NoteOut]
    total: int
    offset: int
    limit: int


class FolderCount(BaseModel):
    folder: str | None
    count: int


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@router.post("/", response_model=NoteDetail, status_code=201)
async def create_note(body: NoteCreate):
    row = await note_service.create_note(body.model_dump())
    return _strip_embedding(row)


@router.get("/", response_model=NoteListResponse)
async def list_notes(
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    folder: str | None = None,
    source: str | None = None,
    tags: str | None = Query(None, description="Comma-separated tags"),
):
    tag_list = [t.strip() for t in tags.split(",")] if tags else None
    items, total = await note_service.list_notes(
        offset=offset, limit=limit, folder=folder, source=source, tags=tag_list,
    )
    return NoteListResponse(items=items, total=total, offset=offset, limit=limit)


@router.get("/folders", response_model=list[FolderCount])
async def list_folders():
    from app.database import get_pool
    pool = get_pool()
    rows = await pool.fetch(
        """
        SELECT folder, COUNT(*) AS count
        FROM re_kb.notes
        GROUP BY folder
        ORDER BY count DESC
        """
    )
    return [{"folder": r["folder"], "count": r["count"]} for r in rows]


@router.get("/{note_id}", response_model=NoteDetail)
async def get_note(note_id: int):
    row = await note_service.get_note(note_id)
    if not row:
        raise HTTPException(404, f"Note {note_id} not found")
    return _strip_embedding(row)


@router.put("/{note_id}", response_model=NoteDetail)
async def update_note(note_id: int, body: NoteUpdate):
    data = {k: v for k, v in body.model_dump().items() if v is not None}
    row = await note_service.update_note(note_id, data)
    if not row:
        raise HTTPException(404, f"Note {note_id} not found")
    return _strip_embedding(row)


@router.delete("/{note_id}", status_code=204)
async def delete_note(note_id: int):
    deleted = await note_service.delete_note(note_id)
    if not deleted:
        raise HTTPException(404, f"Note {note_id} not found")


def _strip_embedding(row: dict) -> dict:
    """Remove the embedding vector from response (too large for JSON)."""
    row.pop("embedding", None)
    row.pop("search_vector", None)
    return row
