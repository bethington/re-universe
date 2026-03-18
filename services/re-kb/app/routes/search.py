"""Hybrid search routes."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from fastapi import APIRouter, Query as QueryParam
from pydantic import BaseModel, Field

from app.services.search_service import SearchQuery, search

router = APIRouter(tags=["search"])


# ---------------------------------------------------------------------------
# Response models
# ---------------------------------------------------------------------------

class SearchResultOut(BaseModel):
    id: int
    type: str
    title: str
    snippet: str
    score: float
    metadata: dict[str, Any] = Field(default_factory=dict)


class SearchResponseOut(BaseModel):
    results: list[SearchResultOut]
    total: int
    query: str
    elapsed_ms: float


class SearchBody(BaseModel):
    """JSON body for complex search queries."""
    query: str
    limit: int = 20
    offset: int = 0
    alpha: float | None = None
    folder: str | None = None
    binary_name: str | None = None
    version: str | None = None
    tags: list[str] | None = None
    types: list[str] | None = None


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@router.get("/", response_model=SearchResponseOut)
async def search_get(
    query: str = QueryParam(..., min_length=1),
    limit: int = QueryParam(20, ge=1, le=100),
    offset: int = QueryParam(0, ge=0),
    alpha: float | None = None,
    folder: str | None = None,
    binary_name: str | None = None,
    version: str | None = None,
    tags: str | None = QueryParam(None, description="Comma-separated tags"),
    types: str | None = QueryParam(None, description="Comma-separated types"),
):
    sq = SearchQuery(
        query=query,
        limit=limit,
        offset=offset,
        alpha=alpha,
        folder=folder,
        binary_name=binary_name,
        version=version,
        tags=[t.strip() for t in tags.split(",")] if tags else None,
        types=[t.strip() for t in types.split(",")] if types else None,
    )
    resp = await search(sq)
    return _to_response(resp)


@router.post("/", response_model=SearchResponseOut)
async def search_post(body: SearchBody):
    sq = SearchQuery(
        query=body.query,
        limit=body.limit,
        offset=body.offset,
        alpha=body.alpha,
        folder=body.folder,
        binary_name=body.binary_name,
        version=body.version,
        tags=body.tags,
        types=body.types,
    )
    resp = await search(sq)
    return _to_response(resp)


def _to_response(resp) -> dict:
    return {
        "results": [asdict(r) for r in resp.results],
        "total": resp.total,
        "query": resp.query,
        "elapsed_ms": resp.elapsed_ms,
    }
