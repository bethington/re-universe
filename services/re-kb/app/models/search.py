"""Pydantic models for hybrid search (FTS + semantic)."""

from __future__ import annotations

from pydantic import BaseModel, Field


class SearchQuery(BaseModel):
    query: str
    limit: int = Field(default=10, ge=1, le=100)
    offset: int = Field(default=0, ge=0)
    types: list[str] | None = None  # ["notes", "functions", "structs", "data_tables"]
    folder: str | None = None
    binary: str | None = None
    version: str | None = None
    tags: list[str] | None = None


class SearchResult(BaseModel):
    id: int
    type: str  # "note", "function", "struct", "data_table"
    title: str
    snippet: str | None = None
    score: float
    metadata: dict = Field(default_factory=dict)


class SearchResponse(BaseModel):
    query: str
    results: list[SearchResult]
    total: int
    timing_ms: float
