"""Pydantic models for knowledge-base notes."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class NoteCreate(BaseModel):
    title: str
    content: str
    folder: str | None = None
    tags: list[str] | None = None
    frontmatter: dict | None = None
    source: str | None = None  # e.g. "vault-sync", "api", "ghidra"


class NoteUpdate(BaseModel):
    title: str | None = None
    content: str | None = None
    folder: str | None = None
    tags: list[str] | None = None
    frontmatter: dict | None = None


class NoteResponse(BaseModel):
    id: int
    title: str
    file_path: str | None = None
    content: str | None = None  # excluded from list responses
    folder: str | None = None
    tags: list[str] = Field(default_factory=list)
    wikilinks: list[str] = Field(default_factory=list)
    frontmatter: dict | None = None
    source: str | None = None
    created_at: datetime
    updated_at: datetime


class NoteListResponse(BaseModel):
    notes: list[NoteResponse]
    total: int
    offset: int
    limit: int
