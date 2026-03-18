"""Struct CRUD routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from app.services import re_service

router = APIRouter(tags=["structs"])


# ---------------------------------------------------------------------------
# Request / Response models
# ---------------------------------------------------------------------------

class StructFieldIn(BaseModel):
    offset_bytes: int
    name: str
    data_type: str
    size_bytes: int | None = None
    notes: str | None = None


class StructCreate(BaseModel):
    name: str
    binary_name: str | None = None
    version: str | None = None
    size_bytes: int | None = None
    source_file: str | None = None
    notes: str | None = None
    fields: list[StructFieldIn] = Field(default_factory=list)


class StructFieldOut(BaseModel):
    id: int
    struct_id: int
    offset_bytes: int
    name: str
    data_type: str
    size_bytes: int | None = None
    notes: str | None = None

    model_config = {"from_attributes": True}


class StructOut(BaseModel):
    id: int
    name: str
    binary_name: str | None = None
    version: str | None = None
    size_bytes: int | None = None
    source_file: str | None = None
    created_at: Any = None
    updated_at: Any = None

    model_config = {"from_attributes": True}


class StructDetail(StructOut):
    notes: str | None = None
    fields: list[StructFieldOut] = Field(default_factory=list)


class StructListResponse(BaseModel):
    items: list[StructOut]
    total: int
    offset: int
    limit: int


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@router.post("/", response_model=StructDetail, status_code=201)
async def create_struct(body: StructCreate):
    data = body.model_dump()
    data["fields"] = [f.model_dump() for f in body.fields]
    row = await re_service.create_struct(data)
    return _strip_embedding(row)


@router.get("/", response_model=StructListResponse)
async def list_structs(
    name: str | None = None,
    binary_name: str | None = None,
    version: str | None = None,
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
):
    items, total = await re_service.list_structs(
        name=name, binary_name=binary_name, version=version, offset=offset, limit=limit,
    )
    return StructListResponse(items=items, total=total, offset=offset, limit=limit)


@router.get("/{struct_id}", response_model=StructDetail)
async def get_struct(struct_id: int):
    row = await re_service.get_struct(struct_id)
    if not row:
        raise HTTPException(404, f"Struct {struct_id} not found")
    return _strip_embedding(row)


@router.delete("/{struct_id}", status_code=204)
async def delete_struct(struct_id: int):
    deleted = await re_service.delete_struct(struct_id)
    if not deleted:
        raise HTTPException(404, f"Struct {struct_id} not found")


@router.post("/{struct_id}/fields", response_model=StructFieldOut, status_code=201)
async def add_field(struct_id: int, body: StructFieldIn):
    # Verify struct exists
    existing = await re_service.get_struct(struct_id)
    if not existing:
        raise HTTPException(404, f"Struct {struct_id} not found")
    row = await re_service.add_struct_field(struct_id, body.model_dump())
    return row


def _strip_embedding(row: dict) -> dict:
    row.pop("embedding", None)
    row.pop("search_vector", None)
    return row
