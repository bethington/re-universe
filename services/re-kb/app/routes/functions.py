"""Function CRUD routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from app.services import re_service

router = APIRouter(tags=["functions"])


# ---------------------------------------------------------------------------
# Request / Response models
# ---------------------------------------------------------------------------

class FunctionCreate(BaseModel):
    address: str
    binary_name: str
    version: str
    name: str
    prototype: str | None = None
    decompiled_code: str | None = None
    plate_comment: str | None = None
    game_system: str | None = None
    classification: str | None = None
    score: int | None = None
    ordinal: int | None = None
    calling_convention: str | None = None


class FunctionOut(BaseModel):
    id: int
    address: str
    binary_name: str
    version: str
    name: str
    prototype: str | None = None
    game_system: str | None = None
    classification: str | None = None
    score: int | None = None
    ordinal: int | None = None
    created_at: Any = None
    updated_at: Any = None

    model_config = {"from_attributes": True}


class FunctionDetail(FunctionOut):
    decompiled_code: str | None = None
    plate_comment: str | None = None
    calling_convention: str | None = None


class FunctionListResponse(BaseModel):
    items: list[FunctionOut]
    total: int
    offset: int
    limit: int


class BulkUpsertRequest(BaseModel):
    functions: list[FunctionCreate]


class BulkUpsertResponse(BaseModel):
    count: int


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@router.post("/", response_model=FunctionDetail, status_code=201)
async def create_function(body: FunctionCreate):
    row = await re_service.create_function(body.model_dump())
    return _strip_embedding(row)


@router.post("/bulk", response_model=BulkUpsertResponse)
async def bulk_upsert(body: BulkUpsertRequest):
    count = await re_service.bulk_upsert_functions(
        [f.model_dump() for f in body.functions]
    )
    return BulkUpsertResponse(count=count)


@router.get("/", response_model=FunctionListResponse)
async def list_functions(
    binary_name: str | None = None,
    version: str | None = None,
    game_system: str | None = None,
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
):
    items, total = await re_service.list_functions(
        binary_name=binary_name, version=version, game_system=game_system,
        offset=offset, limit=limit,
    )
    return FunctionListResponse(items=items, total=total, offset=offset, limit=limit)


@router.get("/{function_id}", response_model=FunctionDetail)
async def get_function(function_id: int):
    row = await re_service.get_function(function_id)
    if not row:
        raise HTTPException(404, f"Function {function_id} not found")
    return _strip_embedding(row)


def _strip_embedding(row: dict) -> dict:
    row.pop("embedding", None)
    row.pop("search_vector", None)
    return row
