"""Pydantic models for reverse-engineering data (structs, functions, xrefs, data tables)."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel


# ---------- Structs ----------

class StructFieldCreate(BaseModel):
    offset_bytes: int
    name: str
    data_type: str
    size_bytes: int | None = None
    notes: str | None = None


class StructFieldResponse(BaseModel):
    id: int
    struct_id: int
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
    fields: list[StructFieldCreate] | None = None


class StructResponse(BaseModel):
    id: int
    name: str
    binary_name: str | None = None
    version: str | None = None
    size_bytes: int | None = None
    source_file: str | None = None
    notes: str | None = None
    fields: list[StructFieldResponse] = []
    created_at: datetime
    updated_at: datetime


# ---------- Functions ----------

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


class FunctionResponse(BaseModel):
    id: int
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
    created_at: datetime
    updated_at: datetime


# ---------- Cross-references ----------

class XrefCreate(BaseModel):
    from_address: str
    to_address: str
    binary_name: str
    version: str
    xref_type: str  # e.g. "CALL", "DATA", "JUMP"


class XrefResponse(BaseModel):
    id: int
    from_address: str
    to_address: str
    binary_name: str
    version: str
    xref_type: str
    created_at: datetime


# ---------- Data tables ----------

class DataTableCreate(BaseModel):
    name: str
    base_address: str | None = None
    binary_name: str | None = None
    version: str | None = None
    stride: int | None = None
    record_count: int | None = None
    count_address: str | None = None
    notes: str | None = None


class DataTableResponse(BaseModel):
    id: int
    name: str
    base_address: str | None = None
    binary_name: str | None = None
    version: str | None = None
    stride: int | None = None
    record_count: int | None = None
    count_address: str | None = None
    notes: str | None = None
    created_at: datetime
    updated_at: datetime
