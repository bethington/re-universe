"""FastAPI routes for the function-doc archive (Phase 1).

Endpoints:
  POST /v1/doc_archive/upsert       — write/merge a function-doc record
  POST /v1/doc_archive/match        — Q2 cascade lookup with Q5-D gate decision
  GET  /v1/doc_archive/{id}/full    — fetch full archived payload for apply
  GET  /v1/doc_archive/conflicts    — drain pending conflict queue (worker)
  POST /v1/doc_archive/conflicts/{id}/resolve — record AI judge decision
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from app.services import doc_archive_service

router = APIRouter(tags=["doc_archive"])


# ---------------------------------------------------------------------------
# Pydantic models for the rich payload
# ---------------------------------------------------------------------------


class LocalEntry(BaseModel):
    """A function-local variable entry (parameter or stack/register local)."""
    name: str
    data_type: str | None = None
    storage: str | None = None  # e.g. "Stack[0x4]:4" or "EBX:4"
    source_type: str | None = "USER_DEFINED"


class CommentEntry(BaseModel):
    """A comment anchored to an instruction or data item."""
    address_offset: int          # offset from function entry (or image base for data)
    type: str                    # 'EOL' | 'PRE' | 'POST' | 'REPEATABLE' | 'PLATE'
    text: str


class TypeDefinition(BaseModel):
    """A data type definition referenced by the function."""
    name: str
    kind: str                    # 'struct' | 'enum' | 'typedef' | 'union' | 'pointer'
    definition_json: dict[str, Any]
    category_path: str | None = None


class GlobalReference(BaseModel):
    """A global variable referenced by the function."""
    name: str
    address_offset: int          # offset from image base
    data_type: str | None = None
    plate_comment: str | None = None


class LabelReference(BaseModel):
    """A code label referenced by the function (jump targets, etc.)."""
    name: str
    address_offset: int
    namespace: str | None = None


class EquateReference(BaseModel):
    """An equate (named operand value)."""
    name: str
    value: int
    operand_index: int
    address_offset: int


class FunctionDocPayload(BaseModel):
    """Full doc payload — what fun-doc workers and merge tool both write."""

    # Identity
    binary_name: str
    version: str
    address: str

    # Provenance
    source_run_id: str | None = None
    source_tool: str = Field(
        default="manual",
        description="'fun_doc' | 'merge' | 'manual' | 'propagation'",
    )

    # Matching keys (Q2)
    opcode_hash: str | None = None
    bsim_signature: str | None = Field(
        default=None,
        description="LSH signature in lshvector text format (lshvector_out output)",
    )
    function_size_bytes: int | None = None
    instruction_count: int | None = None
    basic_block_count: int | None = None

    # Core docs
    name: str | None = None
    prototype: str | None = None
    decompiled_code: str | None = None
    plate_comment: str | None = None
    game_system: str | None = None
    classification: str | None = None
    score: int | None = None
    score_effective: int | None = None
    ordinal: int | None = None
    calling_convention: str | None = None

    # Function flags
    no_return: bool | None = None
    is_thunk: bool | None = None
    function_tags: list[str] | None = None
    source_archive: str | None = None

    # Rich payload (Q4)
    locals: list[LocalEntry] | None = None
    instruction_comments: list[CommentEntry] | None = None
    referenced_data_types: list[TypeDefinition] | None = None
    referenced_globals: list[GlobalReference] | None = None
    referenced_labels: list[LabelReference] | None = None
    equates_referenced: list[EquateReference] | None = None


class UpsertResponse(BaseModel):
    function_id: int
    created: bool
    field_actions: dict[str, str]
    conflicts_enqueued: int


class MatchQuery(BaseModel):
    binary_name: str
    version: str
    address: str
    opcode_hash: str | None = None
    bsim_signature: str | None = Field(
        default=None,
        description="LSH signature in lshvector text format (lshvector_out output)",
    )
    function_size_bytes: int | None = None
    instruction_count: int | None = None
    basic_block_count: int | None = None


class MatchResponse(BaseModel):
    function_id: int | None = None
    name: str | None = None
    score: int | None = None
    match_tier: str
    confidence: float
    gate_pass: bool
    gate_reason: str
    matched_binary: str | None = None
    matched_version: str | None = None
    matched_address: str | None = None


class ConflictResolution(BaseModel):
    chosen: str               # 'existing' | 'incoming' | 'merged'
    value: Any | None = None  # required when chosen == 'merged'
    rationale: str
    confidence: float = 0.8


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.post("/upsert", response_model=UpsertResponse)
async def upsert_doc(payload: FunctionDocPayload):
    """Write or merge a function-doc record.

    For new (binary, version, address) tuples, creates a fresh row.
    For existing tuples, runs heuristic field-level resolution. Conflicts
    that escalate to AI go onto re_kb.doc_conflict_queue with status='pending'.
    """
    body = payload.model_dump(exclude_none=True)
    # bsim_signature is already lshvector text format; service binds it
    # with ::lshvector cast. No transformation needed here.
    # Convert nested Pydantic models to plain dicts for JSONB storage
    for jsonb_field in (
        "locals", "instruction_comments", "referenced_data_types",
        "referenced_globals", "referenced_labels", "equates_referenced",
    ):
        if jsonb_field in body and body[jsonb_field] is not None:
            body[jsonb_field] = [
                e.model_dump() if hasattr(e, "model_dump") else e
                for e in body[jsonb_field]
            ]
    result = await doc_archive_service.upsert_doc(body)
    return UpsertResponse(**result)


@router.post("/match", response_model=MatchResponse)
async def match(query: MatchQuery):
    """Q2 cascade lookup. Returns best match with tier + confidence + Q5-D gate."""
    body = query.model_dump(exclude_none=True)
    # bsim_signature is lshvector text format; service handles the cast
    result = await doc_archive_service.match_function(body)
    return MatchResponse(**result)


@router.get("/{function_id}/full")
async def get_full(function_id: int):
    """Fetch the complete archived payload for an apply step."""
    doc = await doc_archive_service.get_doc_full(function_id)
    if not doc:
        raise HTTPException(404, f"Function {function_id} not found in archive")
    return doc


@router.get("/conflicts")
async def list_conflicts(limit: int = Query(50, ge=1, le=500)):
    """Drain pending conflict queue. Used by the AI judge worker."""
    items = await doc_archive_service.get_pending_conflicts(limit)
    return {"items": items, "count": len(items)}


@router.post("/conflicts/{conflict_id}/resolve")
async def resolve(conflict_id: int, decision: ConflictResolution):
    """Record an AI (or manual) judgment for a queued conflict."""
    applied = decision.value if decision.chosen == "merged" else None
    if decision.chosen == "incoming":
        # Caller must supply value (the "incoming" value the heuristic was
        # going to apply but escalated). For now we trust the caller passed
        # the right value in `value`; field-level history will catch errors.
        applied = decision.value
    await doc_archive_service.resolve_conflict(
        conflict_id, decision.model_dump(), applied_value=applied,
    )
    return {"status": "resolved", "conflict_id": conflict_id}
