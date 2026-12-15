"""Cross-version function-doc archive service.

Implements the write/read path for the function documentation archive:

  - upsert_doc:    write a doc record. For each field, runs heuristic
                   resolution; on heuristic escalation, enqueues into
                   doc_conflict_queue for AI judgment.
  - match_function: Q2 cascade lookup (opcode hash → BSim → fuzzy).
                   Returns the best match plus tier + confidence + gate decision.
  - get_doc_full:  retrieve the full payload for an archived function (used
                   by the apply step in fun-doc workers and the merge tool).
  - enqueue_conflict / get_pending_conflicts: queue plumbing for the AI worker.

All functions are async asyncpg-style following re_service.py conventions.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from app.database import get_pool
from app.embeddings import embedding_service
from app.services import doc_heuristics

logger = logging.getLogger(__name__)


# Fields that flow through field-level merge resolution. Order matters only
# insofar as we may stop early if (binary, version, address) collision is detected.
RESOLVABLE_FIELDS = (
    "name", "prototype", "plate_comment", "calling_convention",
    "no_return", "is_thunk", "function_tags",
    "locals", "instruction_comments",
    "referenced_data_types", "referenced_globals", "referenced_labels",
    "equates_referenced",
    "score", "score_effective",
)

# Q5-D auto-apply gate constants
GATE_HASH_EXACT_PASS = "hash_exact"
GATE_BSIM_HIGH_SCORE_HIGH_PASS = "bsim_high_score_high"
GATE_FAIL_BSIM_LOW = "bsim_low"
GATE_FAIL_SCORE_LOW = "score_low"
GATE_FAIL_NO_MATCH = "no_match"
GATE_BSIM_THRESHOLD = 0.9
GATE_SCORE_THRESHOLD = 80


# ---------------------------------------------------------------------------
# upsert_doc — main write path
# ---------------------------------------------------------------------------


async def upsert_doc(payload: dict[str, Any]) -> dict:
    """Idempotent upsert of a function-documentation record.

    Identity: (binary_name, version, address). If existing record found,
    runs field-level heuristic resolution on each field in RESOLVABLE_FIELDS.
    Records per-field provenance for every decision. Escalations enqueue
    a conflict-queue entry and the field stays unchanged for now.

    Returns: dict with the resulting function_id, per-field action summary,
    and conflict count.
    """
    binary_name = payload["binary_name"]
    version = payload["version"]
    address = payload["address"]

    pool = get_pool()
    async with pool.acquire() as conn:
        async with conn.transaction():
            existing = await conn.fetchrow(
                "SELECT * FROM re_kb.functions "
                "WHERE binary_name = $1 AND version = $2 AND address = $3",
                binary_name, version, address,
            )

            if existing is None:
                fn_id = await _insert_new(conn, payload)
                return {
                    "function_id": fn_id,
                    "created": True,
                    "field_actions": {f: "first_write" for f in payload
                                      if f in RESOLVABLE_FIELDS},
                    "conflicts_enqueued": 0,
                }

            fn_id = existing["id"]
            existing_d = dict(existing)
            field_actions: dict[str, str] = {}
            conflict_count = 0
            updates: dict[str, Any] = {}

            source_meta = {
                "source_binary":   payload.get("binary_name"),
                "source_version":  payload.get("version"),
                "source_address":  payload.get("address"),
                "source_score":    payload.get("score"),
                "source_run_id":   payload.get("source_run_id"),
                "source_tool":     payload.get("source_tool"),
            }

            for field in RESOLVABLE_FIELDS:
                if field not in payload:
                    continue
                incoming = payload[field]
                existing_val = existing_d.get(field)
                # JSONB fields come back from asyncpg as Python primitives;
                # if asyncpg gave us a JSON string for some reason, decode.
                if isinstance(existing_val, str) and field in (
                    "locals", "instruction_comments", "referenced_data_types",
                    "referenced_globals", "referenced_labels", "equates_referenced"
                ):
                    try:
                        existing_val = json.loads(existing_val)
                    except (json.JSONDecodeError, TypeError):
                        pass

                decision = doc_heuristics.resolve_field(field, existing_val, incoming)

                if decision.decision == "keep_existing":
                    field_actions[field] = f"keep_existing ({decision.rule})"
                    # Provenance: only record if this was a first-time decision;
                    # otherwise leave the existing provenance row alone.
                    continue

                if decision.decision == "use_incoming":
                    updates[field] = incoming
                    field_actions[field] = f"use_incoming ({decision.rule})"
                    await _record_provenance(
                        conn, fn_id, field,
                        decision_method=f"heuristic_{decision.rule}",
                        decision_reason=decision.reason,
                        confidence=1.0,
                        **source_meta,
                    )
                elif decision.decision == "merged":
                    updates[field] = decision.value
                    field_actions[field] = f"merged ({decision.rule})"
                    await _record_provenance(
                        conn, fn_id, field,
                        decision_method=f"heuristic_{decision.rule}",
                        decision_reason=decision.reason,
                        confidence=0.9,
                        **source_meta,
                    )
                elif decision.decision == "escalate":
                    await _enqueue_conflict(
                        conn, fn_id, field,
                        existing_value={"value": existing_val,
                                        **{k: existing_d.get(k) for k in
                                           ("source_run_id", "source_tool", "score")}},
                        incoming_value={"value": incoming, **source_meta},
                    )
                    field_actions[field] = f"escalated ({decision.rule})"
                    conflict_count += 1

            if updates:
                await _apply_updates(conn, fn_id, updates)

            return {
                "function_id": fn_id,
                "created": False,
                "field_actions": field_actions,
                "conflicts_enqueued": conflict_count,
            }


# ---------------------------------------------------------------------------
# match_function — Q2 cascade lookup
# ---------------------------------------------------------------------------


async def match_function(
    query: dict[str, Any],
) -> dict | None:
    """Look up the best archive match for a function being analyzed.

    query: {opcode_hash, bsim_signature?, binary_name, version, address,
            function_size_bytes?, instruction_count?, basic_block_count?,
            exclude_self?: bool}

    Returns: {function_id, match_tier, confidence, score, gate_pass,
              gate_reason, doc_summary} or None if no match found.

    Cascade:
      Tier 1: opcode_hash exact (confidence 1.0)
      Tier 2: BSim signature ≥0.85 (confidence = bsim score)
      Tier 3: Fuzzy (size + instruction count + basic_block count proximity,
              capped at 0.7 confidence — never auto-applies)
    """
    pool = get_pool()

    # Tier 1: hash exact
    hash_match = None
    if query.get("opcode_hash"):
        rows = await pool.fetch(
            """
            SELECT id, name, score, score_effective, binary_name, version, address
            FROM re_kb.functions
            WHERE opcode_hash = $1
              AND NOT (binary_name = $2 AND version = $3 AND address = $4)
            ORDER BY score_effective DESC NULLS LAST, score DESC NULLS LAST
            LIMIT 1
            """,
            query["opcode_hash"],
            query.get("binary_name", ""),
            query.get("version", ""),
            query.get("address", ""),
        )
        if rows:
            hash_match = dict(rows[0])
            return _format_match(hash_match, "hash", 1.0, query)

    # Tier 2: BSim LSH similarity via the lshvector extension.
    # Two-step: GIN-accelerated overlap candidate filter, then exact
    # lshvector_compare(a, b).sim scoring with a 0.85 minimum threshold.
    # The candidate count is capped via LIMIT to bound query cost on archives
    # with millions of vectors; real-world similarity matches concentrate at
    # the top, so 200 is generous. Skipping if signature missing.
    if query.get("bsim_signature"):
        # asyncpg cannot bind LSHVECTOR directly — pass as text literal cast.
        # Callers must send the lshvector text form (lshvector_out output).
        sig_text = query["bsim_signature"]
        rows = await pool.fetch(
            """
            WITH candidates AS (
                SELECT id, name, score, score_effective,
                       binary_name, version, address,
                       bsim_signature
                FROM re_kb.functions
                WHERE bsim_signature IS NOT NULL
                  AND bsim_signature % $1::lshvector
                  AND NOT (binary_name = $2 AND version = $3 AND address = $4)
                LIMIT 200
            )
            SELECT id, name, score, score_effective,
                   binary_name, version, address,
                   (lshvector_compare(bsim_signature, $1::lshvector)).sim AS sim,
                   (lshvector_compare(bsim_signature, $1::lshvector)).sig AS sig
            FROM candidates
            WHERE (lshvector_compare(bsim_signature, $1::lshvector)).sim >= 0.85
            ORDER BY sim DESC,
                     score_effective DESC NULLS LAST,
                     score DESC NULLS LAST
            LIMIT 1
            """,
            sig_text,
            query.get("binary_name", ""),
            query.get("version", ""),
            query.get("address", ""),
        )
        if rows:
            best = dict(rows[0])
            return _format_match(best, "bsim", float(best["sim"]), query)

    # Tier 3: fuzzy shape
    if query.get("function_size_bytes") and query.get("instruction_count"):
        rows = await pool.fetch(
            """
            SELECT id, name, score, score_effective, binary_name, version, address,
                   function_size_bytes, instruction_count, basic_block_count
            FROM re_kb.functions
            WHERE function_size_bytes BETWEEN $1 AND $2
              AND instruction_count BETWEEN $3 AND $4
              AND NOT (binary_name = $5 AND version = $6 AND address = $7)
            ORDER BY score_effective DESC NULLS LAST, score DESC NULLS LAST
            LIMIT 10
            """,
            int(query["function_size_bytes"] * 0.9),
            int(query["function_size_bytes"] * 1.1),
            max(1, int(query["instruction_count"] * 0.9)),
            int(query["instruction_count"] * 1.1),
            query.get("binary_name", ""),
            query.get("version", ""),
            query.get("address", ""),
        )
        if rows:
            best = dict(rows[0])
            # Rough confidence: how close on shape
            sz_ratio = min(best["function_size_bytes"], query["function_size_bytes"]) \
                / max(best["function_size_bytes"], query["function_size_bytes"])
            ic_ratio = min(best["instruction_count"], query["instruction_count"]) \
                / max(best["instruction_count"], query["instruction_count"])
            confidence = min(0.7, (sz_ratio + ic_ratio) / 2)
            return _format_match(best, "fuzzy", confidence, query)

    return _format_match(None, "none", 0.0, query)


def _format_match(
    row: dict | None, tier: str, confidence: float, query: dict
) -> dict:
    """Apply the Q5-D gate and assemble the response."""
    if row is None:
        return {
            "match_tier": "none",
            "confidence": 0.0,
            "gate_pass": False,
            "gate_reason": GATE_FAIL_NO_MATCH,
            "function_id": None,
        }
    score = row.get("score_effective") or row.get("score") or 0
    if tier == "hash":
        gate_pass = True
        gate_reason = GATE_HASH_EXACT_PASS
    elif tier == "bsim" and confidence >= GATE_BSIM_THRESHOLD and score >= GATE_SCORE_THRESHOLD:
        gate_pass = True
        gate_reason = GATE_BSIM_HIGH_SCORE_HIGH_PASS
    elif tier == "bsim":
        gate_pass = False
        gate_reason = (GATE_FAIL_BSIM_LOW if confidence < GATE_BSIM_THRESHOLD
                       else GATE_FAIL_SCORE_LOW)
    else:  # fuzzy never auto-applies
        gate_pass = False
        gate_reason = GATE_FAIL_BSIM_LOW
    return {
        "function_id": row["id"],
        "name": row["name"],
        "score": score,
        "match_tier": tier,
        "confidence": confidence,
        "gate_pass": gate_pass,
        "gate_reason": gate_reason,
        "matched_binary": row.get("binary_name"),
        "matched_version": row.get("version"),
        "matched_address": row.get("address"),
    }


# ---------------------------------------------------------------------------
# get_doc_full — read the full payload for apply
# ---------------------------------------------------------------------------


async def get_doc_full(function_id: int) -> dict | None:
    """Return the full archived payload for a function. Used by the apply
    step in fun-doc workers and merge tool: the consumer takes this dict
    and runs apply_function_documentation against the live Ghidra binary."""
    pool = get_pool()
    row = await pool.fetchrow(
        "SELECT * FROM re_kb.functions WHERE id = $1", function_id
    )
    if not row:
        return None
    d = dict(row)
    d.pop("embedding", None)
    d.pop("search_vector", None)
    d.pop("bsim_signature", None)  # large bytes, not useful in JSON response
    return d


# ---------------------------------------------------------------------------
# Conflict queue
# ---------------------------------------------------------------------------


async def get_pending_conflicts(limit: int = 50) -> list[dict]:
    """Return up to N pending conflicts for the AI worker to drain."""
    pool = get_pool()
    rows = await pool.fetch(
        """
        SELECT q.*,
               f.binary_name, f.version, f.address, f.name AS function_name
        FROM re_kb.doc_conflict_queue q
        JOIN re_kb.functions f ON f.id = q.function_id
        WHERE q.status = 'pending'
        ORDER BY q.enqueued_at
        LIMIT $1
        """,
        limit,
    )
    return [dict(r) for r in rows]


async def resolve_conflict(
    conflict_id: int, decision: dict, applied_value: Any | None = None,
) -> None:
    """Mark a conflict as resolved with the AI's decision and apply the value."""
    pool = get_pool()
    async with pool.acquire() as conn:
        async with conn.transaction():
            row = await conn.fetchrow(
                "SELECT function_id, field_name FROM re_kb.doc_conflict_queue "
                "WHERE id = $1", conflict_id
            )
            if not row:
                raise ValueError(f"Conflict {conflict_id} not found")
            fn_id = row["function_id"]
            field = row["field_name"]
            if applied_value is not None:
                await _apply_updates(conn, fn_id, {field: applied_value})
                await _record_provenance(
                    conn, fn_id, field,
                    decision_method="ai_judge",
                    decision_reason=decision.get("rationale", ""),
                    confidence=decision.get("confidence", 0.8),
                    source_tool="ai_judge",
                )
            await conn.execute(
                """
                UPDATE re_kb.doc_conflict_queue
                SET status = 'resolved', decision = $1::jsonb, resolved_at = NOW()
                WHERE id = $2
                """,
                json.dumps(decision), conflict_id,
            )


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


async def _insert_new(conn, payload: dict) -> int:
    """Insert a fresh row with all fields from payload."""
    # Build column/value lists from payload, intersecting with known columns.
    base_cols = (
        "address", "binary_name", "version", "name", "prototype",
        "decompiled_code", "plate_comment", "game_system", "classification",
        "score", "ordinal", "calling_convention",
        # New columns from migration 003
        "opcode_hash", "bsim_signature", "function_size_bytes",
        "instruction_count", "basic_block_count",
        "no_return", "is_thunk", "function_tags", "source_archive",
        "score_effective", "last_match_tier", "last_match_score",
        "source_run_id", "source_tool",
    )
    jsonb_cols = (
        "locals", "instruction_comments", "referenced_data_types",
        "referenced_globals", "referenced_labels", "equates_referenced",
    )

    values_sql = []
    args = []
    placeholder_idx = 1
    cols_used: list[str] = []
    for c in base_cols:
        if c in payload:
            # bsim_signature requires explicit ::lshvector cast since asyncpg
            # has no native binding for the custom type and the text form is
            # what we receive from callers (Ghidra-produced lshvector_out text).
            cast = "::lshvector" if c == "bsim_signature" else ""
            values_sql.append(f"${placeholder_idx}{cast}")
            args.append(payload[c])
            placeholder_idx += 1
            cols_used.append(c)

    for c in jsonb_cols:
        if c in payload:
            values_sql.append(f"${placeholder_idx}::jsonb")
            args.append(json.dumps(payload[c]))
            placeholder_idx += 1
            cols_used.append(c)

    # Embedding (best-effort — re-use the search-text style of re_service)
    embed_text = (
        f"{payload.get('name', '')} {payload.get('prototype', '')} "
        f"{payload.get('plate_comment', '')} {payload.get('game_system', '')}"
    )
    embedding = await embedding_service.generate(embed_text)
    cols_used.append("embedding")
    values_sql.append(f"${placeholder_idx}::vector")
    args.append(str(embedding))

    sql = (
        f"INSERT INTO re_kb.functions ({', '.join(cols_used)}) "
        f"VALUES ({', '.join(values_sql)}) RETURNING id"
    )
    row = await conn.fetchrow(sql, *args)
    fn_id = row["id"]

    # Initial provenance: every populated field gets 'first_write'
    for c in cols_used:
        if c in ("embedding",):
            continue
        if c not in RESOLVABLE_FIELDS and c not in (
            "decompiled_code", "game_system", "classification", "ordinal",
            "opcode_hash", "function_size_bytes", "instruction_count",
            "basic_block_count", "calling_convention", "source_archive",
        ):
            continue
        await _record_provenance(
            conn, fn_id, c,
            decision_method="first_write",
            decision_reason="row created",
            confidence=1.0,
            source_binary=payload.get("binary_name"),
            source_version=payload.get("version"),
            source_address=payload.get("address"),
            source_score=payload.get("score"),
            source_run_id=payload.get("source_run_id"),
            source_tool=payload.get("source_tool"),
        )
    return fn_id


async def _apply_updates(conn, fn_id: int, updates: dict[str, Any]) -> None:
    """Apply field updates to an existing row."""
    if not updates:
        return
    set_parts = []
    args: list[Any] = []
    idx = 1
    jsonb_set = (
        "locals", "instruction_comments", "referenced_data_types",
        "referenced_globals", "referenced_labels", "equates_referenced",
    )
    for col, val in updates.items():
        if col in jsonb_set:
            set_parts.append(f"{col} = ${idx}::jsonb")
            args.append(json.dumps(val))
        elif col == "bsim_signature":
            set_parts.append(f"{col} = ${idx}::lshvector")
            args.append(val)
        else:
            set_parts.append(f"{col} = ${idx}")
            args.append(val)
        idx += 1
    args.append(fn_id)
    sql = (
        f"UPDATE re_kb.functions SET {', '.join(set_parts)}, updated_at = NOW() "
        f"WHERE id = ${idx}"
    )
    await conn.execute(sql, *args)


async def _record_provenance(
    conn, fn_id: int, field_name: str,
    *,
    decision_method: str,
    decision_reason: str,
    confidence: float = 1.0,
    source_binary: str | None = None,
    source_version: str | None = None,
    source_address: str | None = None,
    source_score: int | None = None,
    source_run_id: str | None = None,
    source_tool: str | None = None,
) -> None:
    """Insert or update a doc_field_provenance row."""
    await conn.execute(
        """
        INSERT INTO re_kb.doc_field_provenance
            (function_id, field_name, source_binary, source_version,
             source_address, source_score, source_run_id, source_tool,
             decision_method, decision_reason, confidence)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        ON CONFLICT (function_id, field_name) DO UPDATE SET
            source_binary    = EXCLUDED.source_binary,
            source_version   = EXCLUDED.source_version,
            source_address   = EXCLUDED.source_address,
            source_score     = EXCLUDED.source_score,
            source_run_id    = EXCLUDED.source_run_id,
            source_tool      = EXCLUDED.source_tool,
            decision_method  = EXCLUDED.decision_method,
            decision_reason  = EXCLUDED.decision_reason,
            confidence       = EXCLUDED.confidence,
            set_at           = NOW()
        """,
        fn_id, field_name, source_binary, source_version, source_address,
        source_score, source_run_id, source_tool,
        decision_method, decision_reason, confidence,
    )


async def _enqueue_conflict(
    conn, fn_id: int, field_name: str,
    *,
    existing_value: dict, incoming_value: dict,
    function_context: dict | None = None,
) -> int:
    """Push a conflict onto the queue. Returns conflict id."""
    row = await conn.fetchrow(
        """
        INSERT INTO re_kb.doc_conflict_queue
            (function_id, field_name, existing_value, incoming_value,
             function_context, status)
        VALUES ($1, $2, $3::jsonb, $4::jsonb, $5::jsonb, 'pending')
        RETURNING id
        """,
        fn_id, field_name,
        json.dumps(existing_value), json.dumps(incoming_value),
        json.dumps(function_context or {}),
    )
    return row["id"]
