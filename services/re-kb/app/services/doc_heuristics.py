"""Pure-function heuristic resolvers for the Q6-E C-layer.

When two records have different values for the same field, these heuristics
pick a winner (or merge) without invoking the AI judge. They handle the
~80% of cases where one value is clearly more complete or one is empty.

Each resolver returns a HeuristicDecision describing what to do and why.
The doc_archive_service composes these into the upsert flow:
  - if `decision == 'keep_existing'` or `'use_incoming'`: apply directly,
    record method='heuristic_<rule_name>' in doc_field_provenance
  - if `decision == 'merged'`: write the merged value, record provenance
  - if `decision == 'escalate'`: enqueue into doc_conflict_queue for AI

Pure functions only. No DB access, no external calls. Easy to unit test.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


# ---------------------------------------------------------------------------
# Public types
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HeuristicDecision:
    """Outcome of a heuristic resolution attempt.

    decision: one of 'keep_existing', 'use_incoming', 'merged', 'escalate'
    value:    when 'merged', the new merged value; otherwise unused
    rule:     short identifier used for provenance ('longer_plate',
              'union_locals', 'tied_for_ai', etc.)
    reason:   human-readable rationale stored in provenance.decision_reason
    """

    decision: str  # 'keep_existing' | 'use_incoming' | 'merged' | 'escalate'
    rule: str
    reason: str
    value: Any = None


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------


_DEFAULT_NAME_RE = re.compile(
    r"^(FUN|LAB|DAT|UNK|SUB|EXT|OFF|switchD|local|var|param|piVar|piParam|"
    r"pcVar|pcParam|iVar|iParam|uVar|uParam|psVar|pbVar|pwVar|in_)"
    r"_?[0-9a-fA-F]*$"
)


def is_default_name(name: str | None) -> bool:
    """True for Ghidra auto-generated names like FUN_xxxxxxxx, iVar1, etc."""
    if not name:
        return True
    return bool(_DEFAULT_NAME_RE.match(name))


def _is_empty(value: Any) -> bool:
    """Treat None / '' / [] / {} / 'undefined' / default-named as empty."""
    if value is None:
        return True
    if isinstance(value, str):
        if value.strip() == "":
            return True
        if value.strip().lower() in {"undefined", "undefined4", "undefined2", "undefined1"}:
            return True
    if isinstance(value, (list, dict)) and len(value) == 0:
        return True
    return False


def _verb_prefix_score(name: str) -> int:
    """Higher is better. Encourages verb-prefixed function names per
    NamingConventions guidance in the ghidra-mcp project."""
    if not name:
        return 0
    score = 0
    # Module prefix like NET_, BNCLIENT_ adds clarity
    if "_" in name and name.split("_", 1)[0].isupper():
        score += 2
    # Verb prefix detection: a CamelCase token starting with a known verb stem
    verbs = (
        "Get", "Set", "Find", "Check", "Test", "Is", "Has", "Can", "Init",
        "Create", "Delete", "Update", "Apply", "Handle", "Process",
        "Read", "Write", "Load", "Save", "Open", "Close", "Send", "Receive",
        "Build", "Calculate", "Compute", "Parse", "Format", "Convert",
        "Add", "Remove", "Free", "Allocate", "Reset", "Clear",
    )
    # Strip module prefix to inspect the verb portion
    verb_target = name.split("_", 1)[1] if "_" in name and name.split("_", 1)[0].isupper() else name
    if any(verb_target.startswith(v) for v in verbs):
        score += 3
    # Length signals (longer descriptive names within reason)
    if len(name) >= 8:
        score += 1
    if len(name) >= 16:
        score += 1
    return score


# ---------------------------------------------------------------------------
# Per-field heuristics
# ---------------------------------------------------------------------------


def resolve_simple_overwrite_empty(
    field_name: str, existing: Any, incoming: Any
) -> HeuristicDecision | None:
    """Universal first-pass: if either side is empty, the other wins
    automatically. Returns None if both have content (caller falls through
    to field-specific heuristic)."""
    e_empty = _is_empty(existing)
    i_empty = _is_empty(incoming)
    if e_empty and i_empty:
        return HeuristicDecision(
            "keep_existing", "both_empty", f"{field_name}: both sides empty"
        )
    if e_empty and not i_empty:
        return HeuristicDecision(
            "use_incoming", "fill_empty",
            f"{field_name}: existing was empty, taking incoming"
        )
    if i_empty and not e_empty:
        return HeuristicDecision(
            "keep_existing", "preserve_existing_over_empty",
            f"{field_name}: incoming was empty, keeping existing"
        )
    if existing == incoming:
        return HeuristicDecision(
            "keep_existing", "identical", f"{field_name}: values identical"
        )
    return None


def resolve_function_name(existing: str, incoming: str) -> HeuristicDecision:
    """Function-name resolver. Default-named loses to user-named.
    Both user-named: pick the one with higher verb-prefix score."""
    e_def = is_default_name(existing)
    i_def = is_default_name(incoming)
    if e_def and not i_def:
        return HeuristicDecision(
            "use_incoming", "incoming_user_named",
            f"existing '{existing}' is default-named; incoming '{incoming}' is user-named"
        )
    if i_def and not e_def:
        return HeuristicDecision(
            "keep_existing", "existing_user_named",
            f"incoming '{incoming}' is default-named; keeping user-named '{existing}'"
        )
    e_score = _verb_prefix_score(existing)
    i_score = _verb_prefix_score(incoming)
    if i_score > e_score:
        return HeuristicDecision(
            "use_incoming", "incoming_better_verb_score",
            f"incoming '{incoming}' (score {i_score}) > existing '{existing}' (score {e_score})"
        )
    if e_score > i_score:
        return HeuristicDecision(
            "keep_existing", "existing_better_verb_score",
            f"existing '{existing}' (score {e_score}) > incoming '{incoming}' (score {i_score})"
        )
    # Tied — escalate
    return HeuristicDecision(
        "escalate", "name_tied",
        f"both names plausible: '{existing}' vs '{incoming}', equal score {e_score}"
    )


def resolve_plate_comment(existing: str, incoming: str) -> HeuristicDecision:
    """Plate comment resolver. Prefer the one with structured sections
    (Algorithm/Parameters/Returns), then by length."""
    sections = ("Algorithm:", "Parameters:", "Returns:", "Description:", "Notes:")
    e_sections = sum(1 for s in sections if s in (existing or ""))
    i_sections = sum(1 for s in sections if s in (incoming or ""))
    if i_sections > e_sections:
        return HeuristicDecision(
            "use_incoming", "incoming_more_sections",
            f"incoming has {i_sections} doc sections vs existing {e_sections}"
        )
    if e_sections > i_sections:
        return HeuristicDecision(
            "keep_existing", "existing_more_sections",
            f"existing has {e_sections} doc sections vs incoming {i_sections}"
        )
    # Same section count — break by length, but require a meaningful margin
    e_len, i_len = len(existing or ""), len(incoming or "")
    if i_len > e_len * 1.25:
        return HeuristicDecision(
            "use_incoming", "incoming_substantially_longer",
            f"incoming {i_len} chars vs existing {e_len} chars (>25% longer)"
        )
    if e_len > i_len * 1.25:
        return HeuristicDecision(
            "keep_existing", "existing_substantially_longer",
            f"existing {e_len} chars vs incoming {i_len} chars (>25% longer)"
        )
    return HeuristicDecision(
        "escalate", "plate_tied",
        f"both plates substantive but neither dominant ({e_len} vs {i_len} chars, equal sections)"
    )


def resolve_prototype(existing: str, incoming: str) -> HeuristicDecision:
    """Prototype resolver. Prefer more typed (non-undefined) params,
    then more named (non-paramN) params."""

    def count_typed_params(proto: str) -> int:
        if not proto:
            return 0
        # Count `(...)` part param-types that aren't undefined*
        m = re.search(r"\((.*)\)", proto)
        if not m:
            return 0
        params = m.group(1).split(",")
        return sum(1 for p in params if p.strip()
                   and "undefined" not in p.lower())

    def count_named_params(proto: str) -> int:
        if not proto:
            return 0
        m = re.search(r"\((.*)\)", proto)
        if not m:
            return 0
        params = m.group(1).split(",")
        return sum(1 for p in params
                   if not re.search(r"\b(param_\d+|in_\w+)\b", p))

    e_typed = count_typed_params(existing)
    i_typed = count_typed_params(incoming)
    if i_typed > e_typed:
        return HeuristicDecision(
            "use_incoming", "incoming_more_typed_params",
            f"incoming has {i_typed} typed params vs existing {e_typed}"
        )
    if e_typed > i_typed:
        return HeuristicDecision(
            "keep_existing", "existing_more_typed_params",
            f"existing has {e_typed} typed params vs incoming {i_typed}"
        )
    e_named = count_named_params(existing)
    i_named = count_named_params(incoming)
    if i_named > e_named:
        return HeuristicDecision(
            "use_incoming", "incoming_more_named_params",
            f"incoming has {i_named} named params vs existing {e_named}"
        )
    if e_named > i_named:
        return HeuristicDecision(
            "keep_existing", "existing_more_named_params",
            f"existing has {e_named} named params vs incoming {i_named}"
        )
    return HeuristicDecision(
        "escalate", "prototype_tied",
        f"prototypes equally typed/named but differ:\n  existing: {existing}\n  incoming: {incoming}"
    )


def resolve_locals(
    existing: list[dict], incoming: list[dict]
) -> HeuristicDecision:
    """Locals resolver. Each list is [{name, data_type, storage, ...}].
    Match by storage; for each storage slot, prefer the side with a non-default
    name and a non-undefined type. Returns merged list."""
    by_storage: dict[str, dict] = {}
    for var in existing or []:
        sk = var.get("storage")
        if sk:
            by_storage[sk] = dict(var)  # copy — we may mutate

    merged_count = 0
    new_count = 0
    for in_var in incoming or []:
        sk = in_var.get("storage")
        if not sk:
            continue
        if sk not in by_storage:
            by_storage[sk] = dict(in_var)
            new_count += 1
            continue
        ex_var = by_storage[sk]
        # Pick name: non-default wins; if both non-default, prefer longer
        ex_name = ex_var.get("name", "")
        in_name = in_var.get("name", "")
        if is_default_name(ex_name) and not is_default_name(in_name):
            ex_var["name"] = in_name
            merged_count += 1
        elif is_default_name(in_name):
            pass  # keep existing
        elif len(in_name) > len(ex_name):
            ex_var["name"] = in_name
            merged_count += 1
        # Pick type: non-undefined wins; if tied, keep existing
        ex_type = ex_var.get("data_type", "")
        in_type = in_var.get("data_type", "")
        if (ex_type and "undefined" in ex_type.lower()
                and in_type and "undefined" not in in_type.lower()):
            ex_var["data_type"] = in_type
            merged_count += 1

    if merged_count == 0 and new_count == 0:
        return HeuristicDecision(
            "keep_existing", "locals_no_change", "no slot improvements found"
        )
    return HeuristicDecision(
        "merged", "locals_merge_by_storage",
        f"merged {merged_count} slot improvements, added {new_count} new slots",
        value=list(by_storage.values()),
    )


def resolve_jsonb_union_by_key(
    field_name: str, existing: list[dict], incoming: list[dict],
    key_fn,
) -> HeuristicDecision:
    """Union [{...}] by a deduplication key. Used for instruction_comments
    (key = (address_offset, type)), referenced_data_types (key = name),
    referenced_globals (key = address_offset), referenced_labels (key = name+offset)."""
    seen: dict[Any, dict] = {}
    for item in (existing or []):
        try:
            k = key_fn(item)
        except (KeyError, TypeError):
            continue
        seen[k] = dict(item)
    added = 0
    for item in (incoming or []):
        try:
            k = key_fn(item)
        except (KeyError, TypeError):
            continue
        if k not in seen:
            seen[k] = dict(item)
            added += 1
    if added == 0:
        return HeuristicDecision(
            "keep_existing", f"{field_name}_no_new_entries",
            f"all incoming entries already in existing"
        )
    return HeuristicDecision(
        "merged", f"{field_name}_union",
        f"added {added} new entries not in existing",
        value=list(seen.values()),
    )


def resolve_boolean_or(
    field_name: str, existing: bool, incoming: bool
) -> HeuristicDecision:
    """Boolean assertion field (no_return, is_thunk). Either source claiming
    True is treated as authoritative — these are positive assertions usually
    discovered by a tool that's confident."""
    if existing == incoming:
        return HeuristicDecision(
            "keep_existing", f"{field_name}_identical",
            f"both sides agree: {existing}"
        )
    if incoming and not existing:
        return HeuristicDecision(
            "use_incoming", f"{field_name}_incoming_asserted_true",
            f"incoming asserts True; existing was False — adopting True"
        )
    return HeuristicDecision(
        "keep_existing", f"{field_name}_existing_asserted_true",
        f"existing asserts True; incoming says False — keeping True"
    )


def resolve_string_array_union(
    field_name: str, existing: list[str], incoming: list[str]
) -> HeuristicDecision:
    """Union of string arrays (function_tags). Set union, preserving any
    case-sensitive distinct values."""
    e_set = set(existing or [])
    i_set = set(incoming or [])
    union = sorted(e_set | i_set)
    added = len(i_set - e_set)
    if added == 0:
        return HeuristicDecision(
            "keep_existing", f"{field_name}_no_new",
            "no new tags to add"
        )
    return HeuristicDecision(
        "merged", f"{field_name}_union",
        f"added {added} new tags",
        value=union,
    )


# ---------------------------------------------------------------------------
# Top-level dispatch
# ---------------------------------------------------------------------------


def resolve_field(
    field_name: str, existing: Any, incoming: Any
) -> HeuristicDecision:
    """Top-level dispatch. Returns a HeuristicDecision for any field.

    Order of operations:
      1. Universal empty/identical check
      2. Field-specific heuristic
      3. Fall through to 'escalate' if nothing matches (rare)
    """
    # 1. Universal first pass
    pre = resolve_simple_overwrite_empty(field_name, existing, incoming)
    if pre is not None:
        return pre

    # 2. Field-specific
    if field_name == "name":
        return resolve_function_name(existing, incoming)
    if field_name == "plate_comment":
        return resolve_plate_comment(existing, incoming)
    if field_name == "prototype":
        return resolve_prototype(existing, incoming)
    if field_name == "locals":
        return resolve_locals(existing, incoming)
    if field_name == "instruction_comments":
        return resolve_jsonb_union_by_key(
            field_name, existing, incoming,
            key_fn=lambda x: (x.get("address_offset"), x.get("type")),
        )
    if field_name == "referenced_data_types":
        return resolve_jsonb_union_by_key(
            field_name, existing, incoming,
            key_fn=lambda x: x.get("name"),
        )
    if field_name == "referenced_globals":
        return resolve_jsonb_union_by_key(
            field_name, existing, incoming,
            key_fn=lambda x: x.get("address_offset"),
        )
    if field_name == "referenced_labels":
        return resolve_jsonb_union_by_key(
            field_name, existing, incoming,
            key_fn=lambda x: (x.get("name"), x.get("address_offset")),
        )
    if field_name == "equates_referenced":
        return resolve_jsonb_union_by_key(
            field_name, existing, incoming,
            key_fn=lambda x: (x.get("name"), x.get("operand_index"),
                              x.get("address_offset")),
        )
    if field_name in ("no_return", "is_thunk"):
        return resolve_boolean_or(field_name, existing, incoming)
    if field_name == "function_tags":
        return resolve_string_array_union(field_name, existing, incoming)
    if field_name == "score" or field_name == "score_effective":
        # Higher score wins
        if (incoming or 0) > (existing or 0):
            return HeuristicDecision(
                "use_incoming", "higher_score",
                f"incoming score {incoming} > existing {existing}"
            )
        return HeuristicDecision(
            "keep_existing", "existing_score_>=",
            f"existing score {existing} >= incoming {incoming}"
        )

    # 3. Unknown field — escalate to AI rather than guess
    return HeuristicDecision(
        "escalate", "unknown_field",
        f"no heuristic registered for field '{field_name}'"
    )
