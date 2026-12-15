#!/usr/bin/env python3
"""Tests for app.services.doc_heuristics — pure-function field resolvers.

Run from the re-kb directory:
    python tests/test_doc_heuristics.py

Exit code 0 if all pass, 1 if any failure.
"""

import os
import sys
from pathlib import Path

PASS = 0
FAIL = 0
FAILURES: list[str] = []


def t(name, fn):
    """Run a test and report. fn returns None for pass, str for fail."""
    global PASS, FAIL
    try:
        result = fn()
        if result is None:
            PASS += 1
            print(f"  PASS  {name}")
        else:
            FAIL += 1
            FAILURES.append(f"{name}: {result}")
            print(f"  FAIL  {name}: {result}")
    except Exception as e:
        FAIL += 1
        FAILURES.append(f"{name}: {type(e).__name__}: {e}")
        print(f"  FAIL  {name}: {type(e).__name__}: {e}")


def main():
    root = Path(__file__).parent.parent
    os.chdir(root)
    sys.path.insert(0, str(root))

    from app.services.doc_heuristics import (
        is_default_name,
        resolve_field,
        resolve_simple_overwrite_empty,
        resolve_function_name,
        resolve_plate_comment,
        resolve_prototype,
        resolve_locals,
        resolve_jsonb_union_by_key,
        resolve_boolean_or,
        resolve_string_array_union,
    )

    print(f"\n{'='*60}\nRE-KB doc_heuristics tests\n{'='*60}\n")

    # --------------------------------------------------------------
    # is_default_name
    # --------------------------------------------------------------
    print("\n--- is_default_name ---")
    t("FUN_xxx is default",  lambda: None if is_default_name("FUN_6ff21000") else "expected True")
    t("LAB_xxx is default",  lambda: None if is_default_name("LAB_6ff2cccc") else "expected True")
    t("DAT_xxx is default",  lambda: None if is_default_name("DAT_6ff31000") else "expected True")
    t("iVar1 is default",    lambda: None if is_default_name("iVar1") else "expected True")
    t("piVar3 is default",   lambda: None if is_default_name("piVar3") else "expected True")
    t("local_4 is default",  lambda: None if is_default_name("local_4") else "expected True")
    t("None is default",     lambda: None if is_default_name(None) else "expected True")
    t("empty is default",    lambda: None if is_default_name("") else "expected True")
    t("GetPlayerHP is NOT default",
      lambda: None if not is_default_name("GetPlayerHP") else "expected False")
    t("NET_ProcessFile is NOT default",
      lambda: None if not is_default_name("NET_ProcessFile") else "expected False")
    t("nStatMode is NOT default",
      lambda: None if not is_default_name("nStatMode") else "expected False")

    # --------------------------------------------------------------
    # resolve_simple_overwrite_empty
    # --------------------------------------------------------------
    print("\n--- resolve_simple_overwrite_empty ---")
    def empty_existing_takes_incoming():
        d = resolve_simple_overwrite_empty("plate_comment", "", "Real plate")
        if d.decision != "use_incoming":
            return f"expected use_incoming, got {d.decision}"
        return None
    t("empty existing → use incoming", empty_existing_takes_incoming)

    def empty_incoming_keeps_existing():
        d = resolve_simple_overwrite_empty("plate_comment", "Real plate", "")
        if d.decision != "keep_existing":
            return f"expected keep_existing, got {d.decision}"
        return None
    t("empty incoming → keep existing", empty_incoming_keeps_existing)

    def both_empty_keep_existing():
        d = resolve_simple_overwrite_empty("plate_comment", None, "")
        if d.decision != "keep_existing" or d.rule != "both_empty":
            return f"expected keep_existing/both_empty, got {d.decision}/{d.rule}"
        return None
    t("both empty → keep_existing both_empty", both_empty_keep_existing)

    def identical_keeps_existing():
        d = resolve_simple_overwrite_empty("plate_comment", "Same", "Same")
        if d.decision != "keep_existing" or d.rule != "identical":
            return f"expected keep_existing/identical, got {d.decision}/{d.rule}"
        return None
    t("identical → keep_existing identical", identical_keeps_existing)

    def both_distinct_returns_none():
        d = resolve_simple_overwrite_empty("plate_comment", "A", "B")
        return None if d is None else f"expected None, got {d}"
    t("both distinct non-empty → None (caller decides)", both_distinct_returns_none)

    def undefined_treated_as_empty():
        d = resolve_simple_overwrite_empty("data_type", "undefined4", "uint")
        if d.decision != "use_incoming":
            return f"expected use_incoming, got {d.decision}"
        return None
    t("undefined4 treated as empty", undefined_treated_as_empty)

    # --------------------------------------------------------------
    # resolve_function_name
    # --------------------------------------------------------------
    print("\n--- resolve_function_name ---")
    def default_loses_to_user():
        d = resolve_function_name("FUN_6ff21000", "GetPlayerHP")
        if d.decision != "use_incoming":
            return f"expected use_incoming, got {d.decision}"
        return None
    t("default existing loses to user incoming", default_loses_to_user)

    def user_loses_to_default():
        d = resolve_function_name("GetPlayerHP", "FUN_6ff21000")
        if d.decision != "keep_existing":
            return f"expected keep_existing, got {d.decision}"
        return None
    t("user existing wins over default incoming", user_loses_to_default)

    def verb_prefix_wins():
        # GetPlayerHP has verb prefix; PlayerHP doesn't
        d = resolve_function_name("PlayerHP", "GetPlayerHP")
        if d.decision != "use_incoming":
            return f"expected use_incoming (verb wins), got {d.decision}"
        return None
    t("verb-prefixed name wins on tie", verb_prefix_wins)

    def module_prefix_helps():
        # NET_ProcessFile has module + verb prefix vs ProcessFile (verb only)
        d = resolve_function_name("ProcessFile", "NET_ProcessFile")
        if d.decision != "use_incoming":
            return f"expected use_incoming (module + verb), got {d.decision}"
        return None
    t("module + verb prefix wins over verb only", module_prefix_helps)

    def tied_names_escalate():
        # Both equally well-named — different suggested names → escalate
        d = resolve_function_name("GetPlayerHP", "GetCharacterHP")
        if d.decision != "escalate":
            return f"expected escalate, got {d.decision}"
        return None
    t("tied semantically-different names escalate", tied_names_escalate)

    # --------------------------------------------------------------
    # resolve_plate_comment
    # --------------------------------------------------------------
    print("\n--- resolve_plate_comment ---")
    def more_sections_wins():
        e = "Just a description"
        i = ("Algorithm: ...\nParameters:\n  - foo\nReturns: int")
        d = resolve_plate_comment(e, i)
        if d.decision != "use_incoming":
            return f"expected use_incoming, got {d.decision}"
        return None
    t("plate with more doc sections wins", more_sections_wins)

    def length_wins_when_sections_tied():
        e = "Short."
        i = "A much longer descriptive plate comment that goes on and on."
        d = resolve_plate_comment(e, i)
        if d.decision != "use_incoming":
            return f"expected use_incoming, got {d.decision}"
        return None
    t("longer plate wins when section count tied", length_wins_when_sections_tied)

    def near_equal_length_escalates():
        e = "Comment of about the same length"
        i = "Comment of nearly the same length"
        d = resolve_plate_comment(e, i)
        if d.decision != "escalate":
            return f"expected escalate, got {d.decision}"
        return None
    t("near-equal-length plates escalate", near_equal_length_escalates)

    # --------------------------------------------------------------
    # resolve_prototype
    # --------------------------------------------------------------
    print("\n--- resolve_prototype ---")
    def more_typed_params_wins():
        e = "void foo(undefined4 param_1, undefined4 param_2)"
        i = "void foo(int nCount, char *pszName)"
        d = resolve_prototype(e, i)
        if d.decision != "use_incoming":
            return f"expected use_incoming, got {d.decision}"
        return None
    t("more typed params wins", more_typed_params_wins)

    def more_named_params_wins_on_typed_tie():
        e = "void foo(int param_1, int param_2)"
        i = "void foo(int nIndex, int nCount)"
        d = resolve_prototype(e, i)
        if d.decision != "use_incoming":
            return f"expected use_incoming (more named), got {d.decision}"
        return None
    t("more named params wins on typed-tie", more_named_params_wins_on_typed_tie)

    # --------------------------------------------------------------
    # resolve_locals
    # --------------------------------------------------------------
    print("\n--- resolve_locals ---")
    def locals_merge_by_storage():
        existing = [
            {"name": "iVar1", "data_type": "undefined4", "storage": "ECX:4"},
            {"name": "iVar2", "data_type": "undefined4", "storage": "EAX:4"},
        ]
        incoming = [
            {"name": "nIndex", "data_type": "int", "storage": "ECX:4"},  # better name+type
            {"name": "nCount", "data_type": "int", "storage": "EDX:4"},  # new slot
        ]
        d = resolve_locals(existing, incoming)
        if d.decision != "merged":
            return f"expected merged, got {d.decision}"
        names = {v["storage"]: v["name"] for v in d.value}
        if names["ECX:4"] != "nIndex":
            return f"ECX:4 should be nIndex, got {names['ECX:4']}"
        if names["EAX:4"] != "iVar2":
            return f"EAX:4 should remain iVar2 (no incoming), got {names['EAX:4']}"
        if names["EDX:4"] != "nCount":
            return f"EDX:4 should be nCount (new), got {names.get('EDX:4')}"
        return None
    t("locals merge by storage with name/type improvement", locals_merge_by_storage)

    def locals_no_change():
        existing = [{"name": "nIndex", "data_type": "int", "storage": "ECX:4"}]
        incoming = [{"name": "nIndex", "data_type": "int", "storage": "ECX:4"}]
        d = resolve_locals(existing, incoming)
        if d.decision != "keep_existing":
            return f"expected keep_existing, got {d.decision}"
        return None
    t("locals no_change when identical", locals_no_change)

    # --------------------------------------------------------------
    # resolve_jsonb_union_by_key
    # --------------------------------------------------------------
    print("\n--- resolve_jsonb_union_by_key ---")
    def union_by_key_dedup():
        e = [{"address_offset": 4, "type": "EOL", "text": "old"}]
        i = [
            {"address_offset": 4, "type": "EOL", "text": "new"},      # key collision — keep existing
            {"address_offset": 8, "type": "EOL", "text": "added"},    # new
        ]
        d = resolve_jsonb_union_by_key(
            "instruction_comments", e, i,
            key_fn=lambda x: (x["address_offset"], x["type"]),
        )
        if d.decision != "merged":
            return f"expected merged, got {d.decision}"
        if len(d.value) != 2:
            return f"expected 2 entries, got {len(d.value)}"
        # Find the (4, EOL) entry — should still say "old"
        for entry in d.value:
            if (entry["address_offset"], entry["type"]) == (4, "EOL"):
                if entry["text"] != "old":
                    return "key collision should preserve existing text"
        return None
    t("union by key preserves existing on collision", union_by_key_dedup)

    # --------------------------------------------------------------
    # resolve_boolean_or
    # --------------------------------------------------------------
    print("\n--- resolve_boolean_or ---")
    def bool_either_true_wins():
        d = resolve_boolean_or("no_return", False, True)
        if d.decision != "use_incoming":
            return f"expected use_incoming, got {d.decision}"
        return None
    t("bool incoming True wins over False", bool_either_true_wins)

    def bool_existing_true_holds():
        d = resolve_boolean_or("no_return", True, False)
        if d.decision != "keep_existing":
            return f"expected keep_existing, got {d.decision}"
        return None
    t("bool existing True holds over incoming False", bool_existing_true_holds)

    # --------------------------------------------------------------
    # resolve_string_array_union
    # --------------------------------------------------------------
    print("\n--- resolve_string_array_union ---")
    def tags_union_adds_new():
        d = resolve_string_array_union("function_tags", ["a", "b"], ["b", "c"])
        if d.decision != "merged":
            return f"expected merged, got {d.decision}"
        if set(d.value) != {"a", "b", "c"}:
            return f"expected union {{a,b,c}}, got {d.value}"
        return None
    t("tags union adds new entries", tags_union_adds_new)

    def tags_no_new_keeps_existing():
        d = resolve_string_array_union("function_tags", ["a", "b"], ["a", "b"])
        if d.decision != "keep_existing":
            return f"expected keep_existing, got {d.decision}"
        return None
    t("tags no_new returns keep_existing", tags_no_new_keeps_existing)

    # --------------------------------------------------------------
    # resolve_field — top-level dispatch
    # --------------------------------------------------------------
    print("\n--- resolve_field dispatch ---")
    def dispatch_to_name():
        d = resolve_field("name", "FUN_6ff21000", "GetPlayerHP")
        if d.decision != "use_incoming":
            return f"expected use_incoming, got {d.decision}"
        return None
    t("dispatch routes name through resolve_function_name", dispatch_to_name)

    def dispatch_unknown_field_escalates():
        d = resolve_field("nonsense_field", "a", "b")
        if d.decision != "escalate" or d.rule != "unknown_field":
            return f"expected escalate/unknown_field, got {d.decision}/{d.rule}"
        return None
    t("dispatch escalates unknown field", dispatch_unknown_field_escalates)

    def score_higher_wins():
        d = resolve_field("score", 60, 85)
        if d.decision != "use_incoming":
            return f"expected use_incoming, got {d.decision}"
        return None
    t("score higher wins via dispatch", score_higher_wins)

    # --------------------------------------------------------------
    # Wrap up
    # --------------------------------------------------------------
    print(f"\n{'='*60}")
    print(f"PASSED: {PASS}    FAILED: {FAIL}")
    print(f"{'='*60}")
    if FAIL:
        print("\nFailures:")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
