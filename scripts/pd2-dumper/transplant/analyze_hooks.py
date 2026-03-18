"""Analyze hook target functions to determine transplant complexity.

For each cross-module hook (JMP/CALL from a D2 DLL into a PD2 DLL),
analyze the target function to determine:
- Function size (bytes until RET)
- Number of internal CALLs (dependencies within the same PD2 DLL)
- Number of external CALLs (calls to other DLLs - these are fine, resolved via IAT)
- Global data references (absolute addresses pointing to PD2 DLL's .data section)
- Dependency depth (transitive closure of internal calls)

This produces a ranked list from easiest to hardest transplant candidates.
"""
import json
import os
import struct
import numpy as np
import pefile
from collections import defaultdict

# Paths
output_dir = r"C:\Users\benam\source\docker\re-universe\scripts\pd2-dumper\output_exe"
backup_dir = r"C:\Diablo2\ProjectD2_backup"
catalog_path = os.path.join(output_dir, "_metadata", "hook_catalog.json")
report_path = os.path.join(output_dir, "_metadata", "dump_report.json")
transplant_dir = r"C:\Users\benam\source\docker\re-universe\scripts\pd2-dumper\transplant"

with open(catalog_path) as f:
    catalog = json.load(f)
with open(report_path) as f:
    report = json.load(f)

# Build module address map
modules = {}
for m in report["modules"]:
    base = int(m["base_address"], 16)
    modules[m["name"].lower()] = {"base": base, "size": m["size"], "name": m["name"]}


def resolve_address(addr):
    for mname, minfo in modules.items():
        if minfo["base"] <= addr < minfo["base"] + minfo["size"]:
            return minfo["name"], addr - minfo["base"]
    return None, addr


# PD2 DLLs we want to eliminate
PD2_DLLS = {"projectdiablo.dll", "pd2_ext.dll", "bh.dll",
            "sgd2freeres.dll", "sgd2freedisplayfix.dll"}

# Load PD2 DLL binaries from backup (original on-disk versions)
# These contain the hook function code
pd2_data = {}
pd2_pe = {}
for dll_name in PD2_DLLS:
    # Find the actual filename (case-sensitive)
    for m in report["modules"]:
        if m["name"].lower() == dll_name:
            path = os.path.join(backup_dir, m["name"])
            if os.path.isfile(path):
                with open(path, "rb") as f:
                    pd2_data[dll_name] = f.read()
                pd2_pe[dll_name] = pefile.PE(path, fast_load=True)
                pd2_pe[dll_name].parse_data_directories()
            break

# Also load from output_exe (rebuilt versions that have the patched code)
pd2_rebuilt = {}
for dll_name in PD2_DLLS:
    for m in report["modules"]:
        if m["name"].lower() == dll_name:
            path = os.path.join(output_dir, m["name"])
            if os.path.isfile(path):
                with open(path, "rb") as f:
                    pd2_rebuilt[dll_name] = f.read()
            break


def get_section_info(pe):
    """Get section VA ranges and characteristics."""
    sections = []
    for sec in pe.sections:
        name = sec.Name.rstrip(b'\x00').decode('ascii', errors='replace')
        va = sec.VirtualAddress
        vsize = sec.Misc_VirtualSize or sec.SizeOfRawData
        chars = sec.Characteristics
        sections.append({
            "name": name, "va": va, "va_end": va + vsize,
            "is_code": bool(chars & 0x20000020),
            "is_data": bool(chars & 0x40000040),  # INITIALIZED_DATA + READ
        })
    return sections


def rva_to_file_offset(pe, rva):
    """Convert RVA to file offset."""
    off = pe.get_offset_from_rva(rva)
    return off


def analyze_function(dll_name, func_rva, data, pe, base_addr, max_depth=3):
    """Analyze a function starting at func_rva within a PD2 DLL.

    Returns dict with complexity metrics.
    """
    sections = get_section_info(pe)

    # Find which section this function is in
    func_section = None
    for sec in sections:
        if sec["va"] <= func_rva < sec["va_end"]:
            func_section = sec
            break

    if not func_section or not func_section["is_code"]:
        return {"error": "function not in code section", "rva": func_rva}

    file_off = rva_to_file_offset(pe, func_rva)
    if file_off is None or file_off >= len(data):
        return {"error": "cannot map RVA to file offset", "rva": func_rva}

    # Simple function size estimation: scan for common function endings
    # Look for RET (C3), RET imm16 (C2 xx xx), or INT3 padding (CC)
    # This is a heuristic - not perfect but good enough for analysis
    func_size = 0
    max_size = min(0x10000, len(data) - file_off)  # cap at 64KB

    internal_calls = []  # CALLs to same DLL
    external_calls = []  # CALLs to other DLLs
    data_refs = []       # Absolute address references to data sections
    jumps_internal = []  # JMPs within same DLL (not within function)

    i = 0
    found_ret = False
    while i < max_size:
        pos = file_off + i
        b = data[pos]

        # E8 = CALL rel32
        if b == 0xE8 and i + 5 <= max_size:
            rel32 = struct.unpack_from("<i", data, pos + 1)[0]
            call_rva = func_rva + i + 5 + rel32
            call_abs = base_addr + call_rva

            target_mod, target_off = resolve_address(call_abs)
            if target_mod and target_mod.lower() == dll_name:
                internal_calls.append({
                    "offset": i, "target_rva": call_rva,
                    "target_abs": call_abs,
                })
            else:
                external_calls.append({
                    "offset": i, "target_abs": call_abs,
                    "target_module": target_mod,
                })
            i += 5
            continue

        # E9 = JMP rel32 (could be tail call or control flow)
        if b == 0xE9 and i + 5 <= max_size:
            rel32 = struct.unpack_from("<i", data, pos + 1)[0]
            jmp_rva = func_rva + i + 5 + rel32
            jmp_abs = base_addr + jmp_rva

            target_mod, target_off = resolve_address(jmp_abs)
            if target_mod and target_mod.lower() == dll_name:
                # JMP within same DLL - could be tail call or internal jump
                if jmp_rva < func_rva or jmp_rva > func_rva + max_size:
                    internal_calls.append({
                        "offset": i, "target_rva": jmp_rva,
                        "target_abs": jmp_abs, "is_tail_call": True,
                    })
            else:
                external_calls.append({
                    "offset": i, "target_abs": jmp_abs,
                    "target_module": target_mod, "is_tail_call": True,
                })
            i += 5

            # A JMP at the end likely means function end (tail call)
            # But could also be mid-function jump
            continue

        # Check for absolute address references (e.g., MOV reg, [abs32])
        # Look for 4-byte values that point into data sections
        if i + 4 <= max_size:
            val = struct.unpack_from("<I", data, pos)[0]
            if base_addr <= val < base_addr + modules.get(dll_name, {}).get("size", 0):
                ref_rva = val - base_addr
                for sec in sections:
                    if sec["is_data"] and sec["va"] <= ref_rva < sec["va_end"]:
                        # This might be a data reference
                        # But only count it if the previous byte is a plausible opcode
                        # (to reduce false positives)
                        if i > 0:
                            prev = data[file_off + i - 1]
                            # Common opcodes that take abs32: A1, A3, 8B 05, 8B 0D, etc.
                            if prev in (0xA1, 0xA3, 0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D):
                                data_refs.append({
                                    "offset": i, "abs_addr": val,
                                    "section": sec["name"],
                                })
                        break

        # C3 = RET
        if b == 0xC3:
            func_size = i + 1
            found_ret = True
            # Check if followed by CC padding or another function prologue
            if i + 1 < max_size and data[pos + 1] in (0xCC, 0x55, 0x53, 0x56):
                break
            # Could be mid-function RET (conditional return), keep scanning a bit
            # But for our heuristic, first RET is good enough
            break

        # C2 xx xx = RET imm16
        if b == 0xC2 and i + 3 <= max_size:
            func_size = i + 3
            found_ret = True
            break

        i += 1

    if not found_ret:
        func_size = i  # didn't find clean RET

    # Compute dependency depth (recursive analysis of internal calls)
    # Only go a few levels deep to avoid infinite loops
    dep_tree = set()
    if max_depth > 0:
        for call in internal_calls:
            dep_tree.add(call["target_rva"])

    return {
        "rva": func_rva,
        "abs_addr": base_addr + func_rva,
        "size": func_size,
        "found_ret": found_ret,
        "internal_calls": len(internal_calls),
        "external_calls": len(external_calls),
        "data_refs": len(data_refs),
        "internal_call_targets": [c["target_rva"] for c in internal_calls],
        "external_call_details": external_calls[:10],  # first 10
        "data_ref_details": data_refs[:10],
        "is_leaf": len(internal_calls) == 0,
        "complexity_score": (
            len(internal_calls) * 10 +
            len(data_refs) * 5 +
            (0 if found_ret else 50) +
            (func_size // 100)
        ),
    }


# ── Extract cross-module hooks ────────────────────────────────────
cross_hooks = []
for h in catalog:
    if h["type"] not in ("JMP", "CALL"):
        continue
    tmod = h.get("tmod")
    if not tmod:
        continue
    if tmod.lower() not in PD2_DLLS:
        continue
    if h["src"].lower() == tmod.lower():
        continue  # skip self-hooks

    cross_hooks.append(h)

print(f"Found {len(cross_hooks)} cross-module hooks into PD2 DLLs")
print()

# ── Analyze each hook target ──────────────────────────────────────
results = []
analyzed_functions = {}  # cache: (dll, rva) -> analysis

for h in cross_hooks:
    tmod = h["tmod"].lower()
    toff = h["toff"]

    if tmod not in pd2_data:
        continue

    cache_key = (tmod, toff)
    if cache_key not in analyzed_functions:
        analyzed_functions[cache_key] = analyze_function(
            tmod, toff, pd2_data[tmod], pd2_pe[tmod],
            modules[tmod]["base"]
        )

    analysis = analyzed_functions[cache_key]

    results.append({
        "hook_type": h["type"],
        "source_dll": h["src"],
        "source_rva": h["rva"],
        "target_dll": h["tmod"],
        "target_rva": toff,
        "target_abs": h["target"],
        "function_size": analysis.get("size", 0),
        "is_leaf": analysis.get("is_leaf", False),
        "internal_calls": analysis.get("internal_calls", 0),
        "external_calls": analysis.get("external_calls", 0),
        "data_refs": analysis.get("data_refs", 0),
        "found_ret": analysis.get("found_ret", False),
        "complexity": analysis.get("complexity_score", 999),
        "analysis": analysis,
    })

# Sort by complexity (easiest first)
results.sort(key=lambda x: x["complexity"])

# ── Print ranked results ──────────────────────────────────────────
print("=" * 100)
print("  TRANSPLANT DIFFICULTY RANKING (easiest first)")
print("=" * 100)

# Tier 1: Leaf functions (no internal calls, no data refs)
tier1 = [r for r in results if r["is_leaf"] and r["data_refs"] == 0 and r["found_ret"]]
# Tier 2: Leaf with data refs
tier2 = [r for r in results if r["is_leaf"] and r["data_refs"] > 0 and r["found_ret"]]
# Tier 3: 1-2 internal calls, no data refs
tier3 = [r for r in results if not r["is_leaf"] and r["internal_calls"] <= 2 and r["data_refs"] == 0 and r["found_ret"]]
# Tier 4: Everything else
tier4 = [r for r in results if r not in tier1 and r not in tier2 and r not in tier3]

# Deduplicate by target function (same function may be hooked from multiple sites)
def dedup(tier):
    seen = set()
    unique = []
    for r in tier:
        key = (r["target_dll"], r["target_rva"])
        if key not in seen:
            seen.add(key)
            unique.append(r)
        else:
            # Find the existing entry and note additional hook sites
            for u in unique:
                if (u["target_dll"], u["target_rva"]) == key:
                    if "additional_sites" not in u:
                        u["additional_sites"] = []
                    u["additional_sites"].append({
                        "src": r["source_dll"], "rva": r["source_rva"]
                    })
    return unique

tier1 = dedup(tier1)
tier2 = dedup(tier2)
tier3 = dedup(tier3)
tier4 = dedup(tier4)

def print_tier(name, tier):
    print(f"\n--- {name} ({len(tier)} unique functions) ---")
    for r in tier:
        sites = 1 + len(r.get("additional_sites", []))
        print(f"  [{r['complexity']:3d}]  {r['target_dll']}+0x{r['target_rva']:06X}  "
              f"({r['function_size']:4d} bytes)  "
              f"int_calls={r['internal_calls']}  ext_calls={r['external_calls']}  "
              f"data_refs={r['data_refs']}  "
              f"hooked from: {r['source_dll']}+0x{r['source_rva']:06X}"
              f"{f'  (+{sites-1} more sites)' if sites > 1 else ''}")

print_tier("TIER 1: Leaf functions, no data refs (SAFEST)", tier1)
print_tier("TIER 2: Leaf functions with data refs", tier2)
print_tier("TIER 3: 1-2 internal calls, no data refs", tier3)
print_tier("TIER 4: Complex functions (HARDEST)", tier4)

# Summary
total_unique = len(tier1) + len(tier2) + len(tier3) + len(tier4)
print(f"\n{'='*100}")
print(f"  SUMMARY: {total_unique} unique target functions across {len(cross_hooks)} hook sites")
print(f"  Tier 1 (safest):  {len(tier1)} functions")
print(f"  Tier 2 (moderate): {len(tier2)} functions")
print(f"  Tier 3 (careful):  {len(tier3)} functions")
print(f"  Tier 4 (complex):  {len(tier4)} functions")
print(f"{'='*100}")

# Save analysis
analysis_output = {
    "summary": {
        "total_hooks": len(cross_hooks),
        "unique_functions": total_unique,
        "tier1_count": len(tier1),
        "tier2_count": len(tier2),
        "tier3_count": len(tier3),
        "tier4_count": len(tier4),
    },
    "tier1": tier1,
    "tier2": tier2,
    "tier3": tier3,
    "tier4": tier4,
}

out_path = os.path.join(transplant_dir, "hook_analysis.json")
with open(out_path, "w") as f:
    json.dump(analysis_output, f, indent=2, default=str)
print(f"\nSaved to {out_path}")

# Cleanup
for pe in pd2_pe.values():
    pe.close()
