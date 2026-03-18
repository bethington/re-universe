"""Transplant v2 orchestrator — coordinates the full transplant pipeline."""
from __future__ import annotations

import json
import logging
import os
import shutil
import struct
from collections import defaultdict

import pefile

from transplant import read_function_bytes, _align, append_section

from .config import (
    OUTPUT_DIR, BACKUP_DIR, TRANSPLANT_DIR, WORK_DIR, REPORT_PATH, CATALOG_PATH,
    MAX_FUNC_SIZE, PD2_DLLS, SKIP_TRANSPLANT_DLLS, REMOVE_FROM_OUTPUT,
    SAFE_STUB_OFFSET, SEH_STUB_OFFSET,
)
from .sections import CodeSection, DataSection
from .pe_analysis import get_reloc_set, get_data_sections, get_code_sections, get_iat_map, get_target_iat_lookup
from .core import recursive_transplant, fixup_all, resolve_data_pointers_deep, find_internal_calls
from .pe_mutate import inject_imports, rebuild_relocs, _disable_relocs_in_range
from .tls import inject_tls_directories, init_tls_static_vars
from .hooks import (
    stub_tls_dependent_hooks, revert_unresolved_hooks,
    redirect_pd2_addr_patches, revert_all_patch_hooks, restore_nop_patches,
)
from .reloc import sanitize_relocs, sort_reloc_blocks, rebase_overflowing_dlls, add_missing_text_relocs, _patch_pd2_proxy_imports

log = logging.getLogger("transplant_v2")


# ---------------------------------------------------------------------------
# Helper: patch out multi-instance check
# ---------------------------------------------------------------------------

# D2gfx.dll checks for an existing Diablo II window via FindWindowA at RVA
# 0x85B6.  If found (JZ not taken at 0x85BE), it shows a "Only one copy"
# MessageBox and exits.  Patching the JZ (0x74) to JMP (0xEB) always skips
# the error path, allowing multiple game instances.
_D2GFX_MUTEX_PATCH_OFFSET = 0x85BF  # file offset of the JZ opcode
_D2GFX_MUTEX_ORIG_BYTE = 0x74       # JZ rel8
_D2GFX_MUTEX_NEW_BYTE = 0xEB        # JMP rel8


def _patch_multi_instance(work_dir):
    """Patch D2gfx.dll to allow multiple game instances."""
    for fname in os.listdir(work_dir):
        if fname.lower() != "d2gfx.dll":
            continue
        path = os.path.join(work_dir, fname)
        with open(path, "rb") as f:
            data = bytearray(f.read())

        off = _D2GFX_MUTEX_PATCH_OFFSET
        if off >= len(data):
            log.warning(f"  {fname}: file too small for mutex patch (offset 0x{off:X})")
            return
        if data[off] == _D2GFX_MUTEX_NEW_BYTE:
            log.info(f"  {fname}: multi-instance patch already applied")
            return
        if data[off] != _D2GFX_MUTEX_ORIG_BYTE:
            log.warning(f"  {fname}: unexpected byte 0x{data[off]:02X} at offset "
                        f"0x{off:X} (expected 0x{_D2GFX_MUTEX_ORIG_BYTE:02X}), "
                        f"skipping mutex patch")
            return

        data[off] = _D2GFX_MUTEX_NEW_BYTE
        with open(path, "wb") as f:
            f.write(data)
        log.info(f"  {fname}: patched multi-instance check (JZ -> JMP at 0x{off:X})")
        return

    log.warning("  D2gfx.dll not found in work dir, skipping multi-instance patch")


# ---------------------------------------------------------------------------
# Helper: work directory setup
# ---------------------------------------------------------------------------

def _setup_work_dir():
    """Create work dir, copy DLLs, restore backups, remove incompatible,
    patch proxy imports."""
    # Create work dir
    os.makedirs(WORK_DIR, exist_ok=True)
    log.info(f"Working directory: {WORK_DIR}")

    # Copy rebuilt DLLs
    for name in os.listdir(OUTPUT_DIR):
        if name.lower().endswith(('.exe', '.dll')):
            src = os.path.join(OUTPUT_DIR, name)
            dst = os.path.join(WORK_DIR, name)
            shutil.copy2(src, dst)

    # Copy original Game.exe (no synthetic imports needed if transplant works)
    game_backup = os.path.join(BACKUP_DIR, "Game.exe")
    if os.path.isfile(game_backup):
        shutil.copy2(game_backup, os.path.join(WORK_DIR, "Game.exe"))

    # Restore clean backup DLLs for skipped transplant targets (before
    # any post-processing that might corrupt non-transplanted files)
    for skip_dll in SKIP_TRANSPLANT_DLLS:
        for bname in os.listdir(BACKUP_DIR):
            if bname.lower() == skip_dll:
                backup_path = os.path.join(BACKUP_DIR, bname)
                work_path = os.path.join(WORK_DIR, bname)
                if os.path.isfile(backup_path):
                    shutil.copy2(backup_path, work_path)
                    log.info(f"  {bname}: restored clean backup (transplant skipped)")
                break

    # Remove DLLs that should not be in the output (e.g. cnc-ddraw)
    for fname in list(os.listdir(WORK_DIR)):
        if fname.lower() in REMOVE_FROM_OUTPUT:
            os.remove(os.path.join(WORK_DIR, fname))
            log.info(f"  {fname}: removed from output (incompatible wrapper)")

    # Patch PD2 proxy DLL imports: PD2_EXT.dll -> VERSION.dll
    # PD2_EXT.dll is a proxy for VERSION.dll (GetFileVersionInfoA, etc.)
    # Since we remove PD2_EXT.dll, redirect to the real VERSION.dll
    _patch_pd2_proxy_imports(WORK_DIR)

    # Patch out the "Only one copy of Diablo II may run at a time" mutex check
    # in D2gfx.dll.  The check calls FindWindowA("Diablo II") and shows an error
    # dialog if another instance is found.  We change JZ -> JMP at offset 0x85BE
    # so the check is always bypassed, allowing multiple instances.
    _patch_multi_instance(WORK_DIR)


# ---------------------------------------------------------------------------
# Helper: load PD2 DLL PE info
# ---------------------------------------------------------------------------

def _load_pd2_info(report):
    """Load PD2 DLL PE info (using PREFERRED base from PE, not runtime base)."""
    pd2_info = {}
    for dll in PD2_DLLS:
        for m in report["modules"]:
            if m["name"].lower() == dll:
                path = os.path.join(BACKUP_DIR, m["name"])
                if os.path.isfile(path):
                    with open(path, "rb") as f:
                        raw = f.read()
                    pe = pefile.PE(path, fast_load=True)
                    pe.parse_data_directories(
                        directories=[
                            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"],
                        ]
                    )
                    pref_base = pe.OPTIONAL_HEADER.ImageBase
                    reloc_set = get_reloc_set(pe)
                    data_secs = get_data_sections(pe)
                    code_secs = get_code_sections(pe)
                    iat_map, iat_range = get_iat_map(pe)
                    pd2_info[dll] = {
                        "pe": pe,
                        "raw": raw,
                        "pref_base": pref_base,
                        "size": m["size"],
                        "name": m["name"],
                        "relocs": reloc_set,
                        "data_secs": data_secs,
                        "code_secs": code_secs,
                        "iat_map": iat_map,
                        "iat_range": iat_range,
                    }
                    log.info(f"  Loaded {m['name']}: preferred=0x{pref_base:08X}, "
                             f"{len(reloc_set)} relocs, {len(data_secs)} data sections, "
                             f"{len(iat_map)} IAT entries")
                break
    return pd2_info


# ---------------------------------------------------------------------------
# Ground truth .data patching
# ---------------------------------------------------------------------------

GROUND_TRUTH_DIRS = [
    r"C:\tmp\pd2_ground_truth_v2",    # navigate_and_dump_v2.py output
]

# DLLs whose .data sections to patch from ground truth
GROUND_TRUTH_TARGET_DLLS = ["D2CLIENT.dll", "D2COMMON.dll", "D2GAME.dll"]


def _find_gt_dispatch_functions(mod_info):
    """Scan ground truth .data to find PD2 function pointers in vanilla dispatch tables.

    Returns {target_dll_lower: [(pd2_dll_lower, pd2_func_rva), ...]}
    These are PD2 functions that PD2's runtime init wrote into vanilla .data sections
    (e.g., skill/item dispatch tables) but weren't reached by recursive transplant
    because they're referenced via function pointers, not CALL/JMP instructions.
    """
    gt_dir = None
    for d in GROUND_TRUTH_DIRS:
        if os.path.isfile(os.path.join(d, "manifest.json")):
            gt_dir = d
            break
    if gt_dir is None:
        return {}

    # Find PD2 DLL runtime bases and section ranges
    pd2_dlls_info = {}  # dll_lower -> (runtime_base, text_start_rva, text_end_rva)
    for dll_name in PD2_DLLS:
        mi = mod_info.get(dll_name)
        if not mi:
            continue
        # Load PE to get .text section bounds
        backup_dir = os.path.dirname(BACKUP_DIR.rstrip('/\\'))
        pe_path = os.path.join(backup_dir, mi["name"])
        if not os.path.isfile(pe_path):
            pe_path = os.path.join(BACKUP_DIR, mi["name"])
        if not os.path.isfile(pe_path):
            continue
        try:
            pe = pefile.PE(pe_path, fast_load=True)
            for sec in pe.sections:
                name = sec.Name.rstrip(b'\x00').decode('ascii', errors='replace')
                if name == '.text':
                    pd2_dlls_info[dll_name] = (
                        mi["base"],
                        sec.VirtualAddress,
                        sec.VirtualAddress + sec.Misc_VirtualSize,
                    )
                    break
            pe.close()
        except Exception:
            continue

    result = {}  # target_dll_lower -> [(pd2_dll_lower, pd2_func_rva)]

    for target_dll in GROUND_TRUTH_TARGET_DLLS:
        target_lower = target_dll.lower()
        gt_bin = os.path.join(gt_dir, f"{target_dll}__data.bin")
        gt_json_path = os.path.join(gt_dir, f"{target_dll}__data.json")
        if not os.path.isfile(gt_bin) or not os.path.isfile(gt_json_path):
            continue

        with open(gt_bin, "rb") as f:
            gt_data = f.read()
        with open(gt_json_path) as f:
            gt_meta = json.load(f)
        gt_base = int(gt_meta["base"], 16)

        # Load vanilla PE to get .data section and relocs
        vanilla_path = os.path.join(BACKUP_DIR, target_dll)
        if not os.path.isfile(vanilla_path):
            continue
        pe = pefile.PE(vanilla_path, fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]
        ])
        img_base = pe.OPTIONAL_HEADER.ImageBase
        soi = pe.OPTIONAL_HEADER.SizeOfImage

        data_sec = None
        for sec in pe.sections:
            name = sec.Name.rstrip(b'\x00').decode('ascii', errors='replace')
            if name == ".data":
                data_sec = sec
                break
        if data_sec is None:
            pe.close()
            continue

        data_rva = data_sec.VirtualAddress
        data_fo = data_sec.PointerToRawData
        raw_size = data_sec.SizeOfRawData

        reloc_set = set()
        if hasattr(pe, 'DIRECTORY_ENTRY_BASERELOC'):
            for rb in pe.DIRECTORY_ENTRY_BASERELOC:
                for entry in rb.entries:
                    if entry.type == pefile.RELOCATION_TYPE['IMAGE_REL_BASED_HIGHLOW']:
                        reloc_set.add(entry.rva)

        # Load vanilla .data for comparison
        vanilla_data = pe.get_data(data_rva, raw_size)
        rebase_delta = gt_base - img_base

        compare_len = min(raw_size, len(gt_data))
        dispatch_funcs = []

        for off in range(0, compare_len - 3, 4):
            rva = data_rva + off
            if rva not in reloc_set:
                continue

            v_val = struct.unpack_from("<I", vanilla_data, off)[0]
            gt_val = struct.unpack_from("<I", gt_data, off)[0]
            if v_val == gt_val:
                continue
            if rebase_delta != 0 and gt_val - v_val == rebase_delta:
                continue
            if gt_val == 0:
                continue
            gt_rva_in_target = gt_val - gt_base
            if 0 <= gt_rva_in_target < soi:
                continue

            # Check if it points to a PD2 DLL .text section
            for pd2_dll, (pd2_base, text_start, text_end) in pd2_dlls_info.items():
                if pd2_base <= gt_val < pd2_base + 0x500000:
                    pd2_rva = gt_val - pd2_base
                    if text_start <= pd2_rva < text_end:
                        dispatch_funcs.append((pd2_dll, pd2_rva))
                    break

        pe.close()

        if dispatch_funcs:
            # Deduplicate
            unique = sorted(set(dispatch_funcs))
            result[target_lower] = unique
            log.info(f"  {target_dll}: {len(unique)} GT dispatch functions "
                     f"from {len(set(d for d, _ in unique))} PD2 DLL(s)")

    return result


def _patch_data_from_ground_truth(transplant_maps, pd2_bases, mod_info):
    """Patch vanilla DLL .data sections with PD2 in-game ground truth values.

    PD2's runtime init code writes static values (skill IDs, flags, counts)
    and function table pointers into vanilla DLL .data sections.  The transplant
    copies PD2 code but never runs PD2 init, so these globals stay at their
    on-disk (vanilla) values — causing crashes.

    This function:
    1. Loads ground truth .data dumps (captured from working PD2 in-game)
    2. Compares DWORD-by-DWORD against the output DLL .data section
    3. Patches STATIC_VALUE diffs (small integers, flags) directly
    4. For PD2-modified RELOC_PTR diffs, translates PD2 function addresses
       to .xpat addresses via the transplant map
    """
    gt_dir = None
    for d in GROUND_TRUTH_DIRS:
        manifest = os.path.join(d, "manifest.json")
        if os.path.isfile(manifest):
            gt_dir = d
            break
    if gt_dir is None:
        log.info("  No ground truth data found — skipping .data patching")
        return

    with open(os.path.join(gt_dir, "manifest.json")) as f:
        gt_manifest = json.load(f)

    log.info(f"  Ground truth: {gt_dir}")

    # ---------------------------------------------------------------
    # Build GLOBAL cross-DLL address map: PD2 abs addr -> output abs addr
    # Covers both code (.xpat func_map) and data (.xdat range_map)
    # across ALL transplanted vanilla DLLs.
    # ---------------------------------------------------------------
    global_pd2_to_output = {}  # pd2_abs_addr -> output_abs_addr

    for target_dll, tm in transplant_maps.items():
        # Read CURRENT ImageBase from output DLL (may have been rebased)
        out_path = os.path.join(WORK_DIR, target_dll)
        if not os.path.isfile(out_path):
            for f_name in os.listdir(WORK_DIR):
                if f_name.lower() == target_dll.lower():
                    out_path = os.path.join(WORK_DIR, f_name)
                    break
            else:
                continue
        with open(out_path, "rb") as f_bin:
            out_pe = pefile.PE(data=f_bin.read(), fast_load=True)
        out_base = out_pe.OPTIONAL_HEADER.ImageBase
        out_pe.close()

        # Code entries: PD2 function RVA -> .xpat offset
        code_sec_obj = tm["code_sec"]
        xpat_code_rva = tm["code_rva"]
        for (pd2_dll, pd2_func_rva), offset in code_sec_obj.func_map.items():
            pd2_mod = mod_info.get(pd2_dll)
            pd2_dll_base = pd2_mod["base"] if pd2_mod else pd2_bases.get(pd2_dll, 0)
            pd2_abs = pd2_dll_base + pd2_func_rva
            out_abs = out_base + xpat_code_rva + offset
            global_pd2_to_output[pd2_abs] = out_abs

        # Data entries: PD2 data range -> .xdat offset
        data_sec_obj = tm["data_sec"]
        xdat_rva = tm.get("data_rva")
        if xdat_rva and data_sec_obj:
            for (pd2_dll, range_start_rva), (xdat_off, range_size) in data_sec_obj.range_map.items():
                pd2_mod = mod_info.get(pd2_dll)
                pd2_dll_base = pd2_mod["base"] if pd2_mod else pd2_bases.get(pd2_dll, 0)
                # Map each DWORD in the range
                for byte_off in range(0, range_size, 4):
                    pd2_abs = pd2_dll_base + range_start_rva + byte_off
                    out_abs = out_base + xdat_rva + xdat_off + byte_off
                    global_pd2_to_output[pd2_abs] = out_abs

    log.info(f"  Cross-DLL map: {len(global_pd2_to_output)} addresses "
             f"({sum(1 for k in global_pd2_to_output if k not in [0])} code+data)")

    total_static = 0
    total_reloc_all = 0
    total_reloc_resolved = 0

    for dll_name in GROUND_TRUTH_TARGET_DLLS:
        dll_lower = dll_name.lower()

        # Find the output DLL
        work_path = os.path.join(WORK_DIR, dll_name)
        if not os.path.isfile(work_path):
            # Try case-insensitive
            for f in os.listdir(WORK_DIR):
                if f.lower() == dll_lower:
                    work_path = os.path.join(WORK_DIR, f)
                    dll_name = f
                    break
            else:
                continue

        # Load ground truth .data dump
        gt_bin = os.path.join(gt_dir, f"{dll_name}__data.bin")
        gt_json = os.path.join(gt_dir, f"{dll_name}__data.json")
        if not os.path.isfile(gt_bin) or not os.path.isfile(gt_json):
            log.info(f"  {dll_name}: no ground truth .data dump")
            continue

        with open(gt_bin, "rb") as f:
            gt_data = f.read()
        with open(gt_json) as f:
            gt_meta = json.load(f)
        gt_base = int(gt_meta["base"], 16)

        # Load output DLL
        with open(work_path, "rb") as f:
            dll_data = bytearray(f.read())
        pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]
        ])
        img_base = pe.OPTIONAL_HEADER.ImageBase

        # Find .data section
        data_sec = None
        for sec in pe.sections:
            name = sec.Name.rstrip(b'\x00').decode('ascii', errors='replace')
            if name == ".data":
                data_sec = sec
                break
        if data_sec is None:
            pe.close()
            continue

        data_rva = data_sec.VirtualAddress
        data_fo = data_sec.PointerToRawData
        raw_size = data_sec.SizeOfRawData

        # Build reloc set
        reloc_set = set()
        if hasattr(pe, 'DIRECTORY_ENTRY_BASERELOC'):
            for rb in pe.DIRECTORY_ENTRY_BASERELOC:
                for entry in rb.entries:
                    if entry.type == pefile.RELOCATION_TYPE['IMAGE_REL_BASED_HIGHLOW']:
                        reloc_set.add(entry.rva)

        # Compute rebase delta for reloc entries
        rebase_delta = gt_base - img_base
        soi = pe.OPTIONAL_HEADER.SizeOfImage

        compare_len = min(raw_size, len(gt_data))
        static_patches = 0
        reloc_same_dll = 0
        reloc_pd2_resolved = 0
        reloc_pd2_unresolved = 0
        reloc_zeroed = 0

        for off in range(0, compare_len - 3, 4):
            rva = data_rva + off
            fo = data_fo + off

            v_val = struct.unpack_from("<I", dll_data, fo)[0]
            gt_val = struct.unpack_from("<I", gt_data, off)[0]
            if v_val == gt_val:
                continue

            if rva in reloc_set:
                # RELOC_PTR: check if it's just a rebase diff or genuine PD2 mod
                if rebase_delta != 0 and gt_val - v_val == rebase_delta:
                    continue  # Just a rebase diff — Windows handles it

                # GT value is 0: PD2 cleared this pointer
                if gt_val == 0:
                    struct.pack_into("<I", dll_data, fo, 0)
                    reloc_zeroed += 1
                    continue

                # Compute GT RVA within the vanilla DLL
                gt_rva = gt_val - gt_base

                if 0 <= gt_rva < soi:
                    # Points within this same DLL — PD2 rearranged a function
                    # table to use a different existing vanilla function.
                    new_val = img_base + gt_rva
                    struct.pack_into("<I", dll_data, fo, new_val)
                    reloc_same_dll += 1
                elif gt_val in global_pd2_to_output:
                    # Points to transplanted PD2 code or data (any DLL)
                    new_val = global_pd2_to_output[gt_val]
                    struct.pack_into("<I", dll_data, fo, new_val)
                    reloc_pd2_resolved += 1
                else:
                    # Points to PD2 code/data not in our transplant map
                    reloc_pd2_unresolved += 1
            else:
                # Non-reloc value: classify
                if 0x00400000 <= gt_val <= 0x7FFFFFFF:
                    # Looks like a heap/module pointer — skip
                    continue
                # Static value (small integer, flag, counter) — patch directly
                struct.pack_into("<I", dll_data, fo, gt_val)
                static_patches += 1

        pe.close()

        total_reloc = reloc_same_dll + reloc_pd2_resolved + reloc_pd2_unresolved + reloc_zeroed
        if static_patches or total_reloc:
            with open(work_path, "wb") as f:
                f.write(dll_data)
            log.info(f"  {dll_name}: patched {static_patches} static values, "
                     f"{reloc_same_dll} same-dll ptrs, "
                     f"{reloc_pd2_resolved} pd2->xpat/xdat ptrs, "
                     f"{reloc_zeroed} zeroed ptrs "
                     f"({reloc_pd2_unresolved} unresolved)")
        else:
            log.info(f"  {dll_name}: no diffs to patch")

        total_static += static_patches
        total_reloc_all += total_reloc
        total_reloc_resolved += reloc_same_dll + reloc_pd2_resolved + reloc_zeroed

    log.info(f"  Total: {total_static} static patches, "
             f"{total_reloc_resolved}/{total_reloc_all} reloc patches resolved")


# ---------------------------------------------------------------------------
# Helper: load runtime dumps
# ---------------------------------------------------------------------------

def _load_runtime_dumps(pd2_info):
    """Auto-discover and load runtime dumps, sanitize BSS regions."""
    # Load PD2 runtime memory dumps (captures BSS globals initialized by DllMain)
    # Priority: dump_dll_data.py output (auto-discovery) > legacy hardcoded paths
    runtime_dumps = {}

    # Strategy 1: Auto-discover from dump_dll_data.py output directory
    # Searches for manifest.json with per-DLL section dumps
    RUNTIME_DUMP_DIRS = [
        r"C:\tmp\pd2_data_dumps",    # default dump_dll_data.py output
    ]
    for dump_dir in RUNTIME_DUMP_DIRS:
        manifest_path = os.path.join(dump_dir, "manifest.json")
        if not os.path.isfile(manifest_path):
            continue
        with open(manifest_path) as f:
            manifest = json.load(f)
        log.info(f"  Found dump_dll_data manifest: {manifest_path}")

        # Prefer in-game dumps (more globals initialized), fall back to menu
        for phase in ["ingame", "menu"]:
            phase_dir = os.path.join(dump_dir, phase)
            if not os.path.isdir(phase_dir):
                continue
            # Scan for .json metadata files
            for fname in sorted(os.listdir(phase_dir)):
                if not fname.endswith(".json"):
                    continue
                meta_path = os.path.join(phase_dir, fname)
                with open(meta_path) as f:
                    meta = json.load(f)
                dll_name = meta.get("dll", "")
                section_name = meta.get("section", "")
                rva_str = meta.get("rva", "0x0")
                section_rva = int(rva_str, 16)
                bin_name = fname.replace(".json", ".bin")
                bin_path = os.path.join(phase_dir, bin_name)
                if not os.path.isfile(bin_path):
                    continue
                dll_lower = dll_name.lower()
                # Only load if not already loaded (ingame takes priority)
                already_has = False
                if dll_lower in runtime_dumps:
                    for existing in runtime_dumps[dll_lower]:
                        if existing["section_rva"] == section_rva:
                            already_has = True
                            break
                if already_has:
                    continue
                with open(bin_path, "rb") as f:
                    rt_data = f.read()
                if dll_lower not in runtime_dumps:
                    runtime_dumps[dll_lower] = []
                runtime_dumps[dll_lower].append({
                    "data": rt_data,
                    "section_rva": section_rva,
                    "section_name": section_name,
                    "phase": phase,
                })
                log.info(f"  Loaded runtime dump: {dll_name} {section_name} "
                         f"({len(rt_data)} bytes, rva=0x{section_rva:06X}, "
                         f"phase={phase})")

    # Strategy 2: Legacy hardcoded paths (backward compat)
    if not runtime_dumps:
        RUNTIME_DUMP_DIR = r"C:\tmp"
        rt_files = {
            "projectdiablo.dll": [
                ("pd2_runtime_data.bin", 0x2D3000),   # .data section
                ("pd2_runtime_rdata.bin", 0x270000),   # .rdata section
            ],
        }
        for dll_lower, dumps in rt_files.items():
            for filename, section_rva in dumps:
                path = os.path.join(RUNTIME_DUMP_DIR, filename)
                if os.path.isfile(path):
                    with open(path, "rb") as f:
                        rt_data = f.read()
                    if dll_lower not in runtime_dumps:
                        runtime_dumps[dll_lower] = []
                    runtime_dumps[dll_lower].append({
                        "data": rt_data,
                        "section_rva": section_rva,
                    })
                    log.info(f"  Loaded legacy runtime dump: {filename} "
                             f"({len(rt_data)} bytes, rva=0x{section_rva:06X})")
    # Sanitize BSS regions in runtime dumps: keep only relocatable values
    # (code/data pointers that get fixed up by xdat fixups), zero out
    # everything else (stale heap pointers, runtime-specific addresses).
    for dll_lower, dump_list in runtime_dumps.items():
        if dll_lower not in pd2_info:
            continue
        info = pd2_info[dll_lower]
        pe_obj = info["pe"]
        reloc_set = info["relocs"]

        for dump_entry in dump_list:
            sec_rva = dump_entry["section_rva"]
            rt_data = bytearray(dump_entry["data"])

            # Find the PE section to determine BSS boundary
            for sec in pe_obj.sections:
                if sec.VirtualAddress == sec_rva:
                    raw_end_rva = sec_rva + sec.SizeOfRawData
                    virt_end_rva = sec_rva + sec.Misc_VirtualSize
                    bss_start_offset = sec.SizeOfRawData  # offset within dump
                    bss_size = max(0, sec.Misc_VirtualSize - sec.SizeOfRawData)
                    if bss_size > 0:
                        zeroed = 0
                        kept = 0
                        for off in range(bss_start_offset, len(rt_data) - 3, 4):
                            rva = sec_rva + off
                            if rva in reloc_set:
                                kept += 1
                            else:
                                val = struct.unpack_from("<I", rt_data, off)[0]
                                if val != 0:
                                    struct.pack_into("<I", rt_data, off, 0)
                                    zeroed += 1
                        log.info(f"  Sanitized BSS in {dll_lower} {sec.Name.rstrip(b'\\x00').decode()}: "
                                 f"zeroed {zeroed} non-reloc values, kept {kept} reloc pointers")
                    break

            dump_entry["data"] = bytes(rt_data)

    if runtime_dumps:
        log.info(f"  Runtime dumps loaded for: {', '.join(runtime_dumps.keys())}")
    else:
        log.info("  No runtime dumps found — using static PE data only")

    return runtime_dumps


# ---------------------------------------------------------------------------
# Helper: transplant a single DLL
# ---------------------------------------------------------------------------

def _transplant_single_dll(src_dll, hooks, pd2_info, mod_info, runtime_dumps,
                           gt_dispatch_funcs=None):
    """Process one target DLL: transplant code, fix up references, write output.

    gt_dispatch_funcs: [(pd2_dll_lower, pd2_func_rva), ...] — additional PD2
        functions to transplant (from ground truth dispatch table analysis).

    Returns (result_dict, deferred_reloc_rvas, transplant_map_entry,
    dll_was_written) or (None, None, None, False) if skipped.
    """
    log.info(f"\n{'='*60}")
    log.info(f"  {src_dll} ({len(hooks)} hooks)")
    log.info(f"{'='*60}")

    work_path = os.path.join(WORK_DIR, src_dll)
    if not os.path.isfile(work_path):
        log.warning(f"  Not found, skipping")
        return None, None, None, False

    with open(work_path, "rb") as f:
        dll_data = bytearray(f.read())

    # Target DLL base (where IT loads — used for absolute address fixups)
    target_pe_tmp = pefile.PE(data=bytes(dll_data), fast_load=True)
    target_base = target_pe_tmp.OPTIONAL_HEADER.ImageBase
    target_pe_tmp.close()

    code_sec = CodeSection()
    data_sec = DataSection()
    stats = {"funcs": 0, "data_refs": 0, "max_depth": 0}

    # Recursively transplant each hook target
    for h in hooks:
        tmod = h["tmod"].lower()
        toff = h["toff"]

        log.info(f"  0x{h['rva']:06X} {h['type']} -> {h['tmod']}+0x{toff:06X}")

        recursive_transplant(
            tmod, toff, code_sec, data_sec,
            pd2_info,
            depth=0, stats=stats,
        )

    # Transplant GT dispatch table functions (PD2 functions written into
    # vanilla dispatch tables by PD2's runtime init, not reachable via hooks)
    if gt_dispatch_funcs:
        gt_added = 0
        for pd2_dll, pd2_rva in gt_dispatch_funcs:
            if code_sec.has_func(pd2_dll, pd2_rva):
                continue  # Already transplanted via hooks
            recursive_transplant(
                pd2_dll, pd2_rva, code_sec, data_sec,
                pd2_info,
                depth=0, stats=stats,
            )
            gt_added += 1
        if gt_added:
            log.info(f"  GT dispatch: transplanted {gt_added} additional functions "
                     f"({len(gt_dispatch_funcs) - gt_added} already present)")

    if not code_sec.data:
        log.info(f"  No code to transplant")
        return None, None, None, False

    # Compute address gap to next DLL (needed for size budget)
    next_dll_bases = sorted(set(
        mi["base"] for mi in mod_info.values()
        if mi["base"] > target_base
    ))
    gap = (next_dll_bases[0] - target_base) if next_dll_bases else 0xFFFFFF

    pe_tmp = pefile.PE(data=bytes(dll_data), fast_load=True)
    current_image_size = pe_tmp.OPTIONAL_HEADER.SizeOfImage
    pe_tmp.close()
    available = gap - current_image_size

    # Full-data embedding: for PD2 DLLs with runtime dumps, request
    # the ENTIRE .data section(s) instead of just 256-byte ranges.
    # This captures all runtime-initialized globals that transplanted
    # code may access, eliminating uninitialized-global crashes.
    # Only embed full sections for DLLs that:
    #   1. Have runtime memory dumps available
    #   2. Are actually referenced by transplanted code in this target DLL
    referenced_pd2_dlls = set()
    for (dll_lower, _rva) in code_sec.func_map:
        referenced_pd2_dlls.add(dll_lower)
    for (dll_lower, _rva, _size) in data_sec._pending:
        referenced_pd2_dlls.add(dll_lower)

    for pd2_dll in referenced_pd2_dlls:
        if pd2_dll not in pd2_info:
            continue
        if pd2_dll not in runtime_dumps:
            continue
        # Full embed: request all data sections for this PD2 DLL
        info = pd2_info[pd2_dll]
        data_sec.request_full_data(pd2_dll, info["data_secs"])
        log.info(f"  Full-data embed for {pd2_dll} "
                 f"({len(info['data_secs'])} data sections)")

    # Build data section — merge and copy referenced data ranges
    data_sec.build(
        {k: v["pe"] for k, v in pd2_info.items()},
        {k: v["raw"] for k, v in pd2_info.items()},
        {k: v["data_secs"] for k, v in pd2_info.items()},
        runtime_dumps=runtime_dumps,
    )

    # Iteratively resolve pointer chains within .xdat.
    # Budget: available address space minus overhead for .ximp/.xrel sections.
    # If the code+data already exceeds the available gap, the DLL will be
    # relocated at runtime anyway, so use a generous limit (2 MB) to allow
    # full pointer resolution and avoid unresolved data pointers.
    current_size = len(code_sec.data) + len(data_sec.data)
    nominal_budget = max(0, available - 0x3000)
    if current_size >= nominal_budget:
        deep_budget = 0x200000  # 2 MB — DLL will be relocated anyway
        log.info(f"  Already overflows gap ({current_size} >= {nominal_budget}) "
                 f"— using 2 MB deep budget")
    else:
        deep_budget = nominal_budget
    deep = resolve_data_pointers_deep(
        code_sec, data_sec, pd2_info, max_total_size=deep_budget,
        runtime_dumps=runtime_dumps,
    )
    if deep["new_code"] or deep["new_data"]:
        stats["funcs"] += deep["new_code"]
        log.info(f"  Deep resolve: +{deep['new_code']} code, "
                 f"+{deep['new_data']} data in {deep['iterations']} pass(es) "
                 f"(code={len(code_sec.data)}B, data={len(data_sec.data)}B)")

    log.info(f"  Transplanted {stats['funcs']} functions "
             f"(max depth={stats['max_depth']}, "
             f"data_refs={stats['data_refs']}, "
             f"data_ranges={len(data_sec.range_map)}, "
             f"data_size={len(data_sec.data)}B)")

    # Guarantee at least SENTINEL_RESERVE bytes of file-alignment padding
    # after .xpat VirtualSize.  This ensures the null-deref sentinel can be
    # placed in every DLL (D2COMMON previously had only 0x10 bytes).
    SENTINEL_RESERVE = 0x80  # must match SENTINEL_SIZE in _patch_null_deref_guards
    code_data = bytearray(code_sec.data)
    fa = 0x200  # typical PE file alignment
    vs = len(code_data)
    rs = _align(vs, fa)
    if rs - vs < SENTINEL_RESERVE:
        # Extend code data so that after file-alignment, there's enough padding
        target_vs = rs + fa - SENTINEL_RESERVE  # push VS past current rs boundary
        code_data.extend(b'\xCC' * (target_vs - vs))  # INT3 fill
        log.info(f"  Extended .xpat code from 0x{vs:X} to 0x{len(code_data):X} "
                 f"(+0x{len(code_data)-vs:X} sentinel reserve)")

    code_aligned = _align(len(code_data), 0x1000)
    data_aligned = _align(len(data_sec.data), 0x1000) if data_sec.data else 0
    need = code_aligned + data_aligned

    if data_sec.data and need > available and code_aligned + 0 <= available:
        # Not enough room for separate sections — combine .xpat+.xdat
        combined = bytearray(code_data)
        padding = (16 - (len(combined) % 16)) % 16
        combined.extend(b'\x00' * padding)
        data_offset_in_combined = len(combined)
        combined.extend(data_sec.data)
        # Ensure sentinel reserve padding at end of combined section
        comb_vs = len(combined)
        comb_rs = _align(comb_vs, fa)
        if comb_rs - comb_vs < SENTINEL_RESERVE:
            target_comb_vs = comb_rs + fa - SENTINEL_RESERVE
            combined.extend(b'\x00' * (target_comb_vs - comb_vs))
            log.info(f"  Extended combined section from 0x{comb_vs:X} to "
                     f"0x{len(combined):X} (+0x{len(combined)-comb_vs:X} sentinel reserve)")
        log.info(f"  Combining .xpat+.xdat into single section "
                 f"(gap=0x{available:X}, need=0x{need:X})")
        try:
            dll_data, code_rva = append_section(
                dll_data, b'.xpat\x00\x00\x00', combined,
                characteristics=0xE0000060  # CODE|EXECUTE|READ|WRITE|INITIALIZED_DATA
            )
        except RuntimeError as e:
            log.error(f"  Section append failed: {e}")
            return None, None, None, False
        data_rva = code_rva + data_offset_in_combined
        log.info(f"  .xpat+.xdat at RVA 0x{code_rva:06X} "
                 f"(code={len(code_sec.data)}, data@+0x{data_offset_in_combined:X}={len(data_sec.data)})")
    else:
        # Normal: separate .xpat and .xdat sections
        if need > available:
            log.warning(f"  DLL may overflow address gap "
                        f"(need=0x{need:X}, available=0x{available:X}) — "
                        f"downstream DLLs with relocs will relocate")
        try:
            dll_data, code_rva = append_section(
                dll_data, b'.xpat\x00\x00\x00', code_data,
                characteristics=0xE0000020  # CODE | EXECUTE | READ | WRITE
            )
        except RuntimeError as e:
            log.error(f"  Section append failed: {e}")
            return None, None, None, False

        data_rva = None
        if data_sec.data:
            try:
                dll_data, data_rva = append_section(
                    dll_data, b'.xdat\x00\x00\x00', data_sec.data,
                    characteristics=0xC0000040  # INITIALIZED_DATA | READ | WRITE
                )
                log.info(f"  .xdat section at RVA 0x{data_rva:06X} ({len(data_sec.data)} bytes)")
            except RuntimeError as e:
                log.warning(f"  .xdat section failed: {e}")

        log.info(f"  .xpat section at RVA 0x{code_rva:06X} ({len(code_sec.data)} bytes)")

    # Re-parse for fixups (need IMPORT directory for IAT forwarding)
    target_pe = pefile.PE(data=bytes(dll_data), fast_load=True)
    target_pe.parse_data_directories()
    target_iat_lookup = get_target_iat_lookup(target_pe)

    # Patch hook sites (CALL/JMP from D2 DLL to PD2 DLL -> CALL/JMP to .xpat)
    patched = 0
    for h in hooks:
        tmod = h["tmod"].lower()
        toff = h["toff"]
        hook_rva = h["rva"]

        func_offset = code_sec.get_offset(tmod, toff)
        if func_offset is None:
            continue

        new_target_rva = code_rva + func_offset
        file_off = target_pe.get_offset_from_rva(hook_rva)
        if file_off is None:
            continue

        opcode = dll_data[file_off]
        if opcode not in (0xE8, 0xE9):
            log.warning(f"  Expected E8/E9 at 0x{hook_rva:06X}, got 0x{opcode:02X}")
            continue

        src_addr = target_base + hook_rva
        tgt_addr = target_base + new_target_rva
        rel32 = (tgt_addr - (src_addr + 5)) & 0xFFFFFFFF
        struct.pack_into("<I", dll_data, file_off + 1, rel32)
        patched += 1

    # Fix up internal calls, data references, and IAT references
    fix_stats = fixup_all(
        dll_data, code_rva, code_sec,
        data_rva, data_sec,
        pd2_info, target_base,
        target_pe,
        target_iat_lookup=target_iat_lookup,
    )

    target_pe.close()

    # Inject synthetic imports for missing IAT functions
    fix2 = None
    iat_missing = fix_stats.get('iat_missing', [])
    if iat_missing:
        # Deduplicate
        unique_missing = list(dict.fromkeys(iat_missing))
        log.info(f"  Injecting {len(unique_missing)} synthetic imports...")
        try:
            dll_data, synth_iat = inject_imports(dll_data, unique_missing,
                                                  gap_limit=gap)
            # Second fixup pass: fix the previously-unresolved IAT references
            target_pe2 = pefile.PE(data=bytes(dll_data), fast_load=True)
            target_pe2.parse_data_directories()
            # Merge existing + synthetic IAT lookup
            combined_iat = dict(target_iat_lookup)
            combined_iat.update(synth_iat)

            fix2 = fixup_all(
                dll_data, code_rva, code_sec,
                None, data_sec,  # skip .xdat — already fixed in first pass
                pd2_info, target_base,
                target_pe2,
                target_iat_lookup=combined_iat,
            )
            target_pe2.close()
            fix_stats["iat_fixups"] += fix2.get("iat_fixups", 0)
            fix_stats["iat_missing"] = fix2.get("iat_missing", [])
            log.info(f"  Second pass: {fix2.get('iat_fixups', 0)} additional IAT fixups, "
                     f"{len(fix2.get('iat_missing', []))} still missing")
        except Exception as e:
            log.error(f"  Import injection failed: {e}")
            import traceback; traceback.print_exc()

    # Collect relocation RVAs — defer rebuild_relocs until after
    # inject_tls_directories to avoid reloc/TLS overlap in .xdat
    all_reloc_rvas = list(fix_stats.get("reloc_rvas", []))
    if fix2 is not None:
        all_reloc_rvas.extend(fix2.get("reloc_rvas", []))
    deferred_reloc_rvas = all_reloc_rvas if all_reloc_rvas else None
    if all_reloc_rvas:
        log.info(f"  Deferred reloc rebuild: {len(set(all_reloc_rvas))} new entries")

    # Count remaining unresolved calls
    unresolved = 0
    for (dll_lower, func_rva), func_offset in code_sec.func_map.items():
        if dll_lower not in pd2_info:
            continue
        info = pd2_info[dll_lower]
        fb = read_function_bytes(
            os.path.join(BACKUP_DIR, info["name"]),
            info["pe"], func_rva, MAX_FUNC_SIZE
        )
        if not fb:
            continue
        for call in find_internal_calls(fb, func_rva, info["pref_base"],
                                        info["size"], dll_lower):
            if not code_sec.has_func(dll_lower, call["target_rva"]):
                unresolved += 1

    with open(work_path, "wb") as f:
        f.write(dll_data)

    # Save transplant mappings for PD2 address redirect in post-processing
    transplant_map_entry = {
        "code_sec": code_sec,
        "data_sec": data_sec,
        "code_rva": code_rva,
        "data_rva": data_rva,
        "target_base": target_base,
    }

    iat_still_missing = fix_stats.get('iat_missing', [])
    if iat_still_missing:
        log.warning(f"  Still missing {len(iat_still_missing)} IAT imports")

    log.info(f"  Patched {patched}/{len(hooks)} hooks, "
             f"{fix_stats['call_fixups']} call fixups, "
             f"{fix_stats['data_fixups']} data fixups, "
             f"{fix_stats.get('code_ref_fixups', 0)} code ptr fixups "
             f"({fix_stats.get('code_ref_nulled', 0)} nulled), "
             f"{fix_stats.get('iat_fixups', 0)} IAT fixups, "
             f"{fix_stats.get('xdat_fixups', 0)} xdat ptr fixups "
             f"({fix_stats.get('xdat_unresolved', 0)} unresolved), "
             f"{unresolved} unresolved calls")

    result_dict = {
        "dll": src_dll,
        "hooks": len(hooks),
        "patched": patched,
        "functions_transplanted": stats["funcs"],
        "max_depth": stats["max_depth"],
        "call_fixups": fix_stats["call_fixups"],
        "data_fixups": fix_stats["data_fixups"],
        "data_refs_found": stats["data_refs"],
        "data_ranges": len(data_sec.range_map),
        "unresolved": unresolved,
        "code_section_size": len(code_sec.data),
        "data_section_size": len(data_sec.data),
    }

    return result_dict, deferred_reloc_rvas, transplant_map_entry, True


# ---------------------------------------------------------------------------
# Post-processing private helpers
# ---------------------------------------------------------------------------

def _fix_section_permissions_and_safeseh():
    """Fix section permissions and disable SafeSEH.

    1. Make .reloc writable: game init code clears memory through .reloc
       (up to original SizeOfImage), which needs write access.
    2. Disable SafeSEH: transplanted code may register the safe stub as
       an SEH handler, but it's not in the PE's SafeSEH table.
    """
    for fname in os.listdir(WORK_DIR):
        if not fname.lower().endswith('.dll'):
            continue
        path = os.path.join(WORK_DIR, fname)
        with open(path, "rb") as f:
            dll_data = bytearray(f.read())
        pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        modified = False

        # Make .reloc writable
        for sec in pe.sections:
            if b'.reloc' in sec.Name:
                chars = sec.Characteristics
                if not (chars & 0x80000000):  # IMAGE_SCN_MEM_WRITE
                    sec_hdr_off = sec.get_file_offset()
                    struct.pack_into("<I", dll_data, sec_hdr_off + 36,
                                     chars | 0x80000000)
                    modified = True
                break

        # Disable SafeSEH by zeroing SEHandlerTable and SEHandlerCount
        # in the LOAD_CONFIG directory
        lc_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[10]
        if lc_dd.VirtualAddress and lc_dd.Size:
            lc_off = pe.get_offset_from_rva(lc_dd.VirtualAddress)
            if lc_off is not None and lc_off + 4 <= len(dll_data):
                # Use the struct's own Size field (at offset 0), not the DD Size
                struct_size = struct.unpack_from("<I", dll_data, lc_off)[0]
                # LOAD_CONFIG for 32-bit PE:
                # Offset 64: SEHandlerTable (4 bytes)
                # Offset 68: SEHandlerCount (4 bytes)
                if struct_size >= 72 and lc_off + 72 <= len(dll_data):
                    old_table = struct.unpack_from("<I", dll_data, lc_off + 64)[0]
                    old_count = struct.unpack_from("<I", dll_data, lc_off + 68)[0]
                    if old_table or old_count:
                        struct.pack_into("<I", dll_data, lc_off + 64, 0)
                        struct.pack_into("<I", dll_data, lc_off + 68, 0)
                        modified = True

        pe.close()
        if modified:
            with open(path, "wb") as f:
                f.write(dll_data)


def _fix_seh_handlers():
    """Fix SEH handler registrations in .xpat.

    Transplanted code uses "PUSH handler_addr; MOV EAX, FS:[0]; PUSH EAX"
    to register SEH handlers. The handler address was replaced with the safe stub
    (XOR EAX,EAX; RET -> returns 0 = ExceptionContinueExecution), which causes
    infinite retry loops when the faulting instruction can never succeed.
    Replace with SEH stub (returns 1 = ExceptionContinueSearch).
    """
    log.info(f"\n{'='*60}")
    log.info(f"  SEH HANDLER FIXUP")
    log.info(f"{'='*60}")
    # Pattern: 68 [safe_stub_addr:4] 64 A1 00 00 00 00 50
    #          PUSH safe_stub; MOV EAX, FS:[0]; PUSH EAX
    SEH_PATTERN_SUFFIX = bytes([0x64, 0xA1, 0x00, 0x00, 0x00, 0x00, 0x50])
    for fname in os.listdir(WORK_DIR):
        if not fname.lower().endswith('.dll'):
            continue
        path = os.path.join(WORK_DIR, fname)
        with open(path, "rb") as f:
            dll_data = bytearray(f.read())
        pe = pefile.PE(data=bytes(dll_data), fast_load=True)

        # Find .xpat section
        xpat_sec = None
        for sec in pe.sections:
            if b'.xpat' in sec.Name:
                xpat_sec = sec
                break
        if xpat_sec is None:
            pe.close()
            continue

        image_base = pe.OPTIONAL_HEADER.ImageBase
        safe_stub_abs = image_base + xpat_sec.VirtualAddress + SAFE_STUB_OFFSET
        seh_stub_abs = image_base + xpat_sec.VirtualAddress + SEH_STUB_OFFSET
        safe_stub_bytes = struct.pack("<I", safe_stub_abs)

        # Scan .xpat for PUSH safe_stub; MOV EAX, FS:[0]; PUSH EAX
        xpat_fo = xpat_sec.PointerToRawData
        xpat_end = xpat_fo + xpat_sec.SizeOfRawData
        seh_fixes = 0
        pos = xpat_fo
        while pos < xpat_end - 12:
            if (dll_data[pos] == 0x68
                    and dll_data[pos+1:pos+5] == safe_stub_bytes
                    and dll_data[pos+5:pos+12] == SEH_PATTERN_SUFFIX):
                # Replace safe_stub_addr with seh_stub_addr
                struct.pack_into("<I", dll_data, pos + 1, seh_stub_abs)
                seh_fixes += 1
                pos += 12
            else:
                pos += 1

        pe.close()
        if seh_fixes:
            with open(path, "wb") as f:
                f.write(dll_data)
            log.info(f"  {fname}: fixed {seh_fixes} SEH handler registrations")


def _patch_tls_null_guards():
    """Patch TLS-dependent setter/getter functions in .xpat.

    MSVC CRT __declspec(thread) accessor functions return a pointer to a
    static variable. Without PD2's CRT init, that variable is NULL.
    Add NULL checks to prevent crashes.
    """
    log.info(f"\n{'='*60}")
    log.info(f"  TLS NULL-GUARD PATCH")
    log.info(f"{'='*60}")

    # Pattern 1: TLS setter — writes arg1 to *(*tls_getter())
    #   55 8B EC E8 xx xx xx xx 8B 08 8B 45 08 89 01 5D C3
    # Patched:
    #   55 8B EC E8 xx xx xx xx 8B 08 85 C9 74 05 8B 45 08 89 01 5D C3
    TLS_SETTER_SUFFIX = bytes([0x8B, 0x08, 0x8B, 0x45, 0x08, 0x89, 0x01, 0x5D, 0xC3])
    TLS_SETTER_PATCHED = bytes([0x8B, 0x08, 0x85, 0xC9, 0x74, 0x05,
                                0x8B, 0x45, 0x08, 0x89, 0x01, 0x5D, 0xC3])

    # Pattern 2: TLS getter — reads *(*tls_getter()) -> mov eax, [eax]
    #   55 8B EC E8 xx xx xx xx 8B 00 5D C3
    # Patched (return 0 if NULL):
    #   55 8B EC E8 xx xx xx xx 8B 00 85 C0 74 02 8B 00 5D C3
    #   (but this is 18 bytes, need 12+CC space; simpler: leave 8B 00 and add test)
    # Actually pattern 2 return value: if [eax]=NULL, return NULL (callers should handle)
    # Just skip dereference if [eax]=0:
    #   55 8B EC E8 xx xx xx xx 83 38 00 74 02 8B 00 5D C3
    #   CMP [EAX], 0; JE skip; MOV EAX,[EAX]; skip: POP EBP; RET
    TLS_GETTER_SUFFIX = bytes([0x8B, 0x00, 0x5D, 0xC3])
    TLS_GETTER_PATCHED = bytes([0x83, 0x38, 0x00, 0x74, 0x02, 0x8B, 0x00, 0x5D, 0xC3])

    for fname in os.listdir(WORK_DIR):
        if not fname.lower().endswith('.dll'):
            continue
        path = os.path.join(WORK_DIR, fname)
        with open(path, "rb") as f:
            dll_data = bytearray(f.read())
        pe = pefile.PE(data=bytes(dll_data), fast_load=True)

        xpat_sec = None
        for sec in pe.sections:
            if b'.xpat' in sec.Name:
                xpat_sec = sec
                break
        if xpat_sec is None:
            pe.close()
            continue

        xpat_fo = xpat_sec.PointerToRawData
        xpat_end = xpat_fo + xpat_sec.SizeOfRawData
        setter_fixes = 0
        getter_fixes = 0

        # Scan for TLS setter pattern
        pos = xpat_fo
        while pos < xpat_end - 20:
            # Check for: 55 8B EC E8 ?? ?? ?? ?? [suffix]
            if (dll_data[pos] == 0x55
                    and dll_data[pos+1:pos+3] == b'\x8B\xEC'
                    and dll_data[pos+3] == 0xE8):
                # Check setter suffix at offset +8
                if dll_data[pos+8:pos+8+len(TLS_SETTER_SUFFIX)] == TLS_SETTER_SUFFIX:
                    # Patch: replace suffix with null-guarded version
                    dll_data[pos+8:pos+8+len(TLS_SETTER_PATCHED)] = TLS_SETTER_PATCHED
                    setter_fixes += 1
                    pos += 8 + len(TLS_SETTER_PATCHED)
                    continue
                # Check getter suffix at offset +8
                elif dll_data[pos+8:pos+8+len(TLS_GETTER_SUFFIX)] == TLS_GETTER_SUFFIX:
                    dll_data[pos+8:pos+8+len(TLS_GETTER_PATCHED)] = TLS_GETTER_PATCHED
                    getter_fixes += 1
                    pos += 8 + len(TLS_GETTER_PATCHED)
                    continue
            pos += 1

        pe.close()
        if setter_fixes or getter_fixes:
            with open(path, "wb") as f:
                f.write(dll_data)
            log.info(f"  {fname}: patched {setter_fixes} TLS setters, "
                     f"{getter_fixes} TLS getters with NULL guards")


def _patch_resolution_force_default():
    """Force default resolution in SGD2FreeRes resolution getter.

    The transplanted resolution getter (.xpat function from SGD2FreeRes) has:
      mode 0 -> returns 640x480 (safe)
      mode 1 -> scans complex data structures requiring PD2 CRT init (crashes)
    Pattern: 55 8B EC 56 8B 75 0C 85 F6 75 13 8B 45 08 5E
             C7 00 E0 01 00 00 C7 40 04 80 02 00 00 5D C3
    The JNZ (75 13) at offset 9 skips the default when mode != 0.
    Patch: NOP the JNZ so all modes return 800x600 (D2 LoD default).
    Also patch the immediate values: 480->600 (height) and 640->800 (width).
    Using 640x480 breaks UI: buttons are laid out in 800x600 space but
    D2 mouse mapping clips to ScreenSize, making buttons beyond 640x480
    unreachable.
    """
    log.info(f"\n{'='*60}")
    log.info(f"  SGD2FREERES RESOLUTION FORCE-DEFAULT PATCH")
    log.info(f"{'='*60}")
    RES_GETTER_SIG = bytes([
        0x55, 0x8B, 0xEC, 0x56, 0x8B, 0x75, 0x0C, 0x85, 0xF6,
        0x75, 0x13,  # JNZ +0x13 (skip default)
        0x8B, 0x45, 0x08, 0x5E,
        0xC7, 0x00, 0xE0, 0x01, 0x00, 0x00,  # MOV [EAX], 480
        0xC7, 0x40, 0x04, 0x80, 0x02, 0x00, 0x00,  # MOV [EAX+4], 640
        0x5D, 0xC3,
    ])
    for fname in os.listdir(WORK_DIR):
        if not fname.lower().endswith('.dll'):
            continue
        path = os.path.join(WORK_DIR, fname)
        with open(path, "rb") as f:
            dll_data = bytearray(f.read())
        pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        xpat_sec = None
        for sec in pe.sections:
            if b'.xpat' in sec.Name:
                xpat_sec = sec
                break
        pe.close()
        if xpat_sec is None:
            continue
        xpat_fo = xpat_sec.PointerToRawData
        xpat_end = xpat_fo + xpat_sec.SizeOfRawData
        patched = 0
        pos = xpat_fo
        while pos < xpat_end - len(RES_GETTER_SIG):
            if dll_data[pos:pos + len(RES_GETTER_SIG)] == RES_GETTER_SIG:
                # NOP the JNZ at offset 9 (2 bytes: 75 13 -> 90 90)
                dll_data[pos + 9] = 0x90
                dll_data[pos + 10] = 0x90
                # Patch resolution: 640x480 -> 800x600
                # MOV [EAX], height at offset 15: C7 00 [E0 01 00 00] -> C7 00 [58 02 00 00]
                # Immediate starts at pos+17 (after 2-byte opcode C7 00)
                dll_data[pos + 17] = 0x58
                dll_data[pos + 18] = 0x02
                # MOV [EAX+4], width at offset 21: C7 40 04 [80 02 00 00] -> C7 40 04 [20 03 00 00]
                # Immediate starts at pos+24 (after 3-byte opcode C7 40 04)
                dll_data[pos + 24] = 0x20
                dll_data[pos + 25] = 0x03
                patched += 1
                pos += len(RES_GETTER_SIG)
            else:
                pos += 1
        if patched:
            with open(path, "wb") as f:
                f.write(dll_data)
            log.info(f"  {fname}: forced {patched} resolution getter(s) to default 800x600")


def _patch_null_deref_guards(transplant_maps):
    """Patch NULL dereference guards in .xpat.

    Transplanted PD2 functions read BSS globals from .xdat that are 0 (not
    initialized without PD2). When the code immediately dereferences the
    NULL pointer, it crashes. Fix: replace the zero .xdat values with a
    pointer to a "null sentinel" -- a zero-filled region within .xpat's
    alignment padding. This way, code dereferences a valid pointer to zeros
    instead of dereferencing NULL.

    Returns list of deferred sentinel writes: [(path, sentinel_rva, level2_abs), ...]
    """
    log.info(f"\n{'='*60}")
    log.info(f"  NULL DEREFERENCE GUARD PATCH")
    log.info(f"{'='*60}")
    sentinel_writes = []  # deferred: (path, sentinel_rva, level2_abs)
    for fname in os.listdir(WORK_DIR):
        if not fname.lower().endswith('.dll'):
            continue
        path = os.path.join(WORK_DIR, fname)
        with open(path, "rb") as f:
            dll_data = bytearray(f.read())
        pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        base = pe.OPTIONAL_HEADER.ImageBase

        # Find .xpat and .xdat sections
        xpat_sec = xdat_sec = None
        for s in pe.sections:
            name = s.Name.rstrip(b'\x00').decode()
            if name == '.xpat':
                xpat_sec = s
            elif name == '.xdat':
                xdat_sec = s
        pe.close()
        if not xpat_sec:
            continue

        xpat_rva = xpat_sec.VirtualAddress
        xpat_fo = xpat_sec.PointerToRawData
        xpat_size = xpat_sec.SizeOfRawData

        # Determine .xdat range (might be embedded in .xpat for combined sections)
        if xdat_sec:
            xdat_rva = xdat_sec.VirtualAddress
            xdat_fo = xdat_sec.PointerToRawData
            xdat_vs = xdat_sec.Misc_VirtualSize
            xdat_rs = xdat_sec.SizeOfRawData
        else:
            tm = transplant_maps.get(fname)
            if tm and tm.get("data_rva"):
                xdat_rva = tm["data_rva"]
                xdat_fo = xpat_fo + (xdat_rva - xpat_rva)
                xdat_vs = xpat_sec.Misc_VirtualSize - (xdat_rva - xpat_rva)
                xdat_rs = xpat_size - (xdat_rva - xpat_rva)
            else:
                continue

        xdat_abs_start = base + xdat_rva
        xdat_abs_end = xdat_abs_start + xdat_vs

        # Null sentinel: placed in .xpat padding (NOT .xdat).
        # .xdat may contain the relocated reloc table (rebuild_relocs
        # Strategy 2), so putting the sentinel there risks overlap.
        # .xpat is safe: it only contains transplanted code.
        SENTINEL_SIZE = 0x80  # 128 bytes -- enough for typical struct offsets
        xpat_vs = xpat_sec.Misc_VirtualSize
        xpat_rs = xpat_sec.SizeOfRawData
        available_in_xpat = xpat_rs - xpat_vs
        if available_in_xpat < SENTINEL_SIZE:
            log.info(f"  {fname}: not enough .xpat padding for sentinel "
                     f"(need 0x{SENTINEL_SIZE:X}, have 0x{available_in_xpat:X})")
            continue

        # Place sentinel at aligned offset past .xpat VS
        sentinel_off_in_xpat = (xpat_vs + 15) & ~15
        if xpat_rs - sentinel_off_in_xpat < SENTINEL_SIZE:
            log.info(f"  {fname}: not enough aligned .xpat space for sentinel")
            continue
        sentinel_rva = xpat_rva + sentinel_off_in_xpat
        # Update .xpat VS to include sentinel (so loader maps it)
        new_xpat_vs = sentinel_off_in_xpat + SENTINEL_SIZE
        pe2 = pefile.PE(data=bytes(dll_data), fast_load=True)
        for s2 in pe2.sections:
            if s2.VirtualAddress == xpat_rva:
                vs_off = s2.get_file_offset() + 8
                struct.pack_into('<I', dll_data, vs_off, new_xpat_vs)
                break
        pe2.close()
        # Ensure sentinel region is zeroed
        sentinel_file_off = xpat_fo + sentinel_off_in_xpat
        dll_data[sentinel_file_off:sentinel_file_off + SENTINEL_SIZE] = (
            b'\x00' * SENTINEL_SIZE)

        sentinel_abs = base + sentinel_rva
        # Two-level sentinel: sentinel[0:4] points to sentinel+16 (not
        # itself).  This avoids circular relocation issues.  The level-2
        # region at sentinel+16 is all zeros, satisfying [ptr+N]==0.
        sentinel_level2_rva = sentinel_rva + 16
        sentinel_level2_abs = base + sentinel_level2_rva

        # Scan .xpat for MOV EAX/reg, [.xdat+off] where value is 0,
        # followed by immediate dereference of that register
        patched = 0
        new_reloc_rvas = []
        for i in range(xpat_size - 10):
            b = dll_data[xpat_fo + i]
            addr = None
            reg = None
            mov_len = 0

            if b == 0xA1:  # MOV EAX, [disp32]
                addr = struct.unpack_from('<I', dll_data, xpat_fo + i + 1)[0]
                reg = 0
                mov_len = 5
            elif b == 0x8B:
                modrm = dll_data[xpat_fo + i + 1]
                mod = modrm >> 6
                r = (modrm >> 3) & 7
                rm = modrm & 7
                if mod == 0 and rm == 5:  # MOV reg, [disp32]
                    addr = struct.unpack_from('<I', dll_data, xpat_fo + i + 2)[0]
                    reg = r
                    mov_len = 6

            if addr is None or not (xdat_abs_start <= addr < xdat_abs_end):
                continue
            xdat_val_off = xdat_fo + (addr - xdat_abs_start)
            if xdat_val_off + 4 > len(dll_data):
                continue
            val = struct.unpack_from('<I', dll_data, xdat_val_off)[0]
            if val != 0:
                continue

            # Check next instruction for dereference of register
            ni = xpat_fo + i + mov_len
            if ni + 2 > len(dll_data):
                continue
            nb = dll_data[ni]
            nb2 = dll_data[ni + 1]

            # Skip if already has NULL check
            if nb == 0x85 and nb2 == (0xC0 | (reg << 3) | reg):
                continue
            if nb == 0x83 and nb2 == (0xF8 | reg):
                continue
            if reg == 0 and nb == 0x3D:
                continue

            # Check for dereference
            is_deref = False
            if nb in (0x81, 0x83, 0x8B, 0x89, 0x39, 0x3B):
                if nb2 & 0xC7 == reg:
                    is_deref = True
                elif (nb2 >> 6) == 1 and (nb2 & 7) == reg:
                    is_deref = True
                elif (nb2 >> 6) == 2 and (nb2 & 7) == reg:
                    is_deref = True
            if nb == 0xFF and (nb2 & 0xC7) == (0x30 | reg):
                is_deref = True

            if not is_deref:
                continue

            # Replace the zero .xdat value with pointer to null sentinel
            xdat_value_rva = xdat_rva + (addr - xdat_abs_start)
            struct.pack_into('<I', dll_data, xdat_val_off, sentinel_abs)
            new_reloc_rvas.append(xdat_value_rva)
            patched += 1
            log.debug(f"    Patched .xdat+0x{addr - xdat_abs_start:04X} -> "
                      f"sentinel at 0x{sentinel_abs:08X} "
                      f"(RVA 0x{xpat_rva + i:06X})")

        if patched:
            # Add reloc for sentinel level-1 pointer + all patched .xdat entries.
            # sentinel[0:4] = sentinel_level2_abs needs a reloc so the loader
            # adjusts it to the runtime address.  Level-2 (sentinel+16) is
            # all zeros -- no reloc needed.
            new_reloc_rvas.append(sentinel_rva)  # level-1 pointer reloc
            # Disable any existing reloc entries that fall within the
            # sentinel region -- they could relocate our zeros or pointer.
            dll_data = _disable_relocs_in_range(
                dll_data, sentinel_rva, sentinel_rva + SENTINEL_SIZE)
            dll_data = rebuild_relocs(dll_data, new_reloc_rvas)
            # DON'T write sentinel pointer yet -- the final sort_reloc_blocks
            # may zero-pad the reloc area, overwriting it.  Defer to after sort.
            # Store sentinel_rva (stable) rather than file offset (may shift).
            sentinel_writes.append((path, sentinel_rva, sentinel_level2_abs))
            with open(path, "wb") as f:
                f.write(dll_data)
            log.info(f"  {fname}: redirected {patched} null .xdat pointers to "
                     f"sentinel at RVA 0x{sentinel_rva:06X} "
                     f"(level2 at +16, pointer deferred)")

    return sentinel_writes


# ---------------------------------------------------------------------------
# Post-processing orchestrator
# ---------------------------------------------------------------------------

def _run_post_processing(catalog, transplant_maps, pd2_bases, mod_info,
                         deferred_relocs):
    """Run all 13+ post-processing passes on the work directory."""

    # Post-processing: inject PE TLS directories
    log.info(f"\n{'='*60}")
    log.info(f"  PE TLS DIRECTORY INJECTION")
    log.info(f"{'='*60}")
    inject_tls_directories(WORK_DIR)

    log.info(f"\n{'='*60}")
    log.info(f"  TLS STATIC VARIABLE INITIALIZATION")
    log.info(f"{'='*60}")
    init_tls_static_vars(WORK_DIR)

    # Post-processing: rebuild deferred relocation tables (after TLS injection
    # to avoid reloc data overlapping TLS data in .xdat)
    if deferred_relocs:
        log.info(f"\n{'='*60}")
        log.info(f"  DEFERRED RELOCATION REBUILD")
        log.info(f"{'='*60}")
        for src_dll, reloc_rvas in deferred_relocs.items():
            work_path = os.path.join(WORK_DIR, src_dll)
            with open(work_path, "rb") as f:
                dll_data = bytearray(f.read())
            dll_data = rebuild_relocs(dll_data, reloc_rvas)
            with open(work_path, "wb") as f:
                f.write(dll_data)
            log.info(f"  {src_dll}: rebuilt relocs with {len(set(reloc_rvas))} new entries")

    # Post-processing: redirect PD2 absolute addresses in PATCH hooks to
    # transplanted .xpat/.xdat locations (must run BEFORE revert_all_patch_hooks)
    log.info(f"\n{'='*60}")
    log.info(f"  PD2 ADDRESS PATCH REDIRECT")
    log.info(f"{'='*60}")
    redirect_pd2_addr_patches(WORK_DIR, catalog, transplant_maps, pd2_bases)

    # Post-processing: revert NOP hooks (instruction padding from split instrs)
    # PATCH hooks are KEPT — they modify D2 to work with PD2 data format
    log.info(f"\n{'='*60}")
    log.info(f"  NOP HOOK REVERT")
    log.info(f"{'='*60}")
    revert_all_patch_hooks(WORK_DIR, catalog, orig_dir=BACKUP_DIR)

    # Post-processing: stub .xpat entry points for TLS-dependent PD2 hooks
    log.info(f"\n{'='*60}")
    log.info(f"  TLS-DEPENDENT HOOK STUB")
    log.info(f"{'='*60}")
    stub_tls_dependent_hooks(WORK_DIR, catalog, orig_dir=BACKUP_DIR)

    # Post-processing: revert CALL/JMP hooks with unresolved (garbage) targets
    log.info(f"\n{'='*60}")
    log.info(f"  UNRESOLVED HOOK REVERT")
    log.info(f"{'='*60}")
    revert_unresolved_hooks(WORK_DIR, catalog, orig_dir=BACKUP_DIR)

    # Post-processing: restore NOP'd vanilla code not in the hook catalog.
    # PD2 silently patches .text regions (no catalog entries), replacing
    # instructions with NOP sleds that leave parameter pushes orphaned.
    log.info(f"\n{'='*60}")
    log.info(f"  SILENT NOP PATCH RESTORE")
    log.info(f"{'='*60}")
    restore_nop_patches(WORK_DIR, catalog, orig_dir=BACKUP_DIR)

    # Post-processing: sanitize relocation entries
    log.info(f"\n{'='*60}")
    log.info(f"  RELOCATION SANITIZATION")
    log.info(f"{'='*60}")
    sanitize_relocs(WORK_DIR)

    # Post-processing: add missing relocation entries for DLLs that overflow
    # their address gap.  Old linkers omitted relocs for addresses in section
    # padding; when the transplant forces relocation these addresses break.
    log.info(f"\n{'='*60}")
    log.info(f"  MISSING TEXT RELOCATION SCAN")
    log.info(f"{'='*60}")
    add_missing_text_relocs(WORK_DIR, mod_info)

    # Post-processing: sort relocation blocks by page RVA.
    # Multiple calls to rebuild_relocs (TLS injection, deferred relocs) append
    # blocks in order of invocation, which may leave blocks unsorted.
    # Windows may skip unsorted relocation blocks, breaking DLLs that get
    # relocated (e.g. D2DDraw overflows its address gap).
    log.info(f"\n{'='*60}")
    log.info(f"  RELOCATION BLOCK SORT")
    log.info(f"{'='*60}")
    sort_reloc_blocks(WORK_DIR)

    # Post-processing: rebase DLLs that overflow their address gap.
    # The transplanted .xpat/.xdat sections grow SizeOfImage past the gap
    # between adjacent D2 DLLs.  Rather than relying on Windows to relocate
    # (which applies all reloc entries including potential false positives
    # from add_missing_text_relocs), we pre-apply the relocation delta and
    # update ImageBase so the DLL loads at a non-conflicting address without
    # runtime relocation.
    log.info(f"\n{'='*60}")
    log.info(f"  REBASE OVERFLOWING DLLS")
    log.info(f"{'='*60}")
    rebase_overflowing_dlls(WORK_DIR, mod_info)

    # Post-processing: fix section permissions and disable SafeSEH.
    # 1. Make .reloc writable: game init code clears memory through .reloc
    #    (up to original SizeOfImage), which needs write access.
    # 2. Disable SafeSEH: transplanted code may register the safe stub as
    #    an SEH handler, but it's not in the PE's SafeSEH table.
    _fix_section_permissions_and_safeseh()

    # SEH handler fixup
    _fix_seh_handlers()

    # TLS null-guard patch
    _patch_tls_null_guards()

    # Resolution force-default patch
    _patch_resolution_force_default()

    # Null dereference guard patch
    sentinel_writes = _patch_null_deref_guards(transplant_maps)

    # Final relocation block sort -- sentinel patching and other post-processing
    # steps append unsorted blocks via rebuild_relocs.
    log.info(f"\n{'='*60}")
    log.info(f"  FINAL RELOCATION BLOCK SORT")
    log.info(f"{'='*60}")
    sort_reloc_blocks(WORK_DIR)

    # Write deferred sentinel pointers AFTER the final sort to prevent
    # sort_reloc_blocks' zero-padding from overwriting them.
    for path, sent_rva, sent_l2_abs in sentinel_writes:
        with open(path, "rb") as f:
            dll_data = bytearray(f.read())
        pe_tmp = pefile.PE(data=bytes(dll_data), fast_load=True)
        sent_fo = pe_tmp.get_offset_from_rva(sent_rva)
        pe_tmp.close()
        if sent_fo is not None and sent_fo + 4 <= len(dll_data):
            struct.pack_into('<I', dll_data, sent_fo, sent_l2_abs)
            with open(path, "wb") as f:
                f.write(dll_data)
            log.info(f"  {os.path.basename(path)}: wrote sentinel pointer "
                     f"0x{sent_l2_abs:08X} at RVA 0x{sent_rva:06X} "
                     f"(file offset 0x{sent_fo:X})")

    # Ground truth .data patching: apply PD2 runtime-initialized values
    # (static values + PD2 function table redirects) to vanilla DLL .data.
    # Must run AFTER rebase (ImageBase may have changed) and AFTER all reloc
    # processing (we read the reloc table to classify diffs).
    log.info(f"\n{'='*60}")
    log.info(f"  GROUND TRUTH DATA PATCHING")
    log.info(f"{'='*60}")
    _patch_data_from_ground_truth(transplant_maps, pd2_bases, mod_info)


# ---------------------------------------------------------------------------
# Main orchestrator
# ---------------------------------------------------------------------------

def main():
    with open(REPORT_PATH) as f:
        report = json.load(f)
    with open(CATALOG_PATH) as f:
        catalog = json.load(f)

    # Module info (runtime bases -- used for target D2 DLLs)
    mod_info = {}
    for m in report["modules"]:
        mod_info[m["name"].lower()] = {
            "base": int(m["base_address"], 16),
            "size": m["size"],
            "name": m["name"],
        }

    _setup_work_dir()

    pd2_info = _load_pd2_info(report)
    runtime_dumps = _load_runtime_dumps(pd2_info)

    # Group hooks by source D2 DLL
    hooks_by_source = defaultdict(list)
    for h in catalog:
        if h["type"] not in ("JMP", "CALL"):
            continue
        tmod = h.get("tmod")
        if not tmod or tmod.lower() not in PD2_DLLS:
            continue
        if h["src"].lower() in SKIP_TRANSPLANT_DLLS:
            continue
        hooks_by_source[h["src"]].append(h)

    # Identify GT dispatch table functions (PD2 functions written into vanilla
    # .data dispatch tables by PD2's runtime init code, not reachable via hooks)
    log.info(f"\n{'='*60}")
    log.info(f"  GROUND TRUTH DISPATCH TABLE SCAN")
    log.info(f"{'='*60}")
    gt_dispatch_by_target = _find_gt_dispatch_functions(mod_info)

    total_funcs = 0
    total_call_fixups = 0
    total_data_fixups = 0
    results = []
    deferred_relocs = {}  # src_dll -> [reloc_rvas] -- rebuilt after TLS injection
    transplant_maps = {}  # src_dll -> {code_sec, data_sec, code_rva, data_rva}

    for src_dll, hooks in sorted(hooks_by_source.items()):
        gt_funcs = gt_dispatch_by_target.get(src_dll.lower(), [])
        result_dict, deferred_reloc_rvas, transplant_map_entry, written = \
            _transplant_single_dll(src_dll, hooks, pd2_info, mod_info,
                                   runtime_dumps,
                                   gt_dispatch_funcs=gt_funcs)

        if result_dict is None:
            continue

        if deferred_reloc_rvas:
            deferred_relocs[src_dll] = deferred_reloc_rvas

        transplant_maps[src_dll] = transplant_map_entry

        total_funcs += result_dict["functions_transplanted"]
        total_call_fixups += result_dict["call_fixups"]
        total_data_fixups += result_dict["data_fixups"]
        results.append(result_dict)

    # Save PD2 preferred bases before cleanup (needed for post-processing)
    pd2_bases = {dll: info["pref_base"] for dll, info in pd2_info.items()}

    # Cleanup
    for info in pd2_info.values():
        info["pe"].close()

    _run_post_processing(catalog, transplant_maps, pd2_bases, mod_info,
                         deferred_relocs)

    # Summary
    log.info(f"\n{'='*60}")
    log.info(f"  RECURSIVE TRANSPLANT v2 SUMMARY")
    log.info(f"{'='*60}")
    total_unresolved = 0
    total_data_refs = 0
    for r in results:
        log.info(f"  {r['dll']:<25s} {r['patched']}/{r['hooks']} hooks, "
                 f"{r['functions_transplanted']} funcs (depth={r['max_depth']}), "
                 f"{r['data_fixups']}/{r['data_refs_found']} data fixups, "
                 f"{r['unresolved']} unresolved")
        total_unresolved += r["unresolved"]
        total_data_refs += r["data_refs_found"]
    log.info(f"  Total: {total_funcs} functions, "
             f"{total_call_fixups} call fixups, "
             f"{total_data_fixups}/{total_data_refs} data fixups, "
             f"{total_unresolved} unresolved")
    log.info(f"  Output: {WORK_DIR}")

    with open(os.path.join(TRANSPLANT_DIR, "transplant_v2_results.json"), "w") as f:
        json.dump(results, f, indent=2)


if __name__ == "__main__":
    main()
