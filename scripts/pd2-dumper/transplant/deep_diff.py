"""Deep ground-truth differ for transplanted DLLs.

Compares every byte of transplanted output against PD2 runtime memory dumps,
classifying each difference as expected (hook, relocation) or unexpected (bug).

Usage:
    python deep_diff.py                          # diff all transplanted DLLs
    python deep_diff.py --dll D2COMMON.dll       # single DLL
    python deep_diff.py --json                   # machine-readable
    python deep_diff.py --show-unexpected         # only show bugs
"""

from __future__ import annotations
import argparse
import json
import os
import struct
import sys
from collections import defaultdict
from dataclasses import dataclass, field

import pefile

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
WORK_DIR = os.path.join(SCRIPT_DIR, "output_v2")
OUTPUT_DIR = os.path.join(os.path.dirname(SCRIPT_DIR), "output_exe")
CATALOG_PATH = os.path.join(OUTPUT_DIR, "_metadata", "hook_catalog.json")
BACKUP_DIR = r"C:\Diablo2\ProjectD2_backup"
GT_DIR = r"C:\tmp\pd2_ground_truth_v2"

TRANSPLANTED_DLLS = {"d2client.dll", "d2common.dll", "d2game.dll",
                     "d2multi.dll", "d2win.dll"}

PD2_BASE_LOW = 0x10000000
PD2_BASE_HIGH = 0x10500000


@dataclass
class Diff:
    offset: int       # offset within section
    rva: int          # RVA in output DLL
    section: str      # section name
    our_val: int      # value in transplanted DLL
    gt_val: int       # value in ground truth
    category: str     # classification


@dataclass
class SectionDiff:
    dll: str
    section: str
    total_bytes: int
    diffs: list[Diff] = field(default_factory=list)
    categories: dict = field(default_factory=lambda: defaultdict(int))

    def add(self, d: Diff):
        self.diffs.append(d)
        self.categories[d.category] += 1


def _load_gt_section(dll_name: str, section: str):
    """Load ground truth binary dump + metadata for a section."""
    # Try exact name match then case variations
    for case_name in [dll_name, dll_name.upper(), dll_name.lower()]:
        json_path = os.path.join(GT_DIR, f"{case_name}__{section}.json")
        bin_path = os.path.join(GT_DIR, f"{case_name}__{section}.bin")
        if os.path.exists(json_path) and os.path.exists(bin_path):
            with open(json_path) as f:
                meta = json.load(f)
            with open(bin_path, "rb") as f:
                data = f.read()
            return meta, data
    return None, None


def _load_gt_manifest():
    """Load ground truth manifest for DLL base addresses."""
    path = os.path.join(GT_DIR, "manifest.json")
    if not os.path.exists(path):
        return {}
    with open(path) as f:
        return json.load(f)


def _build_hook_coverage(catalog: list[dict], dll_name: str):
    """Build set of (rva, size) ranges covered by hooks in this DLL."""
    coverage = {}  # rva -> size
    for h in catalog:
        if h["src"].lower() != dll_name.lower():
            continue
        rva = h["rva"]
        sz = h["sz"]
        coverage[rva] = max(coverage.get(rva, 0), sz)
    return coverage


def _in_hook_range(rva: int, hook_coverage: dict) -> bool:
    """Check if an RVA falls within any hook's modified range."""
    for hook_rva, hook_sz in hook_coverage.items():
        if hook_rva <= rva < hook_rva + hook_sz:
            return True
    return False


def _build_reloc_set(dll_data: bytes, pe: pefile.PE) -> set:
    """Build set of RVAs that have HIGHLOW reloc entries."""
    reloc_rvas = set()
    reloc_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    reloc_rva = reloc_dd.VirtualAddress
    reloc_size = reloc_dd.Size
    if reloc_rva == 0 or reloc_size == 0:
        return reloc_rvas

    reloc_off = pe.get_offset_from_rva(reloc_rva)
    if reloc_off is None:
        return reloc_rvas

    pos = reloc_off
    end = reloc_off + reloc_size
    while pos + 8 <= end and pos + 8 <= len(dll_data):
        page_rva, block_size = struct.unpack_from("<II", dll_data, pos)
        if block_size < 8:
            break
        num_entries = (block_size - 8) // 2
        for i in range(num_entries):
            entry_off = pos + 8 + i * 2
            if entry_off + 2 > len(dll_data):
                break
            val = struct.unpack_from("<H", dll_data, entry_off)[0]
            rtype = val >> 12
            offset = val & 0xFFF
            if rtype == 3:
                reloc_rvas.add(page_rva + offset)
        pos += block_size
    return reloc_rvas


# -------------------------------------------------------------------------
# .text section diff
# -------------------------------------------------------------------------
def diff_text_section(dll_data: bytes, pe: pefile.PE, dll_name: str,
                      gt_data: bytes, gt_base: int,
                      hook_coverage: dict, reloc_set: set) -> SectionDiff:
    """Compare .text section byte-by-byte against ground truth."""
    image_base = pe.OPTIONAL_HEADER.ImageBase

    # Find .text section
    text_sec = None
    for sec in pe.sections:
        sname = sec.Name.rstrip(b'\x00').decode('ascii', errors='replace')
        if sname == '.text':
            text_sec = sec
            break
    if not text_sec:
        return SectionDiff(dll_name, ".text", 0)

    text_off = text_sec.PointerToRawData
    text_rva = text_sec.VirtualAddress
    text_size = min(text_sec.Misc_VirtualSize, text_sec.SizeOfRawData,
                    len(gt_data))

    result = SectionDiff(dll_name, ".text", text_size)

    # Compare DWORD-aligned for efficiency
    for offset in range(0, text_size - 3, 4):
        file_pos = text_off + offset
        if file_pos + 4 > len(dll_data):
            break

        our_val = struct.unpack_from("<I", dll_data, file_pos)[0]
        gt_val = struct.unpack_from("<I", gt_data, offset)[0]

        if our_val == gt_val:
            continue

        rva = text_rva + offset

        # Classify the difference
        if _in_hook_range(rva, hook_coverage):
            category = "expected_hook"
        elif rva in reloc_set:
            # Check if same RVA after relocation adjustment
            our_rva_val = our_val - image_base if our_val >= image_base else our_val
            gt_rva_val = gt_val - gt_base if gt_val >= gt_base else gt_val
            if our_rva_val == gt_rva_val:
                category = "expected_reloc_delta"
            else:
                category = "UNEXPECTED_text"
        else:
            # Check byte-by-byte for partial hook overlap
            any_hook = False
            for b in range(4):
                if _in_hook_range(rva + b, hook_coverage):
                    any_hook = True
                    break
            if any_hook:
                category = "expected_hook_partial"
            else:
                category = "UNEXPECTED_text"

        result.add(Diff(offset, rva, ".text", our_val, gt_val, category))

    return result


# -------------------------------------------------------------------------
# .data section diff
# -------------------------------------------------------------------------
def diff_data_section(dll_data: bytes, pe: pefile.PE, dll_name: str,
                      gt_data: bytes, gt_base: int,
                      hook_coverage: dict, reloc_set: set) -> SectionDiff:
    """Compare .data section against ground truth, classify differences."""
    image_base = pe.OPTIONAL_HEADER.ImageBase
    size_of_image = pe.OPTIONAL_HEADER.SizeOfImage

    # Find .data section
    data_sec = None
    for sec in pe.sections:
        sname = sec.Name.rstrip(b'\x00').decode('ascii', errors='replace')
        if sname == '.data':
            data_sec = sec
            break
    if not data_sec:
        return SectionDiff(dll_name, ".data", 0)

    data_off = data_sec.PointerToRawData
    data_rva = data_sec.VirtualAddress
    data_size = min(data_sec.Misc_VirtualSize, data_sec.SizeOfRawData,
                    len(gt_data))

    result = SectionDiff(dll_name, ".data", data_size)

    for offset in range(0, data_size - 3, 4):
        file_pos = data_off + offset
        if file_pos + 4 > len(dll_data):
            break

        our_val = struct.unpack_from("<I", dll_data, file_pos)[0]
        gt_val = struct.unpack_from("<I", gt_data, offset)[0]

        if our_val == gt_val:
            continue

        rva = data_rva + offset

        # Classify
        if _in_hook_range(rva, hook_coverage):
            category = "expected_hook"
        elif rva in reloc_set:
            # Both are pointers — check if same RVA
            our_rva_val = our_val - image_base if image_base <= our_val < image_base + size_of_image else None
            gt_rva_val = gt_val - gt_base if gt_base <= gt_val < gt_base + size_of_image else None
            if our_rva_val is not None and gt_rva_val is not None and our_rva_val == gt_rva_val:
                category = "expected_reloc_delta"
            elif PD2_BASE_LOW <= gt_val < PD2_BASE_HIGH:
                # GT points to PD2 code — should have been transplanted
                if our_val == 0:
                    category = "UNRESOLVED_pd2_ptr_null"
                elif image_base <= our_val < image_base + size_of_image:
                    category = "resolved_pd2_ptr"  # redirected to .xpat/.xdat
                else:
                    category = "UNRESOLVED_pd2_ptr"
            elif gt_val != 0 and our_val == 0:
                category = "MISSING_gt_value"
            elif our_val != 0 and gt_val == 0:
                category = "extra_value"
            else:
                category = "UNEXPECTED_data"
        else:
            # Non-relocated value difference
            if gt_val != 0 and our_val == 0:
                category = "MISSING_static_value"
            elif gt_val == 0 and our_val != 0:
                category = "extra_static_value"
            else:
                category = "UNEXPECTED_static"

        result.add(Diff(offset, rva, ".data", our_val, gt_val, category))

    return result


# -------------------------------------------------------------------------
# Backup DLL comparison (vanilla vs output .text)
# -------------------------------------------------------------------------
def diff_against_backup(dll_data: bytes, pe: pefile.PE, dll_name: str,
                        hook_coverage: dict) -> SectionDiff:
    """Compare .text against vanilla backup to find unexpected modifications."""
    backup_path = os.path.join(BACKUP_DIR, dll_name)
    if not os.path.exists(backup_path):
        return SectionDiff(dll_name, ".text_vs_backup", 0)

    with open(backup_path, "rb") as f:
        backup_data = f.read()

    try:
        backup_pe = pefile.PE(data=backup_data, fast_load=True)
    except pefile.PEFormatError:
        return SectionDiff(dll_name, ".text_vs_backup", 0)

    # Find .text in both
    our_text = None
    for sec in pe.sections:
        if sec.Name.rstrip(b'\x00') == b'.text':
            our_text = sec
            break

    bak_text = None
    for sec in backup_pe.sections:
        if sec.Name.rstrip(b'\x00') == b'.text':
            bak_text = sec
            break

    if not our_text or not bak_text:
        backup_pe.close()
        return SectionDiff(dll_name, ".text_vs_backup", 0)

    our_off = our_text.PointerToRawData
    bak_off = bak_text.PointerToRawData
    text_rva = our_text.VirtualAddress
    size = min(our_text.Misc_VirtualSize, bak_text.Misc_VirtualSize,
               our_text.SizeOfRawData, bak_text.SizeOfRawData)

    result = SectionDiff(dll_name, ".text_vs_backup", size)

    for offset in range(0, size - 3, 4):
        our_pos = our_off + offset
        bak_pos = bak_off + offset
        if our_pos + 4 > len(dll_data) or bak_pos + 4 > len(backup_data):
            break

        our_val = struct.unpack_from("<I", dll_data, our_pos)[0]
        bak_val = struct.unpack_from("<I", backup_data, bak_pos)[0]

        if our_val == bak_val:
            continue

        rva = text_rva + offset

        if _in_hook_range(rva, hook_coverage):
            category = "expected_hook"
        else:
            # Check partial overlap
            any_hook = False
            for b in range(4):
                if _in_hook_range(rva + b, hook_coverage):
                    any_hook = True
                    break
            if any_hook:
                category = "expected_hook_partial"
            else:
                category = "UNEXPECTED_modification"

        result.add(Diff(offset, rva, ".text", our_val, bak_val, category))

    backup_pe.close()
    return result


# =========================================================================
# Main
# =========================================================================
def diff_dll(dll_path: str, catalog: list[dict],
             gt_manifest: dict) -> list[SectionDiff]:
    dll_name = os.path.basename(dll_path)

    with open(dll_path, "rb") as f:
        dll_data = f.read()

    try:
        pe = pefile.PE(data=dll_data, fast_load=True)
    except pefile.PEFormatError:
        return []

    pe.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"],
    ])

    hook_coverage = _build_hook_coverage(catalog, dll_name)
    reloc_set = _build_reloc_set(dll_data, pe)

    gt_base = 0
    dll_bases = gt_manifest.get("dlls", {})
    for dname, base_str in dll_bases.items():
        if dname.lower() == dll_name.lower():
            gt_base = int(base_str, 16)
            break

    results = []

    # .text vs ground truth
    gt_meta, gt_text = _load_gt_section(dll_name, "text")
    if gt_text:
        r = diff_text_section(dll_data, pe, dll_name, gt_text, gt_base,
                              hook_coverage, reloc_set)
        results.append(r)

    # .data vs ground truth
    gt_meta, gt_data = _load_gt_section(dll_name, "data")
    if gt_data:
        r = diff_data_section(dll_data, pe, dll_name, gt_data, gt_base,
                              hook_coverage, reloc_set)
        results.append(r)

    # .text vs vanilla backup
    r = diff_against_backup(dll_data, pe, dll_name, hook_coverage)
    if r.total_bytes > 0:
        results.append(r)

    pe.close()
    return results


def print_report(all_results: list[list[SectionDiff]], show_unexpected: bool):
    for dll_results in all_results:
        for sd in dll_results:
            total_diffs = len(sd.diffs)
            unexpected = sum(1 for d in sd.diffs
                           if d.category.startswith("UNEXPECTED")
                           or d.category.startswith("UNRESOLVED")
                           or d.category.startswith("MISSING"))

            print(f"\n{'='*70}")
            print(f"  {sd.dll} {sd.section}: {sd.total_bytes:,} bytes, "
                  f"{total_diffs} diffs ({unexpected} concerning)")
            print(f"{'='*70}")

            # Category summary
            for cat, count in sorted(sd.categories.items()):
                marker = "  >>>" if (cat.startswith("UNEXPECTED") or
                                     cat.startswith("UNRESOLVED") or
                                     cat.startswith("MISSING")) else "     "
                print(f"{marker} {cat}: {count}")

            # Show concerning diffs
            concerning = [d for d in sd.diffs
                         if d.category.startswith("UNEXPECTED")
                         or d.category.startswith("UNRESOLVED")
                         or d.category.startswith("MISSING")]

            if concerning:
                print(f"\n  Concerning diffs (first 20):")
                for d in concerning[:20]:
                    print(f"    RVA 0x{d.rva:06X} [{d.category}]: "
                          f"ours=0x{d.our_val:08X} gt=0x{d.gt_val:08X}")
                if len(concerning) > 20:
                    print(f"    ... and {len(concerning) - 20} more")

            if not show_unexpected:
                # Show a few expected diffs for context
                expected = [d for d in sd.diffs if d.category.startswith("expected")]
                if expected and len(expected) <= 5:
                    print(f"\n  Expected diffs (sample):")
                    for d in expected[:3]:
                        print(f"    RVA 0x{d.rva:06X} [{d.category}]: "
                              f"ours=0x{d.our_val:08X} gt=0x{d.gt_val:08X}")


def main():
    parser = argparse.ArgumentParser(description="Deep ground-truth diff")
    parser.add_argument("--dll", help="Diff single DLL")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--show-unexpected", action="store_true",
                        help="Only show unexpected/concerning diffs")
    parser.add_argument("--work-dir", default=WORK_DIR)
    args = parser.parse_args()

    # Load catalog
    catalog = []
    if os.path.exists(CATALOG_PATH):
        with open(CATALOG_PATH) as f:
            catalog = json.load(f)
        print(f"Loaded {len(catalog)} hook catalog entries")

    gt_manifest = _load_gt_manifest()
    if not gt_manifest:
        print(f"WARNING: No ground truth manifest at {GT_DIR}/manifest.json")

    # Collect DLLs
    if args.dll:
        dll_paths = [os.path.join(args.work_dir, args.dll)]
    else:
        dll_paths = []
        for fname in sorted(os.listdir(args.work_dir)):
            if fname.lower() in TRANSPLANTED_DLLS:
                dll_paths.append(os.path.join(args.work_dir, fname))

    all_results = []
    for dll_path in dll_paths:
        if not os.path.exists(dll_path):
            print(f"SKIP: {dll_path}")
            continue
        print(f"\nDiffing {os.path.basename(dll_path)}...")
        results = diff_dll(dll_path, catalog, gt_manifest)
        all_results.append(results)

    if args.json:
        output = []
        for dll_results in all_results:
            for sd in dll_results:
                output.append({
                    "dll": sd.dll,
                    "section": sd.section,
                    "total_bytes": sd.total_bytes,
                    "total_diffs": len(sd.diffs),
                    "categories": dict(sd.categories),
                    "concerning": [
                        {"rva": f"0x{d.rva:06X}", "category": d.category,
                         "ours": f"0x{d.our_val:08X}", "gt": f"0x{d.gt_val:08X}"}
                        for d in sd.diffs
                        if d.category.startswith("UNEXPECTED")
                        or d.category.startswith("UNRESOLVED")
                        or d.category.startswith("MISSING")
                    ][:50],
                })
        print(json.dumps(output, indent=2))
    else:
        print_report(all_results, args.show_unexpected)

    # Summary
    total_concerning = 0
    for dll_results in all_results:
        for sd in dll_results:
            total_concerning += sum(1 for d in sd.diffs
                                   if d.category.startswith("UNEXPECTED")
                                   or d.category.startswith("UNRESOLVED")
                                   or d.category.startswith("MISSING"))
    print(f"\n{'='*70}")
    print(f"  TOTAL CONCERNING DIFFS: {total_concerning}")
    print(f"{'='*70}")
    return 1 if total_concerning > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
