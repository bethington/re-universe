"""Static validator for transplanted DLLs — runs before deployment.

Checks PE structure, relocation integrity, hook consistency, cross-DLL
references, and null pointer safety without ever launching the game.

Usage:
    python validate_transplant.py                    # validate output_v2/
    python validate_transplant.py --dll D2COMMON.dll # single DLL
    python validate_transplant.py --json             # machine-readable output
"""

from __future__ import annotations
import argparse
import json
import os
import struct
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

import pefile

# ---------------------------------------------------------------------------
# Paths (match transplant_v2/config.py)
# ---------------------------------------------------------------------------
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
WORK_DIR = os.path.join(SCRIPT_DIR, "output_v2")
OUTPUT_DIR = os.path.join(os.path.dirname(SCRIPT_DIR), "output_exe")
CATALOG_PATH = os.path.join(OUTPUT_DIR, "_metadata", "hook_catalog.json")
REPORT_PATH = os.path.join(OUTPUT_DIR, "_metadata", "dump_report.json")
RESULTS_PATH = os.path.join(SCRIPT_DIR, "transplant_v2_results.json")
BACKUP_DIR = r"C:\Diablo2\ProjectD2_backup"

# Transplanted DLLs (the 5 that receive .xpat/.xdat sections)
TRANSPLANTED_DLLS = {"d2client.dll", "d2common.dll", "d2game.dll",
                     "d2multi.dll", "d2win.dll"}

# PD2 address range
PD2_BASE_LOW = 0x10000000
PD2_BASE_HIGH = 0x10500000

# Original D2 DLL preferred bases (pre-rebase)
VANILLA_D2_BASES = {
    "d2client.dll": 0x6FAB0000,
    "d2common.dll": 0x6FD50000,
    "d2game.dll":   0x6FC20000,
    "d2win.dll":    0x6F8E0000,
    "d2multi.dll":  0x6F9D0000,
    "d2launch.dll": 0x6FA40000,
    "d2gfx.dll":    0x6FA80000,
    "storm.dll":    0x6FBF0000,
    "fog.dll":      0x6FF50000,
    "d2cmp.dll":    0x6FE10000,
    "d2lang.dll":   0x6FC00000,
    "d2sound.dll":  0x6F9B0000,
}


@dataclass
class Issue:
    severity: str   # "ERROR", "WARN", "INFO"
    check: str      # check name
    message: str
    rva: Optional[int] = None
    detail: Optional[str] = None


@dataclass
class DLLReport:
    dll: str
    issues: list[Issue] = field(default_factory=list)

    @property
    def errors(self):
        return [i for i in self.issues if i.severity == "ERROR"]

    @property
    def warnings(self):
        return [i for i in self.issues if i.severity == "WARN"]


def _parse_reloc_table(dll_data: bytes, pe: pefile.PE):
    """Parse relocation table into list of (rva, type) tuples."""
    reloc_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    reloc_rva = reloc_dd.VirtualAddress
    reloc_size = reloc_dd.Size
    if reloc_rva == 0 or reloc_size == 0:
        return []

    reloc_off = pe.get_offset_from_rva(reloc_rva)
    if reloc_off is None:
        return []

    entries = []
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
            if rtype == 3:  # IMAGE_REL_BASED_HIGHLOW
                entries.append((page_rva + offset, rtype))
            elif rtype == 0:
                pass  # padding
            else:
                entries.append((page_rva + offset, rtype))
        pos += block_size
    return entries


def _get_section_for_rva(pe: pefile.PE, rva: int):
    """Return section containing the given RVA, or None."""
    for sec in pe.sections:
        sec_start = sec.VirtualAddress
        sec_end = sec_start + max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        if sec_start <= rva < sec_end:
            return sec
    return None


def _section_name(sec) -> str:
    return sec.Name.rstrip(b'\x00').decode('ascii', errors='replace')


# -------------------------------------------------------------------------
# Check 1: Relocation table integrity
# -------------------------------------------------------------------------
def check_relocs(dll_data: bytes, pe: pefile.PE, dll_name: str,
                 report: DLLReport):
    image_base = pe.OPTIONAL_HEADER.ImageBase
    size_of_image = pe.OPTIONAL_HEADER.SizeOfImage

    entries = _parse_reloc_table(dll_data, pe)
    if not entries:
        report.issues.append(Issue("WARN", "relocs", "No relocation entries found"))
        return

    stale_pd2 = 0
    stale_vanilla = 0
    out_of_range = 0
    null_reloc = 0

    for rva, rtype in entries:
        if rtype != 3:
            continue
        file_off = pe.get_offset_from_rva(rva)
        if file_off is None or file_off + 4 > len(dll_data):
            report.issues.append(Issue("ERROR", "relocs",
                f"Reloc entry at RVA 0x{rva:X} has no file offset",
                rva=rva))
            continue

        val = struct.unpack_from("<I", dll_data, file_off)[0]

        # Check for stale PD2 addresses
        if PD2_BASE_LOW <= val < PD2_BASE_HIGH:
            stale_pd2 += 1
            if stale_pd2 <= 10:  # limit detail output
                sec = _get_section_for_rva(pe, rva)
                sname = _section_name(sec) if sec else "?"
                report.issues.append(Issue("ERROR", "relocs",
                    f"Stale PD2 address 0x{val:08X} at RVA 0x{rva:X} ({sname})",
                    rva=rva))

        # Check for stale pre-rebase vanilla addresses (only for rebased DLLs)
        elif image_base >= 0x20000000:
            for vdll, vbase in VANILLA_D2_BASES.items():
                if vdll == dll_name.lower():
                    # Self-reference to old base
                    if vbase <= val < vbase + 0x200000:
                        stale_vanilla += 1
                        if stale_vanilla <= 10:
                            report.issues.append(Issue("ERROR", "relocs",
                                f"Stale pre-rebase self-ref 0x{val:08X} at RVA 0x{rva:X}",
                                rva=rva))

        # Check if value is within image bounds after relocation
        if val != 0 and not (image_base <= val < image_base + size_of_image):
            # Could be cross-DLL ref (valid) — only flag if in PD2 range
            pass

        # Null pointer with reloc entry = will crash after relocation
        if val == 0:
            sec = _get_section_for_rva(pe, rva)
            if sec:
                sname = _section_name(sec)
                if sname in ('.xpat', '.xdat'):
                    null_reloc += 1
                    if null_reloc <= 10:
                        report.issues.append(Issue("ERROR", "relocs",
                            f"NULL pointer with reloc at RVA 0x{rva:X} ({sname}) — "
                            f"will crash when relocated",
                            rva=rva))

    if stale_pd2 > 10:
        report.issues.append(Issue("ERROR", "relocs",
            f"... and {stale_pd2 - 10} more stale PD2 addresses"))
    if stale_vanilla > 10:
        report.issues.append(Issue("ERROR", "relocs",
            f"... and {stale_vanilla - 10} more stale pre-rebase addresses"))
    if null_reloc > 10:
        report.issues.append(Issue("ERROR", "relocs",
            f"... and {null_reloc - 10} more NULL reloc pointers"))

    total = len([e for e in entries if e[1] == 3])
    report.issues.append(Issue("INFO", "relocs",
        f"{total} HIGHLOW entries: {stale_pd2} stale PD2, "
        f"{stale_vanilla} stale vanilla, {null_reloc} NULL"))


# -------------------------------------------------------------------------
# Check 2: Section layout integrity
# -------------------------------------------------------------------------
def check_sections(dll_data: bytes, pe: pefile.PE, report: DLLReport):
    sections = sorted(pe.sections, key=lambda s: s.VirtualAddress)
    size_of_image = pe.OPTIONAL_HEADER.SizeOfImage
    section_align = pe.OPTIONAL_HEADER.SectionAlignment

    has_xpat = False
    has_xdat = False

    for i, sec in enumerate(sections):
        sname = _section_name(sec)
        va = sec.VirtualAddress
        vs = sec.Misc_VirtualSize
        rs = sec.SizeOfRawData

        if sname == '.xpat':
            has_xpat = True
        if sname == '.xdat':
            has_xdat = True

        # Check alignment
        if va % section_align != 0:
            report.issues.append(Issue("ERROR", "sections",
                f"{sname} VA 0x{va:X} not aligned to 0x{section_align:X}"))

        # Check overlap with next section
        if i + 1 < len(sections):
            next_sec = sections[i + 1]
            sec_end = va + max(vs, rs)
            aligned_end = (sec_end + section_align - 1) & ~(section_align - 1)
            if aligned_end > next_sec.VirtualAddress:
                report.issues.append(Issue("ERROR", "sections",
                    f"{sname} (end 0x{sec_end:X}) overlaps "
                    f"{_section_name(next_sec)} (start 0x{next_sec.VirtualAddress:X})"))

    # Last section should fit within SizeOfImage
    if sections:
        last = sections[-1]
        last_end = last.VirtualAddress + max(last.Misc_VirtualSize, last.SizeOfRawData)
        aligned_end = (last_end + section_align - 1) & ~(section_align - 1)
        if aligned_end > size_of_image:
            report.issues.append(Issue("ERROR", "sections",
                f"Last section ends at 0x{aligned_end:X} > SizeOfImage 0x{size_of_image:X}"))

    report.issues.append(Issue("INFO", "sections",
        f"{len(sections)} sections, xpat={has_xpat}, xdat={has_xdat}"))


# -------------------------------------------------------------------------
# Check 3: Transplanted code entry points
# -------------------------------------------------------------------------
def check_entry_points(dll_data: bytes, pe: pefile.PE, report: DLLReport):
    """Verify .xpat function entry points look like valid x86 code."""
    xpat_sec = None
    for sec in pe.sections:
        if b'.xpat' in sec.Name:
            xpat_sec = sec
            break
    if not xpat_sec:
        return

    xpat_off = xpat_sec.PointerToRawData
    xpat_va = xpat_sec.VirtualAddress
    xpat_size = min(xpat_sec.Misc_VirtualSize, xpat_sec.SizeOfRawData)

    # Valid x86 function prologue first bytes
    VALID_STARTS = {
        0x55,  # push ebp
        0x53,  # push ebx
        0x56,  # push esi
        0x57,  # push edi
        0x51,  # push ecx
        0x52,  # push edx
        0x50,  # push eax
        0x83,  # sub esp, imm8 / cmp etc
        0x81,  # sub esp, imm32 etc
        0x8B,  # mov reg, ...
        0x8D,  # lea reg, ...
        0xB8,  # mov eax, imm32
        0xB9,  # mov ecx, imm32
        0xA1,  # mov eax, [abs32]
        0x33,  # xor reg, reg
        0x31,  # xor reg, reg (alt)
        0x6A,  # push imm8
        0x68,  # push imm32
        0xE8,  # call rel32
        0xE9,  # jmp rel32
        0xC3,  # ret (stub)
        0xCC,  # int3 (sometimes valid)
        0xFF,  # call/jmp indirect
        0xEB,  # jmp short
        0x64,  # fs: prefix (SEH)
        0xD9,  # FPU
        0xC2,  # ret imm16
        0x0F,  # two-byte opcode prefix
        0xF3,  # rep prefix
        0x66,  # operand size prefix
    }

    # Scan every 16-byte-aligned offset (our alignment scheme)
    bad_entries = 0
    null_entries = 0
    total_funcs = 0

    # Skip the first 16 bytes (stubs area)
    offset = 16
    while offset < xpat_size:
        if offset + 4 > len(dll_data) - xpat_off:
            break

        b0 = dll_data[xpat_off + offset]
        dword = struct.unpack_from("<I", dll_data, xpat_off + offset)[0]

        if dword == 0x00000000:
            # padding between functions — skip
            offset += 16
            continue

        total_funcs += 1

        if dword == 0x90909090:
            null_entries += 1
            if null_entries <= 5:
                report.issues.append(Issue("WARN", "entry_points",
                    f"NOP sled at .xpat+0x{offset:X} (RVA 0x{xpat_va + offset:X})",
                    rva=xpat_va + offset))
        elif b0 not in VALID_STARTS:
            bad_entries += 1
            hex_bytes = dll_data[xpat_off + offset:xpat_off + offset + 8].hex()
            if bad_entries <= 10:
                report.issues.append(Issue("WARN", "entry_points",
                    f"Unusual start byte 0x{b0:02X} at .xpat+0x{offset:X}: {hex_bytes}",
                    rva=xpat_va + offset))

        offset += 16

    if bad_entries > 10:
        report.issues.append(Issue("WARN", "entry_points",
            f"... and {bad_entries - 10} more unusual entry points"))

    report.issues.append(Issue("INFO", "entry_points",
        f"Scanned ~{total_funcs} function slots: "
        f"{bad_entries} unusual starts, {null_entries} NOP sleds"))


# -------------------------------------------------------------------------
# Check 4: Hook site consistency
# -------------------------------------------------------------------------
def check_hooks(dll_data: bytes, pe: pefile.PE, dll_name: str,
                catalog: list[dict], report: DLLReport):
    """Verify CALL/JMP hooks point into .xpat within bounds."""
    image_base = pe.OPTIONAL_HEADER.ImageBase
    size_of_image = pe.OPTIONAL_HEADER.SizeOfImage

    xpat_sec = None
    for sec in pe.sections:
        if b'.xpat' in sec.Name:
            xpat_sec = sec
            break

    hooks_for_dll = [h for h in catalog
                     if h["src"].lower() == dll_name.lower()
                     and h["type"] in ("CALL", "JMP")]

    checked = 0
    broken = 0
    reverted = 0

    for hook in hooks_for_dll:
        rva = hook["rva"]
        file_off = pe.get_offset_from_rva(rva)
        if file_off is None or file_off + 5 > len(dll_data):
            continue

        opcode = dll_data[file_off]
        orig_bytes = bytes.fromhex(hook["orig"])

        # Check if hook was reverted (original bytes restored)
        current_bytes = bytes(dll_data[file_off:file_off + len(orig_bytes)])
        if current_bytes == orig_bytes:
            reverted += 1
            continue

        # Should be E8 (call) or E9 (jmp)
        if opcode not in (0xE8, 0xE9):
            broken += 1
            report.issues.append(Issue("ERROR", "hooks",
                f"Hook at RVA 0x{rva:X}: expected E8/E9, got 0x{opcode:02X}",
                rva=rva))
            continue

        # Decode rel32 target
        rel32 = struct.unpack_from("<i", dll_data, file_off + 1)[0]
        target_rva = rva + 5 + rel32
        checked += 1

        # Target should be within image (ideally in .xpat)
        if target_rva < 0 or target_rva >= size_of_image:
            broken += 1
            report.issues.append(Issue("ERROR", "hooks",
                f"Hook at RVA 0x{rva:X}: target RVA 0x{target_rva:X} outside image",
                rva=rva))
        elif xpat_sec:
            xpat_start = xpat_sec.VirtualAddress
            xpat_end = xpat_start + xpat_sec.Misc_VirtualSize
            if not (xpat_start <= target_rva < xpat_end):
                # Could target .text (for redirected hooks) — warn only
                sec = _get_section_for_rva(pe, target_rva)
                sname = _section_name(sec) if sec else "unmapped"
                report.issues.append(Issue("WARN", "hooks",
                    f"Hook at RVA 0x{rva:X}: target in {sname} "
                    f"(RVA 0x{target_rva:X}), expected .xpat",
                    rva=rva))

    report.issues.append(Issue("INFO", "hooks",
        f"{len(hooks_for_dll)} CALL/JMP hooks: {checked} active, "
        f"{reverted} reverted, {broken} broken"))


# -------------------------------------------------------------------------
# Check 5: .xdat null pointer safety (sentinel check)
# -------------------------------------------------------------------------
def check_xdat_nulls(dll_data: bytes, pe: pefile.PE, report: DLLReport):
    """Find null pointers in .xdat that have reloc entries."""
    xdat_sec = None
    for sec in pe.sections:
        if b'.xdat' in sec.Name:
            xdat_sec = sec
            break
    if not xdat_sec:
        return

    # Build set of relocated RVAs
    reloc_rvas = set()
    for rva, rtype in _parse_reloc_table(dll_data, pe):
        if rtype == 3:
            reloc_rvas.add(rva)

    xdat_start = xdat_sec.VirtualAddress
    xdat_size = min(xdat_sec.Misc_VirtualSize, xdat_sec.SizeOfRawData)
    xdat_off = xdat_sec.PointerToRawData

    null_with_reloc = 0
    for offset in range(0, xdat_size - 3, 4):
        rva = xdat_start + offset
        if rva not in reloc_rvas:
            continue
        file_pos = xdat_off + offset
        if file_pos + 4 > len(dll_data):
            break
        val = struct.unpack_from("<I", dll_data, file_pos)[0]
        if val == 0:
            null_with_reloc += 1
            if null_with_reloc <= 5:
                report.issues.append(Issue("ERROR", "xdat_nulls",
                    f"NULL pointer + reloc at .xdat+0x{offset:X} (RVA 0x{rva:X}) "
                    f"— will crash on relocation",
                    rva=rva))

    if null_with_reloc > 5:
        report.issues.append(Issue("ERROR", "xdat_nulls",
            f"... and {null_with_reloc - 5} more NULL+reloc in .xdat"))

    report.issues.append(Issue("INFO", "xdat_nulls",
        f".xdat: {null_with_reloc} NULL pointers with reloc entries"))


# -------------------------------------------------------------------------
# Check 6: Stale absolute addresses in .xpat/.xdat code/data
# -------------------------------------------------------------------------
def check_stale_addresses(dll_data: bytes, pe: pefile.PE, dll_name: str,
                          report: DLLReport):
    """Scan .xpat and .xdat for 4-byte values in old vanilla D2 ranges."""
    image_base = pe.OPTIONAL_HEADER.ImageBase
    if image_base < 0x20000000:
        return  # Only relevant for rebased DLLs

    stale_count = 0
    for sec in pe.sections:
        sname = _section_name(sec)
        if sname not in ('.xpat', '.xdat'):
            continue

        sec_off = sec.PointerToRawData
        sec_size = min(sec.Misc_VirtualSize, sec.SizeOfRawData)

        for offset in range(0, sec_size - 3, 4):
            file_pos = sec_off + offset
            if file_pos + 4 > len(dll_data):
                break
            val = struct.unpack_from("<I", dll_data, file_pos)[0]

            # Check against all vanilla D2 bases
            for vdll, vbase in VANILLA_D2_BASES.items():
                if vbase <= val < vbase + 0x200000:
                    stale_count += 1
                    if stale_count <= 10:
                        report.issues.append(Issue("WARN", "stale_addrs",
                            f"Possible stale vanilla addr 0x{val:08X} ({vdll}) "
                            f"in {sname}+0x{offset:X}",
                            rva=sec.VirtualAddress + offset))
                    break

    if stale_count > 10:
        report.issues.append(Issue("WARN", "stale_addrs",
            f"... and {stale_count - 10} more possible stale addresses"))

    report.issues.append(Issue("INFO", "stale_addrs",
        f"{stale_count} possible stale vanilla addresses in transplanted sections"))


# -------------------------------------------------------------------------
# Check 7: Section size consistency with results JSON
# -------------------------------------------------------------------------
def check_results_consistency(pe: pefile.PE, dll_name: str,
                              results: list[dict], report: DLLReport):
    """Cross-check PE sections against transplant_v2_results.json."""
    result = None
    for r in results:
        if r["dll"].lower() == dll_name.lower():
            result = r
            break
    if not result:
        report.issues.append(Issue("WARN", "results",
            f"No entry in transplant_v2_results.json for {dll_name}"))
        return

    for sec in pe.sections:
        sname = _section_name(sec)
        if sname == '.xpat':
            expected = result.get("code_section_size", 0)
            actual = sec.Misc_VirtualSize
            # Allow for alignment and sentinel padding
            if actual < expected:
                report.issues.append(Issue("ERROR", "results",
                    f".xpat VirtualSize {actual} < expected code_section_size {expected}"))
        elif sname == '.xdat':
            expected = result.get("data_section_size", 0)
            actual = sec.Misc_VirtualSize
            if actual < expected:
                report.issues.append(Issue("ERROR", "results",
                    f".xdat VirtualSize {actual} < expected data_section_size {expected}"))


# -------------------------------------------------------------------------
# Check 8: Relocation block sorting
# -------------------------------------------------------------------------
def check_reloc_sorting(dll_data: bytes, pe: pefile.PE, report: DLLReport):
    """Verify relocation blocks are sorted by page RVA."""
    reloc_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    reloc_rva = reloc_dd.VirtualAddress
    reloc_size = reloc_dd.Size
    if reloc_rva == 0 or reloc_size == 0:
        return

    reloc_off = pe.get_offset_from_rva(reloc_rva)
    if reloc_off is None:
        return

    section_align = pe.OPTIONAL_HEADER.SectionAlignment
    size_of_image = pe.OPTIONAL_HEADER.SizeOfImage

    page_rvas = []
    pos = reloc_off
    end = reloc_off + reloc_size
    bad_blocks = 0

    while pos + 8 <= end and pos + 8 <= len(dll_data):
        page_rva, block_size = struct.unpack_from("<II", dll_data, pos)
        if block_size < 8:
            break

        if page_rva % section_align != 0 and page_rva != 0:
            bad_blocks += 1
            report.issues.append(Issue("ERROR", "reloc_sort",
                f"Bad page_rva 0x{page_rva:X} (not {section_align}-aligned) "
                f"at reloc offset 0x{pos - reloc_off:X}"))
        elif page_rva >= size_of_image:
            bad_blocks += 1
            report.issues.append(Issue("ERROR", "reloc_sort",
                f"page_rva 0x{page_rva:X} >= SizeOfImage 0x{size_of_image:X}"))
        else:
            page_rvas.append(page_rva)

        pos += block_size

    # Check sorting
    unsorted = 0
    for i in range(1, len(page_rvas)):
        if page_rvas[i] < page_rvas[i - 1]:
            unsorted += 1
            if unsorted <= 3:
                report.issues.append(Issue("ERROR", "reloc_sort",
                    f"Unsorted: page 0x{page_rvas[i]:X} follows 0x{page_rvas[i-1]:X}"))

    # Check duplicates
    seen = set()
    dupes = 0
    for p in page_rvas:
        if p in seen:
            dupes += 1
        seen.add(p)

    if unsorted or dupes or bad_blocks:
        report.issues.append(Issue("ERROR", "reloc_sort",
            f"{len(page_rvas)} blocks: {unsorted} unsorted, "
            f"{dupes} duplicate pages, {bad_blocks} bad page_rvas"))
    else:
        report.issues.append(Issue("INFO", "reloc_sort",
            f"{len(page_rvas)} reloc blocks: sorted, no duplicates"))


# =========================================================================
# Main validation
# =========================================================================
def validate_dll(dll_path: str, catalog: list[dict], results: list[dict]) -> DLLReport:
    dll_name = os.path.basename(dll_path)
    report = DLLReport(dll=dll_name)

    with open(dll_path, "rb") as f:
        dll_data = f.read()

    try:
        pe = pefile.PE(data=dll_data, fast_load=True)
    except pefile.PEFormatError as e:
        report.issues.append(Issue("ERROR", "pe_parse", f"Cannot parse PE: {e}"))
        return report

    pe.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"],
    ])

    is_transplanted = dll_name.lower() in TRANSPLANTED_DLLS

    # Always run structural checks
    check_sections(dll_data, pe, report)
    check_reloc_sorting(dll_data, pe, report)

    if is_transplanted:
        check_relocs(dll_data, pe, dll_name, report)
        check_entry_points(dll_data, pe, report)
        check_hooks(dll_data, pe, dll_name, catalog, report)
        check_xdat_nulls(dll_data, pe, report)
        check_stale_addresses(dll_data, pe, dll_name, report)
        check_results_consistency(pe, dll_name, results, report)

    pe.close()
    return report


def main():
    parser = argparse.ArgumentParser(description="Validate transplanted DLLs")
    parser.add_argument("--dll", help="Validate single DLL (filename)")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--work-dir", default=WORK_DIR, help="Output directory")
    args = parser.parse_args()

    # Load metadata
    catalog = []
    if os.path.exists(CATALOG_PATH):
        with open(CATALOG_PATH) as f:
            catalog = json.load(f)
        print(f"Loaded {len(catalog)} hook catalog entries")
    else:
        print(f"WARNING: No hook catalog at {CATALOG_PATH}")

    results = []
    if os.path.exists(RESULTS_PATH):
        with open(RESULTS_PATH) as f:
            results = json.load(f)

    # Collect DLLs to validate
    if args.dll:
        dll_paths = [os.path.join(args.work_dir, args.dll)]
    else:
        dll_paths = []
        for fname in sorted(os.listdir(args.work_dir)):
            if fname.lower().endswith('.dll'):
                dll_paths.append(os.path.join(args.work_dir, fname))

    # Run validation
    all_reports = []
    total_errors = 0
    total_warnings = 0

    for dll_path in dll_paths:
        if not os.path.exists(dll_path):
            print(f"SKIP: {dll_path} not found")
            continue

        report = validate_dll(dll_path, catalog, results)
        all_reports.append(report)

        errors = report.errors
        warnings = report.warnings
        total_errors += len(errors)
        total_warnings += len(warnings)

        if not args.json:
            dll_label = report.dll
            if report.dll.lower() in TRANSPLANTED_DLLS:
                dll_label += " [TRANSPLANTED]"

            status = "PASS" if not errors else "FAIL"
            print(f"\n{'='*60}")
            print(f"  {dll_label}: {status}")
            print(f"{'='*60}")

            for issue in report.issues:
                if issue.severity == "INFO":
                    print(f"  [INFO] {issue.check}: {issue.message}")

            for issue in warnings:
                print(f"  [WARN] {issue.check}: {issue.message}")

            for issue in errors:
                print(f"  [ERROR] {issue.check}: {issue.message}")

    if args.json:
        output = []
        for r in all_reports:
            output.append({
                "dll": r.dll,
                "errors": len(r.errors),
                "warnings": len(r.warnings),
                "issues": [
                    {"severity": i.severity, "check": i.check,
                     "message": i.message, "rva": i.rva}
                    for i in r.issues
                ]
            })
        print(json.dumps(output, indent=2))
    else:
        print(f"\n{'='*60}")
        print(f"  SUMMARY: {total_errors} errors, {total_warnings} warnings "
              f"across {len(all_reports)} DLLs")
        print(f"{'='*60}")

    return 1 if total_errors > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
