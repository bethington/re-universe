"""Transplant v2: Recursive transplant of hook functions from PD2 DLLs.

Recursively follows internal CALL/JMP instructions within transplanted
functions to capture the entire dependency tree, eliminating the need
for PD2 DLLs at runtime.

Data references are handled by:
1. Using PE relocation tables to precisely identify absolute addresses
2. Copying referenced data ranges from PD2 DLLs into .xdat sections
3. Patching all absolute addresses in transplanted code to point to .xdat
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import struct
from collections import defaultdict
from dataclasses import dataclass, field

import pefile

# Reuse the instruction length decoder and function reader from v1
from transplant import (
    read_function_bytes, _min_instruction_len, append_section, _align
)

logging.basicConfig(level=logging.INFO, format="%(message)s")
log = logging.getLogger(__name__)

OUTPUT_DIR = r"C:\Users\benam\source\docker\re-universe\scripts\pd2-dumper\output_exe"
BACKUP_DIR = r"C:\Diablo2\ProjectD2_backup"
TRANSPLANT_DIR = r"C:\Users\benam\source\docker\re-universe\scripts\pd2-dumper\transplant"
WORK_DIR = os.path.join(TRANSPLANT_DIR, "output_v2")
REPORT_PATH = os.path.join(OUTPUT_DIR, "_metadata", "dump_report.json")
CATALOG_PATH = os.path.join(OUTPUT_DIR, "_metadata", "hook_catalog.json")

MAX_RECURSE_DEPTH = 20  # safety limit
MAX_FUNC_SIZE = 0x20000  # 128KB max function size

# PD2 DLLs we want to eliminate
PD2_DLLS = {"projectdiablo.dll", "pd2_ext.dll", "bh.dll",
            "sgd2freeres.dll", "sgd2freedisplayfix.dll"}

# D2 DLLs to skip transplanting.  D2DDraw hooks are cosmetic display mods
# (SGD2FreeRes, SGD2FreeDisplayFix) that push .xpat past the address gap,
# forcing relocation and breaking DirectDraw initialization.
# D2 DLLs to skip transplanting.  All rendering/display DLL hooks are cosmetic
# mods (SGD2FreeRes, SGD2FreeDisplayFix) not needed for data format compatibility.
# D2DDraw overflows its address gap when transplanted, and the display mods form
# a linked set across D2gfx/D2DDraw/D2Direct3D/D2Glide/DDRAW — skip all.
# These DLLs get their clean backup restored instead of being transplanted.
SKIP_TRANSPLANT_DLLS = {"d2ddraw.dll", "ddraw.dll", "d2gfx.dll",
                        "d2direct3d.dll", "d2glide.dll"}

# DLLs to DELETE from the output (not deploy to game directory).
# cnc-ddraw (DDRAW.dll) must be removed so the game uses system DirectDraw;
# the custom wrapper fails without PD2's runtime configuration.
REMOVE_FROM_OUTPUT = {"ddraw.dll"}

# PE TLS directory configuration for PD2 DLLs that use __declspec(thread).
# Each PD2 source gets a "host" D2 DLL that carries the PE TLS directory.
# Non-host D2 DLLs with code from the same PD2 source get cross-DLL references.
TLS_CONFIG = {
    "sgd2freeres.dll": {
        "host": "D2gfx.dll",
        "template": bytes.fromhex(
            "00000000000000000000000000000000000000000000000000000080"
        ),
        "tls_index_rva": 0x045550,  # RVA of _tls_index in PD2 DLL
        "on_disk_value": 0xFF000000,  # on-disk value to identify in .xdat
        "chars": 0x00400000,
        # Template offsets that are pointers needing static buffer allocation.
        # The PE loader relocates these before copying the template.
        "ptr_offsets": [0],
    },
    "sgd2freedisplayfix.dll": {
        "host": "D2DDraw.dll",
        "template": bytes.fromhex("0000000000000080"),
        "tls_index_rva": 0x02F818,
        "on_disk_value": 0x00000000,
        "chars": 0x00300000,
        "ptr_offsets": [0],
    },
    "bh.dll": {
        "host": "D2CLIENT.dll",
        "template": bytes.fromhex("0000000000000080"),
        "tls_index_rva": 0x1236FC,
        "on_disk_value": 0x36873680,
        "chars": 0x00300000,
    },
    "projectdiablo.dll": {
        "host": "D2GAME.dll",
        "template": bytes.fromhex("0000000000000080"),
        "tls_index_rva": 0x30D920,
        "on_disk_value": 0x3C4F3C2F,
        "chars": 0x00300000,
    },
}


# Safe stub: XOR EAX,EAX; RET — used for unresolved code pointers
# Offset 8: bytes 0-7 are sacrificial padding that may be overwritten by the
# game's heap init loop (writes 0xFFFFFFFF to the first dword of .xpat when
# the DLL is relocated and .xpat follows .reloc).
SAFE_STUB = b'\x31\xC0\xC3'  # xor eax, eax; ret
SAFE_STUB_OFFSET = 8

# SEH stub: XOR EAX,EAX; INC EAX; RET — returns 1 (ExceptionContinueSearch)
# Used specifically for SEH handler registrations.  The safe stub returns 0
# (ExceptionContinueExecution) which causes infinite retry loops when the
# faulting instruction can never succeed.
SEH_STUB = b'\x31\xC0\x40\xC3'  # xor eax, eax; inc eax; ret
SEH_STUB_OFFSET = 12  # placed right after safe stub + 1-byte pad


@dataclass
class CodeSection:
    """Builds a .xpat code section for a target DLL."""
    data: bytearray = field(default_factory=bytearray)
    # (source_dll_lower, source_rva) -> offset in section
    func_map: dict = field(default_factory=dict)

    def __post_init__(self):
        # Reserve space: sacrificial padding + safe stub + SEH stub
        if not self.data:
            # Bytes 0-7: sacrificial padding (may be overwritten by game heap init)
            self.data.extend(b'\xCC' * SAFE_STUB_OFFSET)
            # Bytes 8-10: safe stub (XOR EAX,EAX; RET)
            self.data.extend(SAFE_STUB)
            # Byte 11: padding
            self.data.extend(b'\xCC')
            # Bytes 12-15: SEH stub (XOR EAX,EAX; INC EAX; RET)
            self.data.extend(SEH_STUB)
            # Pad to 16-byte alignment
            pad = (16 - len(self.data) % 16) % 16
            self.data.extend(b'\xCC' * pad)

    def has_func(self, dll: str, rva: int) -> bool:
        return (dll.lower(), rva) in self.func_map

    def get_offset(self, dll: str, rva: int) -> int | None:
        return self.func_map.get((dll.lower(), rva))

    def add_func(self, dll: str, rva: int, func_bytes: bytes) -> int:
        # Align to 16 bytes
        padding = (16 - (len(self.data) % 16)) % 16
        self.data.extend(b'\xCC' * padding)
        offset = len(self.data)
        self.data.extend(func_bytes)
        self.func_map[(dll.lower(), rva)] = offset
        return offset


@dataclass
class DataSection:
    """Builds a .xdat section from merged per-reference data ranges.

    Copies small ranges (256 bytes) around each referenced address,
    merging nearby ranges. Handles BSS (VirtualSize > SizeOfRawData)
    by zero-padding. Keeps .xdat small so DLLs fit at preferred bases.
    """
    data: bytearray = field(default_factory=bytearray)
    # Pending requests: (pd2_dll_lower, rva, size)
    _pending: list = field(default_factory=list)
    # After build: (pd2_dll_lower, range_start_rva) -> (offset_in_xdat, range_size)
    range_map: dict = field(default_factory=dict)

    # Set of DLLs with full-section embedding (skip individual range requests)
    _full_embed_dlls: set = field(default_factory=set)

    def request(self, dll: str, rva: int, size: int = 256):
        """Request data at rva (with padding) be included."""
        self._pending.append((dll.lower(), rva, size))

    def request_full_data(self, dll: str, data_secs: list):
        """Request entire data sections for a PD2 DLL.

        data_secs: [(start_rva, end_rva, name), ...] from get_data_sections()

        When full data is requested, the entire section is embedded in .xdat
        instead of 256-byte ranges. This captures all runtime-initialized
        globals that transplanted code may access.
        """
        dll_lower = dll.lower()
        self._full_embed_dlls.add(dll_lower)
        for start_rva, end_rva, name in data_secs:
            size = end_rva - start_rva
            if size > 0:
                self._pending.append((dll_lower, start_rva, size))
                log.info(f"    Full embed: {dll} {name} RVA 0x{start_rva:06X}-0x{end_rva:06X} "
                         f"({size} bytes)")

    def build(self, pd2_pe: dict, pd2_data: dict, pd2_data_secs: dict,
              runtime_dumps: dict = None):
        """Merge pending requests and copy data from PD2 DLLs.

        pd2_data_secs[dll_lower] = [(start_rva, end_rva, name), ...]
        runtime_dumps[dll_lower] = [
            {"data": bytes, "section_rva": int},  # one per dumped section
        ]
        When a runtime dump is available, BSS and static data are read from
        the dump instead of the PE file, capturing runtime-initialized globals.
        """
        if runtime_dumps is None:
            runtime_dumps = {}

        # Group by DLL
        by_dll = defaultdict(list)
        for dll, rva, size in self._pending:
            by_dll[dll].append((rva, rva + size))

        for dll, ranges in by_dll.items():
            if dll not in pd2_pe:
                continue
            pe = pd2_pe[dll]
            raw = pd2_data[dll]
            rt = runtime_dumps.get(dll)

            # Cap ranges at section boundaries
            capped = []
            for start, end in ranges:
                for sec_start, sec_end, _ in pd2_data_secs.get(dll, []):
                    if sec_start <= start < sec_end:
                        capped.append((start, min(end, sec_end)))
                        break
            if not capped:
                continue

            # Sort and merge overlapping/adjacent ranges (within 64 bytes)
            capped.sort()
            merged = [list(capped[0])]
            for start, end in capped[1:]:
                if start <= merged[-1][1] + 64:
                    merged[-1][1] = max(merged[-1][1], end)
                else:
                    merged.append([start, end])

            # Build a map of section file ranges to detect BSS regions.
            sec_raw_ranges = []  # (sec_va, sec_raw_end_va)
            for sec in pe.sections:
                sec_raw_end = sec.VirtualAddress + sec.SizeOfRawData
                sec_raw_ranges.append((sec.VirtualAddress, sec_raw_end))

            for start_rva, end_rva in merged:
                size = end_rva - start_rva
                if size <= 0:
                    continue

                # If runtime dump is available for this section range, use it
                if rt:
                    rt_entries = rt if isinstance(rt, list) else [rt]
                    rt_match = None
                    for rt_entry in rt_entries:
                        rt_sec_rva = rt_entry["section_rva"]
                        rt_sec_end = rt_sec_rva + len(rt_entry["data"])
                        if rt_sec_rva <= start_rva < rt_sec_end:
                            rt_match = rt_entry
                            break
                    if rt_match:
                        rt_data = rt_match["data"]
                        rt_sec_rva = rt_match["section_rva"]
                        rt_off = start_rva - rt_sec_rva
                        rt_avail = min(size, len(rt_data) - rt_off)
                        chunk = bytearray(rt_data[rt_off:rt_off + max(0, rt_avail)])
                        if len(chunk) < size:
                            chunk.extend(b'\x00' * (size - len(chunk)))
                        # Align to 4 bytes
                        padding = (4 - (len(self.data) % 4)) % 4
                        self.data.extend(b'\x00' * padding)
                        offset = len(self.data)
                        self.data.extend(chunk)
                        self.range_map[(dll, start_rva)] = (offset, size)
                        continue

                # Fallback: read from PE file (static data)
                raw_avail = 0
                for sec_va, sec_raw_end in sec_raw_ranges:
                    if sec_va <= start_rva:
                        raw_avail = max(0, sec_raw_end - start_rva)
                        break

                file_off = pe.get_offset_from_rva(start_rva)
                if file_off is None or raw_avail <= 0:
                    chunk = bytearray(b'\x00' * size)
                else:
                    read_size = min(size, raw_avail)
                    avail = min(read_size, len(raw) - file_off) if file_off < len(raw) else 0
                    chunk = bytearray(raw[file_off:file_off + max(0, avail)])
                    if len(chunk) < size:
                        chunk.extend(b'\x00' * (size - len(chunk)))

                # Align to 4 bytes
                padding = (4 - (len(self.data) % 4)) % 4
                self.data.extend(b'\x00' * padding)
                offset = len(self.data)
                self.data.extend(chunk)
                self.range_map[(dll, start_rva)] = (offset, size)

    def translate(self, dll: str, rva: int) -> int | None:
        """Translate a PD2 DLL RVA to offset within .xdat."""
        dll = dll.lower()
        for (d, sec_start), (offset, sec_size) in self.range_map.items():
            if d == dll and sec_start <= rva < sec_start + sec_size:
                return offset + (rva - sec_start)
        return None


def get_reloc_set(pe: pefile.PE) -> set[int]:
    """Get set of RVAs that contain relocatable 32-bit absolute addresses."""
    result = set()
    if not hasattr(pe, 'DIRECTORY_ENTRY_BASERELOC'):
        return result
    for block in pe.DIRECTORY_ENTRY_BASERELOC:
        for entry in block.entries:
            # IMAGE_REL_BASED_HIGHLOW = 3
            if entry.type == 3:
                result.add(entry.rva)
    return result


def get_data_sections(pe: pefile.PE):
    """Get list of (start_rva, end_rva, name) for data sections."""
    sections = []
    for sec in pe.sections:
        chars = sec.Characteristics
        # READ but not EXECUTE
        is_data = bool(chars & 0x40000000) and not bool(chars & 0x20000000)
        if is_data:
            va = sec.VirtualAddress
            vs = sec.Misc_VirtualSize or sec.SizeOfRawData
            name = sec.Name.rstrip(b'\x00').decode('ascii', errors='replace')
            sections.append((va, va + vs, name))
    return sections


def get_code_sections(pe: pefile.PE):
    """Get list of (start_rva, end_rva, name) for code sections."""
    sections = []
    for sec in pe.sections:
        chars = sec.Characteristics
        # EXECUTE flag set
        if bool(chars & 0x20000000):
            va = sec.VirtualAddress
            vs = sec.Misc_VirtualSize or sec.SizeOfRawData
            name = sec.Name.rstrip(b'\x00').decode('ascii', errors='replace')
            sections.append((va, va + vs, name))
    return sections


def get_iat_map(pe: pefile.PE) -> tuple[dict, tuple]:
    """Parse PE import directory and return:
    - iat_map: {iat_rva: (dll_name, func_name_or_ordinal)}
    - iat_range: (start_rva, end_rva) covering the entire IAT

    The IAT on-disk contains unresolved ILT values (RVAs to import names).
    At runtime, the loader overwrites these with resolved function pointers.
    """
    iat_map = {}
    iat_start = 0xFFFFFFFF
    iat_end = 0

    if not hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        return iat_map, (0, 0)

    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll_name = entry.dll.decode('ascii', errors='replace') if entry.dll else '?'
        ft = entry.struct.FirstThunk
        for imp in entry.imports:
            if imp.name:
                iat_map[imp.address - pe.OPTIONAL_HEADER.ImageBase] = (dll_name, imp.name.decode('ascii', errors='replace'))
            elif imp.ordinal:
                iat_map[imp.address - pe.OPTIONAL_HEADER.ImageBase] = (dll_name, imp.ordinal)
        # Track IAT range
        if ft < iat_start:
            iat_start = ft
        end = ft + (len(entry.imports) + 1) * 4
        if end > iat_end:
            iat_end = end

    return iat_map, (iat_start, iat_end)


def get_target_iat_lookup(pe: pefile.PE) -> dict:
    """Build reverse lookup for target DLL's IAT.

    Returns {(dll_name_lower, func_name_or_ordinal): iat_rva_in_target}
    """
    lookup = {}
    if not hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        return lookup

    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll_name = entry.dll.decode('ascii', errors='replace').lower() if entry.dll else '?'
        for imp in entry.imports:
            if imp.name:
                key = (dll_name, imp.name.decode('ascii', errors='replace'))
                lookup[key] = imp.address - pe.OPTIONAL_HEADER.ImageBase
            elif imp.ordinal:
                key = (dll_name, imp.ordinal)
                lookup[key] = imp.address - pe.OPTIONAL_HEADER.ImageBase
    return lookup


def find_internal_calls(func_bytes: bytes, func_rva: int, pref_base: int,
                        dll_size: int, dll_name_lower: str):
    """Find all CALL/JMP rel32 within a function that target the same DLL.

    Uses preferred base (PE ImageBase) for address computation since we
    read code from on-disk files (unrelocated).
    """
    calls = []
    i = 0
    while i < len(func_bytes):
        b = func_bytes[i]
        if b in (0xE8, 0xE9) and i + 5 <= len(func_bytes):
            rel32 = struct.unpack_from("<i", func_bytes, i + 1)[0]
            target_abs = pref_base + func_rva + i + 5 + rel32
            target_rva = target_abs - pref_base
            if 0 <= target_rva < dll_size:
                calls.append({
                    "offset_in_func": i,
                    "opcode": b,
                    "target_rva": target_rva,
                    "target_abs": target_abs,
                })
            i += 5
        else:
            i += _min_instruction_len(func_bytes, i)
    return calls


def find_reloc_data_refs(func_bytes: bytes, func_rva: int, pref_base: int,
                         reloc_set: set[int], data_sections: list):
    """Find data references using the relocation table for precision.

    For each relocated position within the function's RVA range, reads the
    4-byte value. If it points into a data section (using preferred base),
    records it as a data reference.
    """
    refs = []
    func_end_rva = func_rva + len(func_bytes)

    for rva in range(func_rva, func_end_rva - 3):
        if rva not in reloc_set:
            continue
        off_in_func = rva - func_rva
        if off_in_func + 4 > len(func_bytes):
            continue
        val = struct.unpack_from("<I", func_bytes, off_in_func)[0]
        if val < pref_base:
            continue
        ref_rva = val - pref_base
        for sec_start, sec_end, sec_name in data_sections:
            if sec_start <= ref_rva < sec_end:
                refs.append({
                    "offset_in_func": off_in_func,
                    "abs_addr": val,
                    "rva": ref_rva,
                    "section": sec_name,
                })
                break
    return refs


def find_reloc_code_refs(func_bytes: bytes, func_rva: int, pref_base: int,
                         reloc_set: set[int], code_sections: list,
                         data_sections: list, iat_range: tuple = (0, 0)):
    """Find absolute addresses in code pointing to CODE sections.

    Returns refs that are NOT data refs and NOT IAT refs — i.e., function
    pointers, switch table targets, etc. that point into executable sections.
    """
    refs = []
    func_end_rva = func_rva + len(func_bytes)

    for rva in range(func_rva, func_end_rva - 3):
        if rva not in reloc_set:
            continue
        off_in_func = rva - func_rva
        if off_in_func + 4 > len(func_bytes):
            continue
        val = struct.unpack_from("<I", func_bytes, off_in_func)[0]
        if val < pref_base:
            continue
        ref_rva = val - pref_base

        # Skip if already handled as data ref
        is_data = any(s <= ref_rva < e for s, e, _ in data_sections)
        if is_data:
            continue
        # Skip if IAT
        if iat_range[0] <= ref_rva < iat_range[1]:
            continue
        # Check if it points to a code section
        for sec_start, sec_end, sec_name in code_sections:
            if sec_start <= ref_rva < sec_end:
                refs.append({
                    "offset_in_func": off_in_func,
                    "abs_addr": val,
                    "rva": ref_rva,
                    "section": sec_name,
                })
                break
    return refs


def recursive_transplant(dll_name_lower: str, rva: int,
                         code_sec: CodeSection, data_sec: DataSection,
                         pd2_info: dict,
                         depth: int = 0, stats: dict = None) -> bool:
    """Recursively transplant a function and all its internal callees.

    pd2_info[dll_lower] = {
        "pe": pefile.PE,
        "raw": bytes,
        "pref_base": int,    # PE ImageBase (preferred)
        "size": int,
        "name": str,
        "relocs": set[int],
        "data_secs": list,
    }
    """
    if stats is None:
        stats = {"funcs": 0, "data_refs": 0, "max_depth": 0}

    if depth > MAX_RECURSE_DEPTH:
        log.warning(f"    Max recursion depth at {dll_name_lower}+0x{rva:06X}")
        return False

    if code_sec.has_func(dll_name_lower, rva):
        return True  # already transplanted

    if dll_name_lower not in pd2_info:
        return False

    info = pd2_info[dll_name_lower]
    pe = info["pe"]
    pref_base = info["pref_base"]
    size = info["size"]
    actual_name = info["name"]
    reloc_set = info["relocs"]
    data_secs = info["data_secs"]

    # Read function
    func_bytes = read_function_bytes(
        os.path.join(BACKUP_DIR, actual_name), pe, rva, MAX_FUNC_SIZE
    )
    if not func_bytes:
        log.warning(f"    Cannot read function at {actual_name}+0x{rva:06X}")
        return False

    # Add to section (reserve spot to break circular dependencies)
    offset = code_sec.add_func(dll_name_lower, rva, func_bytes)
    stats["funcs"] += 1
    stats["max_depth"] = max(stats["max_depth"], depth)

    # Find and recursively transplant internal calls
    internal_calls = find_internal_calls(func_bytes, rva, pref_base, size, dll_name_lower)
    for call in internal_calls:
        callee_rva = call["target_rva"]
        if not code_sec.has_func(dll_name_lower, callee_rva):
            recursive_transplant(
                dll_name_lower, callee_rva,
                code_sec, data_sec,
                pd2_info,
                depth + 1, stats
            )

    # Find data references using relocation table
    iat_range = pd2_info[dll_name_lower].get("iat_range", (0, 0))
    data_refs = find_reloc_data_refs(func_bytes, rva, pref_base, reloc_set, data_secs)
    for ref in data_refs:
        ref_rva = ref["rva"]
        # Skip IAT references — these are handled via IAT forwarding in fixup_all
        if iat_range[0] <= ref_rva < iat_range[1]:
            stats["data_refs"] += 1
            continue
        data_sec.request(dll_name_lower, ref_rva, 256)
        stats["data_refs"] += 1

    return True


def fixup_all(dll_data: bytearray, code_rva: int, code_sec: CodeSection,
              data_rva: int | None, data_sec: DataSection,
              pd2_info: dict, target_base: int,
              target_pe: pefile.PE,
              target_iat_lookup: dict = None) -> dict:
    """Fix up all CALL/JMP and data references in transplanted code.

    target_iat_lookup: {(dll_name_lower, func_name_or_ordinal): iat_rva_in_target}
    Returns dict with fixup counts and list of RVAs needing relocation.
    """
    call_fixups = 0
    data_fixups = 0
    data_unresolved_count = 0
    data_unresolved_reasons = {}
    code_ref_fixups = 0
    code_ref_nulled = 0
    iat_fixups = 0
    iat_missing = []
    if target_iat_lookup is None:
        target_iat_lookup = {}
    reloc_rvas = []  # RVAs in target DLL that contain absolute addresses

    for (dll_lower, func_rva), func_offset in code_sec.func_map.items():
        if dll_lower not in pd2_info:
            continue

        info = pd2_info[dll_lower]
        pe = info["pe"]
        pref_base = info["pref_base"]
        size = info["size"]
        actual_name = info["name"]
        reloc_set = info["relocs"]
        data_secs = info["data_secs"]

        func_bytes = read_function_bytes(
            os.path.join(BACKUP_DIR, actual_name), pe, func_rva, MAX_FUNC_SIZE
        )
        if not func_bytes:
            continue

        # Fix internal CALL/JMP (relative — no relocation needed)
        internal_calls = find_internal_calls(func_bytes, func_rva, pref_base, size, dll_lower)
        for call in internal_calls:
            callee_rva = call["target_rva"]
            callee_offset = code_sec.get_offset(dll_lower, callee_rva)

            call_pos_in_section = func_offset + call["offset_in_func"]
            src_rva = code_rva + call_pos_in_section

            if callee_offset is None:
                # Unresolved callee — redirect to safe stub (XOR EAX,EAX; RET)
                # to prevent jumping to garbage addresses
                stub_rva = code_rva + SAFE_STUB_OFFSET
                new_rel32 = stub_rva - (src_rva + 5)
                file_off = target_pe.get_offset_from_rva(src_rva + 1)
                if file_off is not None and file_off + 4 <= len(dll_data):
                    struct.pack_into("<i", dll_data, file_off, new_rel32)
                log.info(f"    UNRESOLVED call: {dll_lower}+0x{func_rva:06X} "
                         f"offset +0x{call['offset_in_func']:X} -> "
                         f"{dll_lower}+0x{callee_rva:06X} "
                         f"(type={call.get('type','?')})")
                continue

            dst_rva = code_rva + callee_offset
            new_rel32 = dst_rva - (src_rva + 5)

            file_off = target_pe.get_offset_from_rva(src_rva + 1)
            if file_off is not None and file_off + 4 <= len(dll_data):
                struct.pack_into("<i", dll_data, file_off, new_rel32)
                call_fixups += 1

        # Fix data references (absolute addresses — need relocation entries)
        iat_map = info.get("iat_map", {})
        iat_range = info.get("iat_range", (0, 0))

        data_refs = find_reloc_data_refs(
            func_bytes, func_rva, pref_base, reloc_set, data_secs
        )
        for ref in data_refs:
            ref_rva = ref["rva"]

            # Check if this reference points to the IAT
            if iat_range[0] <= ref_rva < iat_range[1] and ref_rva in iat_map:
                # IAT reference: redirect to target DLL's IAT for the same import
                imp_dll, imp_func = iat_map[ref_rva]
                if isinstance(imp_func, str):
                    key = (imp_dll.lower(), imp_func)
                else:
                    key = (imp_dll.lower(), imp_func)
                target_iat_rva = target_iat_lookup.get(key)

                ref_pos_in_section = func_offset + ref["offset_in_func"]
                ref_rva_in_target = code_rva + ref_pos_in_section
                file_off = target_pe.get_offset_from_rva(ref_rva_in_target)

                if target_iat_rva is not None and file_off is not None and file_off + 4 <= len(dll_data):
                    new_abs = target_base + target_iat_rva
                    struct.pack_into("<I", dll_data, file_off, new_abs)
                    iat_fixups += 1
                    reloc_rvas.append(ref_rva_in_target)
                else:
                    iat_missing.append((imp_dll, imp_func))
                continue

            # Normal data reference — point to .xdat
            if data_rva is None:
                continue
            xdat_offset = data_sec.translate(dll_lower, ref_rva)
            if xdat_offset is None:
                # Check if this is an IAT-range ref that wasn't requested
                in_iat = iat_range[0] <= ref_rva < iat_range[1]
                in_iat_map = ref_rva in iat_map
                reason = "iat_gap" if (in_iat and not in_iat_map) else \
                         "iat_both" if (in_iat and in_iat_map) else "missing_range"
                data_unresolved_reasons[reason] = data_unresolved_reasons.get(reason, 0) + 1
                data_unresolved_count += 1

                # Unresolved data ref — NULL it out instead of leaving the PD2
                # address.  PD2 base (0x10000000) overlaps smackw32.dll at runtime,
                # so stale PD2 addresses read garbage causing hangs/crashes.
                ref_pos_in_section = func_offset + ref["offset_in_func"]
                ref_rva_in_target = code_rva + ref_pos_in_section
                file_off = target_pe.get_offset_from_rva(ref_rva_in_target)
                if file_off is not None and file_off + 4 <= len(dll_data):
                    struct.pack_into("<I", dll_data, file_off, 0)
                xdat_unresolved += 1
                continue

            # Compute new absolute address in target DLL
            new_abs = target_base + data_rva + xdat_offset

            # Find file offset of this reference in the transplanted code
            ref_pos_in_section = func_offset + ref["offset_in_func"]
            ref_rva_in_target = code_rva + ref_pos_in_section
            file_off = target_pe.get_offset_from_rva(ref_rva_in_target)
            if file_off is not None and file_off + 4 <= len(dll_data):
                struct.pack_into("<I", dll_data, file_off, new_abs)
                data_fixups += 1
                reloc_rvas.append(ref_rva_in_target)

        # Fix absolute code references (function pointers, callbacks)
        code_secs = info.get("code_secs", [])
        iat_range = info.get("iat_range", (0, 0))
        if code_secs:
            code_refs = find_reloc_code_refs(
                func_bytes, func_rva, pref_base, reloc_set,
                code_secs, data_secs, iat_range
            )
            for ref in code_refs:
                target_rva = ref["rva"]
                callee_offset = code_sec.get_offset(dll_lower, target_rva)
                if callee_offset is None:
                    # Code pointer target not transplanted — redirect to safe stub
                    # (xor eax,eax; ret) instead of NULL to prevent SEH recursion
                    stub_abs = target_base + code_rva + SAFE_STUB_OFFSET
                    ref_pos = func_offset + ref["offset_in_func"]
                    ref_rva_in_target = code_rva + ref_pos
                    file_off = target_pe.get_offset_from_rva(ref_rva_in_target)
                    if file_off is not None and file_off + 4 <= len(dll_data):
                        struct.pack_into("<I", dll_data, file_off, stub_abs)
                        code_ref_nulled += 1
                        reloc_rvas.append(ref_rva_in_target)
                    continue
                new_abs = target_base + code_rva + callee_offset
                ref_pos = func_offset + ref["offset_in_func"]
                ref_rva_in_target = code_rva + ref_pos
                file_off = target_pe.get_offset_from_rva(ref_rva_in_target)
                if file_off is not None and file_off + 4 <= len(dll_data):
                    struct.pack_into("<I", dll_data, file_off, new_abs)
                    code_ref_fixups += 1
                    reloc_rvas.append(ref_rva_in_target)

    # Fix pointers WITHIN .xdat that point to PD2 code/data.
    # Only checks the SOURCE DLL (same DLL the data came from), because:
    # - All PD2 DLLs share preferred base 0x10000000 (ambiguous cross-DLL match)
    # - On-disk data pointers target the same DLL; cross-DLL refs go through IAT
    xdat_fixups = 0
    xdat_unresolved = 0
    xdat_reloc_rvas = []
    if data_rva is not None:
        for (dll_lower, range_start), (xdat_offset, range_size) in data_sec.range_map.items():
            if dll_lower not in pd2_info:
                continue
            info = pd2_info[dll_lower]
            pref_base = info["pref_base"]
            reloc_set = info["relocs"]

            for i in range(0, range_size - 3, 1):
                src_rva = range_start + i
                if src_rva not in reloc_set:
                    continue

                xdat_pos = xdat_offset + i
                xdat_rva_in_target = data_rva + xdat_pos
                file_off = target_pe.get_offset_from_rva(xdat_rva_in_target)
                if file_off is None or file_off + 4 > len(dll_data):
                    continue

                val = struct.unpack_from("<I", dll_data, file_off)[0]
                if val < pref_base:
                    continue
                ptr_rva = val - pref_base

                # Does it point to transplanted code in the same DLL?
                code_offset = code_sec.get_offset(dll_lower, ptr_rva)
                if code_offset is not None:
                    new_val = target_base + code_rva + code_offset
                    struct.pack_into("<I", dll_data, file_off, new_val)
                    xdat_fixups += 1
                    xdat_reloc_rvas.append(xdat_rva_in_target)
                    continue

                # Does it point to data we copied from the same DLL?
                data_offset = data_sec.translate(dll_lower, ptr_rva)
                if data_offset is not None:
                    new_val = target_base + data_rva + data_offset
                    struct.pack_into("<I", dll_data, file_off, new_val)
                    xdat_fixups += 1
                    xdat_reloc_rvas.append(xdat_rva_in_target)
                    continue

                # Does it point to the IAT of the source PD2 DLL?
                iat_map_pd2 = pd2_info[dll_lower].get("iat_map", {})
                iat_range_pd2 = pd2_info[dll_lower].get("iat_range", (0, 0))
                if (iat_range_pd2[0] <= ptr_rva < iat_range_pd2[1]
                        and ptr_rva in iat_map_pd2 and target_iat_lookup):
                    imp_dll, imp_func = iat_map_pd2[ptr_rva]
                    key = (imp_dll.lower(), imp_func)
                    target_iat_rva_val = target_iat_lookup.get(key)
                    if target_iat_rva_val is not None:
                        new_val = target_base + target_iat_rva_val
                        struct.pack_into("<I", dll_data, file_off, new_val)
                        xdat_fixups += 1
                        xdat_reloc_rvas.append(xdat_rva_in_target)
                        continue

                # Pointer targets PD2 code/data NOT in the transplant set.
                # Point to safe stub (XOR EAX,EAX; RET) instead of NULL
                # to avoid recursive SEH crash from NULL handler dispatch.
                stub_abs = target_base + code_rva + SAFE_STUB_OFFSET
                struct.pack_into("<I", dll_data, file_off, stub_abs)
                xdat_unresolved += 1
                xdat_reloc_rvas.append(xdat_rva_in_target)
                log.debug(f"    UNRESOLVED .xdat ptr: dll={dll_lower} src_rva=0x{src_rva:06X} "
                          f"val=0x{val:08X} ptr_rva=0x{ptr_rva:06X} xdat_off=0x{xdat_pos:06X}")

    reloc_rvas.extend(xdat_reloc_rvas)

    if data_unresolved_count:
        log.info(f"    {data_unresolved_count} unresolved data refs: "
                 + ", ".join(f"{k}={v}" for k, v in sorted(data_unresolved_reasons.items())))

    return {"call_fixups": call_fixups, "data_fixups": data_fixups,
            "data_unresolved": data_unresolved_count,
            "data_unresolved_reasons": data_unresolved_reasons,
            "code_ref_fixups": code_ref_fixups, "code_ref_nulled": code_ref_nulled,
            "xdat_fixups": xdat_fixups, "xdat_unresolved": xdat_unresolved,
            "iat_fixups": iat_fixups, "iat_missing": iat_missing,
            "reloc_rvas": reloc_rvas}


def resolve_data_pointers_deep(code_sec: CodeSection, data_sec: DataSection,
                                pd2_info: dict,
                                max_iterations: int = 20,
                                max_total_size: int = 0,
                                runtime_dumps: dict = None) -> dict:
    """Iteratively resolve PD2 pointers found within copied .xdat data.

    After initial data_sec.build(), .xdat may contain absolute pointers back
    to PD2 DLL addresses that weren't included in the initial copy.  This
    function scans for such pointers and:
    - Code targets: recursively transplants the function
    - Data targets: requests the range and rebuilds .xdat
    Repeats until no new references are found or max_iterations reached.

    max_total_size: if nonzero, stop when code+data exceeds this byte budget
                    (prevents overflowing the DLL's address gap).
    """
    pd2_pe = {k: v["pe"] for k, v in pd2_info.items()}
    pd2_data_raw = {k: v["raw"] for k, v in pd2_info.items()}
    pd2_data_secs = {k: v["data_secs"] for k, v in pd2_info.items()}

    stats = {"iterations": 0, "new_code": 0, "new_data": 0}

    for iteration in range(max_iterations):
        # Check size budget before each pass
        if max_total_size:
            current = len(code_sec.data) + len(data_sec.data)
            if current >= max_total_size:
                log.info(f"    Deep resolve: stopping at budget "
                         f"({current} >= {max_total_size})")
                break
        new_code = 0
        new_data = 0

        for (dll_lower, range_start), (xdat_offset, range_size) in list(
            data_sec.range_map.items()
        ):
            if dll_lower not in pd2_info:
                continue
            info = pd2_info[dll_lower]
            pref_base = info["pref_base"]
            reloc_set = info["relocs"]
            dll_size = info["size"]
            iat_range = info.get("iat_range", (0, 0))

            for i in range(0, range_size - 3):
                src_rva = range_start + i
                if src_rva not in reloc_set:
                    continue

                if xdat_offset + i + 4 > len(data_sec.data):
                    continue
                val = struct.unpack_from("<I", data_sec.data, xdat_offset + i)[0]
                if val < pref_base:
                    continue
                ptr_rva = val - pref_base
                if ptr_rva == 0 or ptr_rva >= dll_size:
                    continue

                # Skip IAT pointers — handled separately in fixup_all
                if iat_range[0] <= ptr_rva < iat_range[1]:
                    continue

                # Already resolved?
                if code_sec.get_offset(dll_lower, ptr_rva) is not None:
                    continue
                if data_sec.translate(dll_lower, ptr_rva) is not None:
                    continue

                # Classify target as code or data
                is_code = any(
                    sec.VirtualAddress <= ptr_rva
                    < sec.VirtualAddress
                    + (sec.Misc_VirtualSize or sec.SizeOfRawData)
                    for sec in info["pe"].sections
                    if sec.Characteristics & 0x20000000  # EXECUTE
                )

                if is_code:
                    # Check budget before transplanting (can add many funcs)
                    if max_total_size:
                        current = len(code_sec.data) + len(data_sec.data)
                        if current >= max_total_size:
                            continue
                    ok = recursive_transplant(
                        dll_lower, ptr_rva, code_sec, data_sec, pd2_info
                    )
                    if ok:
                        new_code += 1
                else:
                    in_data = any(
                        s <= ptr_rva < e for s, e, _ in info["data_secs"]
                    )
                    if in_data:
                        data_sec.request(dll_lower, ptr_rva, 256)
                        new_data += 1

        stats["iterations"] = iteration + 1

        if new_code == 0 and new_data == 0:
            log.info(
                f"    Deep resolve converged after {iteration + 1} iteration(s)"
            )
            break

        stats["new_code"] += new_code
        stats["new_data"] += new_data
        log.info(
            f"    Deep resolve pass {iteration + 1}: "
            f"+{new_code} code, +{new_data} data"
        )

        # Rebuild data section with all pending (old + new)
        data_sec.data = bytearray()
        data_sec.range_map = {}
        data_sec.build(pd2_pe, pd2_data_raw, pd2_data_secs, runtime_dumps)

    return stats


def generate_init_stub(inits: list[tuple[int, int]], target_base: int) -> tuple[bytes, list[int]]:
    """Generate x86 initialization stub that sets global variables at DLL load.

    Args:
        inits: list of (rva, value) — globals to initialize
        target_base: ImageBase of the target DLL (for absolute addresses)

    Returns:
        (stub_bytes, reloc_rvas) — the stub code and list of RVAs within
        the stub that need relocation entries (the address operands of
        each MOV [addr], imm32 instruction).
    """
    code = bytearray()
    reloc_offsets = []  # offsets within stub that need relocs

    for rva, value in inits:
        addr = target_base + rva
        # MOV DWORD PTR [imm32], imm32  (C7 05 addr value)
        code += b'\xC7\x05'
        reloc_offsets.append(len(code))  # the address operand needs a reloc
        code += struct.pack('<I', addr)
        code += struct.pack('<I', value)

    code += b'\xC3'  # RET
    return bytes(code), reloc_offsets


def build_xdat_init_stub(code_sec: CodeSection, data_sec: DataSection,
                         code_rva: int, data_rva: int,
                         pd2_info: dict, target_base: int) -> tuple[bytes, list[int]]:
    """Build an initialization stub for .xdat globals that need non-zero values.

    Scans .xdat for zero DWORDs at relocatable positions where the PD2
    runtime dump has non-zero values. Generates MOV instructions to
    initialize them at DLL load time.

    Returns:
        (stub_bytes, reloc_rvas_within_stub) or (b'', []) if nothing to init.
    """
    if data_rva is None or not data_sec.data:
        return b'', []

    inits = []

    for (dll_lower, range_start), (xdat_offset, range_size) in data_sec.range_map.items():
        if dll_lower not in pd2_info:
            continue
        info = pd2_info[dll_lower]
        reloc_set = info["relocs"]
        pref_base = info["pref_base"]

        for i in range(0, range_size - 3, 4):
            src_rva = range_start + i
            if src_rva not in reloc_set:
                continue

            xdat_off = xdat_offset + i
            if xdat_off + 4 > len(data_sec.data):
                continue

            val = struct.unpack_from("<I", data_sec.data, xdat_off)[0]
            if val != 0:
                continue

            # This is a zero value at a relocatable position.
            # Check if the PE on-disk has a non-zero value that should be there.
            pe = info["pe"]
            try:
                file_off = pe.get_offset_from_rva(src_rva)
                if file_off is not None and file_off + 4 <= len(info["raw"]):
                    disk_val = struct.unpack_from("<I", info["raw"], file_off)[0]
                    if disk_val != 0:
                        # This pointer was on-disk but zeroed during sanitization
                        # or not copied. Initialize it in .xdat at load time.
                        xdat_rva = data_rva + xdat_off
                        # The value needs to be rebased: disk_val is relative to
                        # pref_base, but the pointer now lives in .xdat in the
                        # target DLL. The fixup_all pass should handle rebasing.
                        # We just restore the on-disk value here.
                        inits.append((xdat_rva, disk_val))
            except Exception:
                continue

    if not inits:
        return b'', []

    log.info(f"    Init stub: {len(inits)} zero-initialized globals to restore")
    return generate_init_stub(inits, target_base)


def inject_imports(dll_data: bytearray, imports: list[tuple[str, str | int]],
                   gap_limit: int = 0) -> tuple[bytearray, dict]:
    """Inject synthetic imports into a PE file.

    imports: list of (dll_name, func_name_or_ordinal) pairs
    gap_limit: if nonzero, max SizeOfImage allowed. If adding a new .ximp section
               would exceed this, merge import data into the last section instead.
    Returns: (modified_dll_data, iat_lookup) where iat_lookup maps
             (dll_name_lower, func_name_or_ordinal) -> absolute_rva_of_new_iat_entry
    """
    if not imports:
        return dll_data, {}

    # Group by DLL name
    by_dll = defaultdict(list)
    for dll_name, func in imports:
        by_dll[dll_name].append(func)

    # Build import data block:
    # Layout: [dll_names] [import_by_name structs] [ILT arrays] [IAT arrays] [import descriptors]
    import_data = bytearray()
    iat_lookup = {}

    # Phase 1: DLL name strings (null-terminated)
    dll_name_offsets = {}
    for dll_name in by_dll:
        dll_name_offsets[dll_name] = len(import_data)
        import_data.extend(dll_name.encode('ascii') + b'\x00')
        if len(import_data) % 2:
            import_data.append(0)

    # Phase 2: IMAGE_IMPORT_BY_NAME structs (2-byte hint + name string)
    ibn_offsets = {}  # (dll_name, func) -> offset in import_data
    for dll_name, funcs in by_dll.items():
        for func in funcs:
            if isinstance(func, str):
                ibn_offsets[(dll_name, func)] = len(import_data)
                import_data.extend(struct.pack("<H", 0))  # hint = 0
                import_data.extend(func.encode('ascii') + b'\x00')
                if len(import_data) % 2:
                    import_data.append(0)

    # Phase 3: ILT (Original First Thunk) arrays — one per DLL, null-terminated
    # Align to 4 bytes
    while len(import_data) % 4:
        import_data.append(0)

    ilt_offsets = {}  # dll_name -> offset of ILT array in import_data
    for dll_name, funcs in by_dll.items():
        ilt_offsets[dll_name] = len(import_data)
        for func in funcs:
            if isinstance(func, int):
                # Ordinal import
                import_data.extend(struct.pack("<I", 0x80000000 | func))
            else:
                # Named import: RVA to IMAGE_IMPORT_BY_NAME (will be fixed up later)
                import_data.extend(struct.pack("<I", ibn_offsets[(dll_name, func)]))
        import_data.extend(b'\x00\x00\x00\x00')  # null terminator

    # Phase 4: IAT (First Thunk) arrays — same structure as ILT
    while len(import_data) % 4:
        import_data.append(0)

    iat_offsets = {}  # dll_name -> offset of IAT array in import_data
    iat_entry_offsets = {}  # (dll_name, func) -> offset of specific IAT entry
    for dll_name, funcs in by_dll.items():
        iat_offsets[dll_name] = len(import_data)
        for i, func in enumerate(funcs):
            iat_entry_offsets[(dll_name, func)] = len(import_data)
            if isinstance(func, int):
                import_data.extend(struct.pack("<I", 0x80000000 | func))
            else:
                import_data.extend(struct.pack("<I", ibn_offsets[(dll_name, func)]))
        import_data.extend(b'\x00\x00\x00\x00')

    # Phase 5: Import descriptors — one per DLL + null sentinel
    while len(import_data) % 4:
        import_data.append(0)

    desc_offset = len(import_data)
    for dll_name in by_dll:
        # {OriginalFirstThunk, TimeDateStamp, ForwarderChain, Name, FirstThunk}
        import_data.extend(struct.pack("<IIIII",
            ilt_offsets[dll_name],      # will fix to RVA
            0,                           # TimeDateStamp
            0,                           # ForwarderChain
            dll_name_offsets[dll_name], # will fix to RVA
            iat_offsets[dll_name],      # will fix to RVA
        ))
    import_data.extend(b'\x00' * 20)  # null sentinel

    # Decide: new .ximp section or merge into last section?
    pe_check = pefile.PE(data=bytes(dll_data), fast_load=True)
    current_soi = pe_check.OPTIONAL_HEADER.SizeOfImage
    new_section_soi = current_soi + _align(len(import_data), 0x1000)
    merge_into_last = gap_limit and new_section_soi > gap_limit
    pe_check.close()

    if merge_into_last:
        # Merge import data into the last section to avoid SizeOfImage increase
        pe_m = pefile.PE(data=bytes(dll_data), fast_load=True)
        last_sec = pe_m.sections[-1]
        # Align import data start to 4 bytes within the section
        vsize = last_sec.Misc_VirtualSize
        aligned_start = (vsize + 3) & ~3
        import_offset_in_sec = aligned_start
        section_rva = last_sec.VirtualAddress + import_offset_in_sec
        new_vsize = import_offset_in_sec + len(import_data)
        new_raw_size = _align(new_vsize, 0x1000)

        # Expand the file and section
        sec_file_start = last_sec.PointerToRawData
        old_raw_size = last_sec.SizeOfRawData
        if new_raw_size > old_raw_size:
            # Need to expand the section's raw data
            insert_point = sec_file_start + old_raw_size
            extra = new_raw_size - old_raw_size
            dll_data[insert_point:insert_point] = b'\x00' * extra
        # Write import data
        write_off = sec_file_start + import_offset_in_sec
        dll_data[write_off:write_off + len(import_data)] = import_data

        # Update section header
        sec_hdr_off = last_sec.get_file_offset()
        # VirtualSize at offset 8 in section header
        struct.pack_into("<I", dll_data, sec_hdr_off + 8, new_vsize)
        # SizeOfRawData at offset 16
        struct.pack_into("<I", dll_data, sec_hdr_off + 16, new_raw_size)
        # Ensure WRITE characteristic (needed for IAT)
        old_chars = struct.unpack_from("<I", dll_data, sec_hdr_off + 36)[0]
        struct.pack_into("<I", dll_data, sec_hdr_off + 36, old_chars | 0x80000000)

        # Update SizeOfImage
        new_soi = _align(last_sec.VirtualAddress + new_vsize, 0x1000)
        if new_soi != current_soi:
            size_off = pe_m.OPTIONAL_HEADER.get_file_offset() + 56
            struct.pack_into("<I", dll_data, size_off, new_soi)

        pe_m.close()
        log.info(f"  Merged import data into last section at RVA 0x{section_rva:06X} "
                 f"(avoiding .ximp overflow)")
    else:
        # Normal: append as .ximp section
        dll_data, section_rva = append_section(
            dll_data, b'.ximp\x00\x00\x00', import_data,
            characteristics=0xC0000040  # INITIALIZED_DATA | READ | WRITE
        )

    # Fix up all internal offsets to be RVAs
    pe = pefile.PE(data=bytes(dll_data), fast_load=True)

    # Fix ILT entries (named imports: offset -> RVA)
    for dll_name, funcs in by_dll.items():
        for i, func in enumerate(funcs):
            if isinstance(func, str):
                ilt_entry_off = ilt_offsets[dll_name] + i * 4
                iat_entry_off = iat_offsets[dll_name] + i * 4
                ibn_rva = section_rva + ibn_offsets[(dll_name, func)]
                file_off = pe.get_offset_from_rva(section_rva + ilt_entry_off)
                struct.pack_into("<I", dll_data, file_off, ibn_rva)
                file_off2 = pe.get_offset_from_rva(section_rva + iat_entry_off)
                struct.pack_into("<I", dll_data, file_off2, ibn_rva)

    # Fix import descriptors
    for i, dll_name in enumerate(by_dll):
        desc_rva = section_rva + desc_offset + i * 20
        file_off = pe.get_offset_from_rva(desc_rva)
        struct.pack_into("<I", dll_data, file_off + 0, section_rva + ilt_offsets[dll_name])
        struct.pack_into("<I", dll_data, file_off + 12, section_rva + dll_name_offsets[dll_name])
        struct.pack_into("<I", dll_data, file_off + 16, section_rva + iat_offsets[dll_name])

    # Update DataDirectory[1] (IMPORT) to point to our new descriptors
    # We need to chain with existing imports. Read existing import directory.
    pe2 = pefile.PE(data=bytes(dll_data), fast_load=True)
    pe2.parse_data_directories(directories=[1])

    # Strategy: overwrite DataDirectory[1] to point to new descriptors only if
    # we can also include the old ones. Simpler: copy existing descriptors into
    # our section and point DataDirectory to our combined list.
    existing_descs = bytearray()
    if hasattr(pe2, 'DIRECTORY_ENTRY_IMPORT'):
        for entry in pe2.DIRECTORY_ENTRY_IMPORT:
            desc_file_off = entry.struct.get_file_offset()
            existing_descs.extend(dll_data[desc_file_off:desc_file_off + 20])

    pe2.close()
    pe.close()

    # Rebuild: put existing descriptors + new descriptors + sentinel
    combined_descs = existing_descs + dll_data[
        pe.get_offset_from_rva(section_rva + desc_offset):
        pe.get_offset_from_rva(section_rva + desc_offset) + len(by_dll) * 20
    ] + b'\x00' * 20

    # Hmm, this approach is fragile. Let me use a simpler strategy:
    # Instead of trying to combine import directories, I'll just point the
    # DataDirectory to a block that includes BOTH old and new descriptors.
    # Write combined descriptors into the .ximp section by expanding it.

    # Actually, the simplest approach: the PE loader reads import descriptors
    # sequentially from the DataDirectory pointer until it hits a null sentinel.
    # If we modify the existing null sentinel to be our first new descriptor,
    # and add a new null sentinel after our descriptors, it chains naturally.
    # This requires finding the null sentinel in the existing import directory.

    pe3 = pefile.PE(data=bytes(dll_data), fast_load=True)
    pe3.parse_data_directories(directories=[1])

    # Find the null sentinel (all-zero import descriptor after last real one)
    if hasattr(pe3, 'DIRECTORY_ENTRY_IMPORT') and pe3.DIRECTORY_ENTRY_IMPORT:
        last_desc = pe3.DIRECTORY_ENTRY_IMPORT[-1]
        # The null sentinel is 20 bytes after the last descriptor
        sentinel_file_off = last_desc.struct.get_file_offset() + 20
        sentinel_rva = pe3.get_rva_from_offset(sentinel_file_off)

        # Check if there's room to write our descriptors at the sentinel
        # We need (len(by_dll) + 1) * 20 bytes (new descs + new sentinel)
        need = (len(by_dll) + 1) * 20

        # Check if there's padding after the sentinel in the same section
        # This is risky — there might not be room. Instead, overwrite the
        # sentinel with a descriptor that has FirstThunk pointing to our
        # .ximp section's descriptors.

        # Simpler: overwrite DataDirectory to point to new combined list in .ximp
        # Build combined list in a new buffer
        combined = bytearray()
        for entry in pe3.DIRECTORY_ENTRY_IMPORT:
            fo = entry.struct.get_file_offset()
            combined.extend(dll_data[fo:fo + 20])
        # Add our new descriptors
        for i_d, dll_name in enumerate(by_dll):
            combined.extend(struct.pack("<IIIII",
                section_rva + ilt_offsets[dll_name],
                0, 0,
                section_rva + dll_name_offsets[dll_name],
                section_rva + iat_offsets[dll_name],
            ))
        combined.extend(b'\x00' * 20)  # sentinel

        # Write combined at the desc_offset position in .ximp
        desc_file_off = pe3.get_offset_from_rva(section_rva + desc_offset)
        # Make room: we need to overwrite from desc_offset onward
        # The combined list might be bigger than what was already there
        combined_rva = section_rva + desc_offset
        if desc_file_off + len(combined) <= len(dll_data):
            dll_data[desc_file_off:desc_file_off + len(combined)] = combined
        else:
            # Not enough room — extend the file
            extra = desc_file_off + len(combined) - len(dll_data)
            dll_data.extend(b'\x00' * extra)
            dll_data[desc_file_off:desc_file_off + len(combined)] = combined

        # Update DataDirectory[1] (Import)
        dd_offset = pe3.OPTIONAL_HEADER.get_file_offset() + 96 + 1 * 8  # 2nd entry (index 1)
        struct.pack_into("<II", dll_data, dd_offset, combined_rva, len(combined))

        # Update section VirtualSize to include the combined descriptors
        # (combined may be larger than the original new-only descriptors
        # because existing import descriptors are prepended)
        pe_fix = pefile.PE(data=bytes(dll_data), fast_load=True)
        last_s = pe_fix.sections[-1]
        sec_hdr_fix = last_s.get_file_offset()
        cur_vsize = struct.unpack_from("<I", dll_data, sec_hdr_fix + 8)[0]
        if merge_into_last:
            needed_vsize = import_offset_in_sec + desc_offset + len(combined)
        else:
            needed_vsize = desc_offset + len(combined)
        if needed_vsize > cur_vsize:
            struct.pack_into("<I", dll_data, sec_hdr_fix + 8, needed_vsize)
            new_raw = _align(needed_vsize, pe_fix.OPTIONAL_HEADER.FileAlignment)
            cur_raw = struct.unpack_from("<I", dll_data, sec_hdr_fix + 16)[0]
            if new_raw > cur_raw:
                insert_pt = last_s.PointerToRawData + cur_raw
                dll_data[insert_pt:insert_pt] = b'\x00' * (new_raw - cur_raw)
                struct.pack_into("<I", dll_data, sec_hdr_fix + 16, new_raw)
        pe_fix.close()

        # Update SizeOfImage if needed
        pe4 = pefile.PE(data=bytes(dll_data), fast_load=True)
        actual_end = 0
        for s in pe4.sections:
            end = s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)
            end_aligned = (end + 0xFFF) & ~0xFFF
            if end_aligned > actual_end:
                actual_end = end_aligned
        if actual_end > pe4.OPTIONAL_HEADER.SizeOfImage:
            size_off = pe4.OPTIONAL_HEADER.get_file_offset() + 56
            struct.pack_into("<I", dll_data, size_off, actual_end)
        pe4.close()

    pe3.close()

    # Build IAT lookup: (dll_name_lower, func) -> RVA in target
    for (dll_name, func), offset in iat_entry_offsets.items():
        iat_lookup[(dll_name.lower(), func)] = section_rva + offset

    return dll_data, iat_lookup


def _disable_relocs_in_range(dll_data: bytearray,
                             rva_start: int, rva_end: int) -> bytearray:
    """Disable (set type=0) any HIGHLOW reloc entries in [rva_start, rva_end)."""
    pe = pefile.PE(data=bytes(dll_data), fast_load=True)
    reloc_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    if not reloc_dd.VirtualAddress or not reloc_dd.Size:
        pe.close()
        return dll_data
    reloc_off = pe.get_offset_from_rva(reloc_dd.VirtualAddress)
    if reloc_off is None:
        pe.close()
        return dll_data
    pos = reloc_off
    end = reloc_off + reloc_dd.Size
    disabled = 0
    while pos + 8 <= end:
        page_rva = struct.unpack_from("<I", dll_data, pos)[0]
        block_size = struct.unpack_from("<I", dll_data, pos + 4)[0]
        if block_size < 8:
            break
        num_entries = (block_size - 8) // 2
        for i in range(num_entries):
            entry_off = pos + 8 + i * 2
            entry_val = struct.unpack_from("<H", dll_data, entry_off)[0]
            entry_type = entry_val >> 12
            entry_offset = entry_val & 0xFFF
            if entry_type == 3:
                rva = page_rva + entry_offset
                if rva_start <= rva < rva_end:
                    struct.pack_into("<H", dll_data, entry_off, entry_offset)
                    disabled += 1
        pos += block_size
    pe.close()
    if disabled:
        log.info(f"    Disabled {disabled} existing reloc entries in sentinel "
                 f"range 0x{rva_start:06X}-0x{rva_end:06X}")
    return dll_data


def _build_reloc_blocks(rvas: list[int]) -> bytearray:
    """Build PE relocation block data from a list of RVAs."""
    pages = defaultdict(list)
    for rva in rvas:
        page = rva & ~0xFFF
        pages[page].append(rva & 0xFFF)

    data = bytearray()
    for page in sorted(pages):
        offsets = sorted(pages[page])
        entries = [(3 << 12) | off for off in offsets]
        if len(entries) % 2:
            entries.append(0)
        block_size = 8 + len(entries) * 2
        data.extend(struct.pack("<II", page, block_size))
        for e in entries:
            data.extend(struct.pack("<H", e))
    return data


def rebuild_relocs(dll_data: bytearray, new_reloc_rvas: list[int]) -> bytearray:
    """Add new relocation entries to the PE.

    Strategy 1: Append new entries to the existing .reloc section's padding.
    This avoids growing SizeOfImage (critical for DLLs near their address gap).
    Multiple blocks for the same page are valid per PE spec.

    Strategy 2 (fallback): Rewrite the complete reloc table into the last
    section if .reloc section doesn't have enough padding.
    """
    if not new_reloc_rvas:
        return dll_data

    pe = pefile.PE(data=bytes(dll_data), fast_load=True)
    pe.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"],
    ])

    # Collect existing relocation RVAs, filtering out corrupt entries
    size_of_image = pe.OPTIONAL_HEADER.SizeOfImage
    existing = set()
    if hasattr(pe, 'DIRECTORY_ENTRY_BASERELOC'):
        for block in pe.DIRECTORY_ENTRY_BASERELOC:
            page_rva = block.struct.VirtualAddress
            # Skip entire block if page_rva is invalid
            if (page_rva & 0xFFF) != 0 or page_rva >= size_of_image:
                continue
            for entry in block.entries:
                if entry.type == 3:  # IMAGE_REL_BASED_HIGHLOW
                    if entry.rva < size_of_image:
                        existing.add(entry.rva)

    # Filter out entries that already exist
    truly_new = sorted(set(new_reloc_rvas) - existing)
    if not truly_new:
        pe.close()
        return dll_data

    # Build blocks for ONLY the new entries
    new_blocks = _build_reloc_blocks(truly_new)

    # Strategy 1: Try to append to existing .reloc section
    reloc_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    reloc_dir_rva = reloc_dd.VirtualAddress
    reloc_dir_size = reloc_dd.Size

    # Find the section containing the reloc directory
    reloc_sec = None
    for sec in pe.sections:
        if sec.VirtualAddress <= reloc_dir_rva < sec.VirtualAddress + max(sec.Misc_VirtualSize, sec.SizeOfRawData):
            reloc_sec = sec
            break

    appended_in_place = False
    if reloc_sec is not None:
        # Check if new blocks fit in the .reloc section's padding
        reloc_data_end = reloc_dir_rva + reloc_dir_size  # RVA where existing reloc data ends
        offset_in_sec = reloc_data_end - reloc_sec.VirtualAddress
        available_in_sec = reloc_sec.SizeOfRawData - offset_in_sec

        if available_in_sec >= len(new_blocks):
            # Great — append new blocks after existing reloc data
            file_off = reloc_sec.PointerToRawData + offset_in_sec
            dll_data[file_off:file_off + len(new_blocks)] = new_blocks

            # Update reloc directory size
            dd_base = pe.OPTIONAL_HEADER.get_file_offset() + 96
            reloc_dd_offset = dd_base + 5 * 8
            new_dir_size = reloc_dir_size + len(new_blocks)
            struct.pack_into("<II", dll_data, reloc_dd_offset,
                             reloc_dir_rva, new_dir_size)

            # Update .reloc section VirtualSize if needed
            sec_hdr_off = reloc_sec.get_file_offset()
            cur_vsize = reloc_sec.Misc_VirtualSize
            needed_vsize = offset_in_sec + len(new_blocks)
            if needed_vsize > cur_vsize:
                struct.pack_into("<I", dll_data, sec_hdr_off + 8, needed_vsize)

            appended_in_place = True
            log.info(f"    Appended {len(truly_new)} reloc entries in-place "
                     f"(+{len(new_blocks)}B in .reloc padding)")

    pe.close()

    if appended_in_place:
        return dll_data

    # Strategy 2: Rewrite complete reloc table into the last section
    all_relocs = sorted(existing | set(truly_new))
    reloc_data = _build_reloc_blocks(all_relocs)

    pe_m = pefile.PE(data=bytes(dll_data), fast_load=True)
    last_sec = pe_m.sections[-1]
    vsize = last_sec.Misc_VirtualSize
    raw_size = last_sec.SizeOfRawData

    # Align reloc data start to 4 bytes within the section
    aligned_start = (vsize + 3) & ~3
    reloc_rva = last_sec.VirtualAddress + aligned_start
    new_vsize = aligned_start + len(reloc_data)
    new_raw_needed = _align(new_vsize, pe_m.OPTIONAL_HEADER.FileAlignment)

    sec_file_start = last_sec.PointerToRawData
    sec_hdr_off = last_sec.get_file_offset()

    if new_raw_needed > raw_size:
        insert_point = sec_file_start + raw_size
        extra = new_raw_needed - raw_size
        dll_data[insert_point:insert_point] = b'\x00' * extra

    write_off = sec_file_start + aligned_start
    dll_data[write_off:write_off + len(reloc_data)] = reloc_data

    struct.pack_into("<I", dll_data, sec_hdr_off + 8, new_vsize)
    if new_raw_needed > raw_size:
        struct.pack_into("<I", dll_data, sec_hdr_off + 16, new_raw_needed)
    old_chars = struct.unpack_from("<I", dll_data, sec_hdr_off + 36)[0]
    struct.pack_into("<I", dll_data, sec_hdr_off + 36,
                     old_chars | 0x42000040)

    new_soi = _align(last_sec.VirtualAddress + new_vsize, 0x1000)
    old_soi = pe_m.OPTIONAL_HEADER.SizeOfImage
    if new_soi > old_soi:
        soi_off = pe_m.OPTIONAL_HEADER.get_file_offset() + 56
        struct.pack_into("<I", dll_data, soi_off, new_soi)

    dd_base = pe_m.OPTIONAL_HEADER.get_file_offset() + 96
    reloc_dd_offset = dd_base + 5 * 8
    struct.pack_into("<II", dll_data, reloc_dd_offset, reloc_rva, len(reloc_data))

    pe_m.close()
    log.info(f"    Rewrote complete reloc table in last section "
             f"({len(all_relocs)} entries, {len(reloc_data)} bytes)")
    return dll_data


def _scan_tls_accesses(pe, base):
    """Scan .xpat sections for FS:[0x2C] TLS access patterns.

    Returns list of (code_file_offset_of_addr, idx_rva_or_abs, idx_value) for
    each TLS access found.  For local references (address within this DLL),
    idx_rva_or_abs is the RVA and idx_value is the on-disk value.  For
    cross-DLL references (address in another DLL), idx_rva_or_abs is the
    absolute address (> SizeOfImage) and idx_value is None.
    """
    tls_pattern = bytes([0x64, 0xA1, 0x2C, 0x00, 0x00, 0x00])
    soi = pe.OPTIONAL_HEADER.SizeOfImage
    hits = []
    for sec in pe.sections:
        if b'.xpat' not in sec.Name:
            continue
        data = sec.get_data()
        sec_va = sec.VirtualAddress
        pos = 0
        while True:
            idx = data.find(tls_pattern, pos)
            if idx == -1:
                break
            # Look for MOV reg, [imm32] within next 20 bytes
            after = data[idx + 6:idx + 30]
            for i in range(len(after) - 5):
                if after[i:i + 2] in (b'\x8B\x0D', b'\x8B\x1D',
                                       b'\x8B\x35', b'\x8B\x3D'):
                    addr = struct.unpack_from('<I', after, i + 2)[0]
                    code_rva = sec_va + idx + 6 + i + 2
                    file_off = pe.get_offset_from_rva(code_rva)
                    if base <= addr < base + soi:
                        # Local reference — within this DLL
                        idx_rva = addr - base
                        try:
                            val = struct.unpack('<I', pe.get_data(idx_rva, 4))[0]
                        except Exception:
                            val = None
                        hits.append((file_off, idx_rva, val))
                    elif addr >= 0x10000:
                        # Cross-DLL reference — store absolute address, no value
                        hits.append((file_off, addr, None))
                    break
                elif after[i] == 0xA1:
                    addr = struct.unpack_from('<I', after, i + 1)[0]
                    code_rva = sec_va + idx + 6 + i + 1
                    file_off = pe.get_offset_from_rva(code_rva)
                    if base <= addr < base + soi:
                        idx_rva = addr - base
                        try:
                            val = struct.unpack('<I', pe.get_data(idx_rva, 4))[0]
                        except Exception:
                            val = None
                        hits.append((file_off, idx_rva, val))
                    elif addr >= 0x10000:
                        hits.append((file_off, addr, None))
                    break
            pos = idx + 1
    return hits


def inject_tls_directories(work_dir: str):
    """Post-processing: add PE TLS directories to host D2 DLLs.

    For each PD2 DLL that uses __declspec(thread) (PE TLS), a designated
    host D2 DLL gets a PE TLS directory. The Windows loader then automatically
    allocates a TLS slot and writes the index to the .xdat location where
    transplanted code expects it.

    Non-host D2 DLLs that contain code from the same PD2 source get their
    _tls_index references patched to point to the host's .xdat address.
    """
    # Build on_disk_value -> pd2_name mapping
    val_to_pd2 = {}
    for pd2_name, cfg in TLS_CONFIG.items():
        val_to_pd2[cfg["on_disk_value"]] = pd2_name

    # Step 1: Scan all output DLLs for TLS accesses
    all_accesses = {}  # dll_name -> [(file_off, idx_rva, value), ...]
    dll_bases = {}  # dll_name -> ImageBase
    for fname in os.listdir(work_dir):
        if not fname.lower().endswith('.dll'):
            continue
        path = os.path.join(work_dir, fname)
        pe = pefile.PE(path)
        base = pe.OPTIONAL_HEADER.ImageBase
        dll_bases[fname] = base
        hits = _scan_tls_accesses(pe, base)
        if hits:
            all_accesses[fname] = hits
        pe.close()

    if not all_accesses:
        return

    # Step 2: For each PD2 TLS source, find host's _tls_index RVA
    # and add PE TLS directory to host
    host_tls_info = {}  # pd2_name -> (host_dll, host_base, host_idx_rva)

    for pd2_name, cfg in TLS_CONFIG.items():
        host_dll = cfg["host"]
        on_disk_val = cfg["on_disk_value"]
        host_hits = all_accesses.get(host_dll, [])

        # Find the _tls_index .xdat RVA in the host
        host_idx_rva = None
        for file_off, idx_rva, val in host_hits:
            if val == on_disk_val:
                host_idx_rva = idx_rva
                break

        if host_idx_rva is None:
            # Host DLL doesn't have TLS accesses from this PD2 source
            # Check if ANY DLL has it — pick an alternate host
            for dll_name, hits in all_accesses.items():
                for file_off, idx_rva, val in hits:
                    if val == on_disk_val:
                        host_dll = dll_name
                        host_idx_rva = idx_rva
                        cfg["host"] = host_dll
                        break
                if host_idx_rva is not None:
                    break

        if host_idx_rva is None:
            continue

        host_base = dll_bases[host_dll]
        host_tls_info[pd2_name] = (host_dll, host_base, host_idx_rva)

        # Add PE TLS directory to the host DLL
        host_path = os.path.join(work_dir, host_dll)
        with open(host_path, "rb") as f:
            dll_data = bytearray(f.read())

        pe = pefile.PE(data=bytes(dll_data), fast_load=True)

        # Check if DLL already has a TLS directory
        tls_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[9]
        if tls_dd.VirtualAddress and tls_dd.Size:
            log.info(f"  {host_dll}: already has TLS directory, skipping")
            pe.close()
            continue

        # Find the section containing the _tls_index variable
        idx_sec = None
        for sec in pe.sections:
            if sec.VirtualAddress <= host_idx_rva < sec.VirtualAddress + max(
                    sec.Misc_VirtualSize, sec.SizeOfRawData):
                idx_sec = sec
                break

        if idx_sec is None:
            log.warning(f"  {host_dll}: can't find section for _tls_index at "
                        f"RVA 0x{host_idx_rva:06X}")
            pe.close()
            continue

        # Append TLS structures to the end of the _tls_index section.
        # Layout: [static_bufs...] [template_data] [callbacks(4B)] [TLS_DIR(24B)]
        template = bytearray(cfg["template"])
        ptr_offsets = cfg.get("ptr_offsets", [])
        sec_hdr_off = idx_sec.get_file_offset()
        old_vsize = idx_sec.Misc_VirtualSize
        old_raw = idx_sec.SizeOfRawData

        # Align append offset to 4 bytes
        append_voffset = (old_vsize + 3) & ~3

        # Allocate static buffers for TLS template pointer fields.
        # These are pointed to by the template and get relocated with the DLL.
        STATIC_BUF_SIZE = 64  # bytes per pointer slot
        static_buf_rvas = {}  # ptr_offset -> RVA of its static buffer
        extra_reloc_rvas = []  # reloc entries for template pointer fields
        buf_offset = append_voffset
        for poff in ptr_offsets:
            buf_rva = idx_sec.VirtualAddress + buf_offset
            static_buf_rvas[poff] = buf_rva
            # Patch template to point to this buffer (preferred-base absolute addr)
            struct.pack_into("<I", template, poff, host_base + buf_rva)
            buf_offset += STATIC_BUF_SIZE

        template_rva = idx_sec.VirtualAddress + buf_offset
        callbacks_rva = template_rva + len(template)
        tls_dir_rva = callbacks_rva + 4  # null callbacks array = 4 bytes

        # Build the data to append
        tls_data = bytearray()
        # Padding to alignment
        tls_data.extend(b'\x00' * (append_voffset - old_vsize))
        # Static buffers: first DWORD of each points to itself+4 (self-referential)
        # This handles double-indirection: TLS[0] -> buf -> buf+4 -> writable storage
        extra_reloc_rvas = []
        for poff in ptr_offsets:
            buf_rva = static_buf_rvas[poff]
            buf = bytearray(STATIC_BUF_SIZE)
            # buf[0:4] = absolute address of buf+4
            struct.pack_into("<I", buf, 0, host_base + buf_rva + 4)
            extra_reloc_rvas.append(buf_rva)  # reloc for buf[0]
            tls_data.extend(buf)
        # TLS template data (with patched pointers)
        tls_data.extend(template)
        # Callbacks array (null terminator only)
        tls_data.extend(b'\x00' * 4)
        # IMAGE_TLS_DIRECTORY32
        tls_dir = struct.pack("<IIIIII",
            host_base + template_rva,                    # StartAddressOfRawData
            host_base + template_rva + len(template),    # EndAddressOfRawData
            host_base + host_idx_rva,                    # AddressOfIndex
            host_base + callbacks_rva,                   # AddressOfCallBacks
            0,                                           # SizeOfZeroFill
            cfg["chars"],                                # Characteristics
        )
        tls_data.extend(tls_dir)

        static_total = STATIC_BUF_SIZE * len(ptr_offsets)
        new_vsize = append_voffset + static_total + len(template) + 4 + 24
        new_raw_size = _align(new_vsize, 0x1000)

        # Expand the section's raw data if needed
        sec_file_start = idx_sec.PointerToRawData
        if new_raw_size > old_raw:
            insert_point = sec_file_start + old_raw
            extra = new_raw_size - old_raw
            dll_data[insert_point:insert_point] = b'\x00' * extra

        # Write TLS data
        write_off = sec_file_start + (append_voffset - (append_voffset - old_vsize))
        # Actually: file offset = PointerToRawData + virtual_offset_within_section
        write_off = sec_file_start + old_vsize
        # Write padding + template + callbacks + directory
        dll_data[write_off:write_off + len(tls_data)] = tls_data

        # Update section header: VirtualSize
        struct.pack_into("<I", dll_data, sec_hdr_off + 8, new_vsize)
        # Update section header: SizeOfRawData
        struct.pack_into("<I", dll_data, sec_hdr_off + 16, new_raw_size)
        # Ensure WRITE on section (loader needs to write AddressOfIndex)
        old_chars = struct.unpack_from("<I", dll_data, sec_hdr_off + 36)[0]
        struct.pack_into("<I", dll_data, sec_hdr_off + 36,
                         old_chars | 0x80000000)  # IMAGE_SCN_MEM_WRITE

        # Update SizeOfImage if needed
        new_soi = _align(idx_sec.VirtualAddress + new_vsize, 0x1000)
        old_soi = pe.OPTIONAL_HEADER.SizeOfImage
        if new_soi > old_soi:
            soi_off = pe.OPTIONAL_HEADER.get_file_offset() + 56
            struct.pack_into("<I", dll_data, soi_off, new_soi)

        # Update DataDirectory[9] (TLS)
        dd_off = pe.OPTIONAL_HEADER.get_file_offset() + 96 + 9 * 8
        struct.pack_into("<II", dll_data, dd_off, tls_dir_rva, 24)

        pe.close()

        # Add relocation entries for the TLS directory's absolute addresses
        # AND for template pointer fields (so they're adjusted when DLL is relocated)
        tls_reloc_rvas = [
            tls_dir_rva + 0,   # StartAddressOfRawData
            tls_dir_rva + 4,   # EndAddressOfRawData
            tls_dir_rva + 8,   # AddressOfIndex
            tls_dir_rva + 12,  # AddressOfCallBacks
        ]
        # Also add reloc entries for template pointer fields and static buffer pointers
        for poff in ptr_offsets:
            tls_reloc_rvas.append(template_rva + poff)  # template -> static buf
        tls_reloc_rvas.extend(extra_reloc_rvas)  # static buf[0] -> buf+4
        dll_data = rebuild_relocs(dll_data, tls_reloc_rvas)

        with open(host_path, "wb") as f:
            f.write(dll_data)

        buf_info = f", {len(ptr_offsets)} static bufs" if ptr_offsets else ""
        log.info(f"  {host_dll}: added PE TLS directory for {pd2_name} "
                 f"(template={len(template)}B, _tls_index at RVA 0x{host_idx_rva:06X}"
                 f"{buf_info})")

    # Build reverse lookup: host_abs_addr -> (pd2_name, host_dll, host_base, host_idx_rva)
    # Used to resolve cross-DLL TLS references by target absolute address.
    host_addr_to_pd2 = {}
    for pd2_name, (host_dll, host_base, host_idx_rva) in host_tls_info.items():
        host_abs = host_base + host_idx_rva
        host_addr_to_pd2[host_abs] = (pd2_name, host_dll, host_base, host_idx_rva)

    # Step 3: Patch non-host DLLs to reference host's _tls_index address
    for dll_name, hits in all_accesses.items():
        path = os.path.join(work_dir, dll_name)
        with open(path, "rb") as f:
            dll_data = bytearray(f.read())

        patched = 0
        for file_off, idx_rva_or_abs, val in hits:
            pd2_name = None
            host_dll = host_base = host_idx_rva = None

            if val is not None and val in val_to_pd2:
                # Local reference with known on-disk value
                pd2_name = val_to_pd2[val]
            elif val is None and idx_rva_or_abs in host_addr_to_pd2:
                # Cross-DLL reference: absolute address matches a known host
                pd2_name = host_addr_to_pd2[idx_rva_or_abs][0]

            if pd2_name is None or pd2_name not in host_tls_info:
                continue
            host_dll, host_base, host_idx_rva = host_tls_info[pd2_name]

            if dll_name == host_dll:
                # This DLL IS the host — _tls_index is local, no patching needed
                continue

            # Patch the instruction's address operand to point to host's _tls_index
            host_abs_addr = host_base + host_idx_rva
            struct.pack_into("<I", dll_data, file_off, host_abs_addr)
            patched += 1

        if patched:
            with open(path, "wb") as f:
                f.write(dll_data)
            log.info(f"  {dll_name}: patched {patched} TLS references to "
                     f"cross-DLL host addresses")


def init_tls_static_vars(work_dir: str):
    """Post-processing: initialize MSVC CRT TLS static variables in .xpat.

    Transplanted PD2 code using __declspec(thread) has MSVC CRT accessor
    functions that return pointers to static variables. These variables should
    be initialized by the CRT's DllMain, but since PD2 DLLs aren't loaded,
    they remain NULL. This causes crashes when dereferenced.

    Fix: find all TLS getter functions by pattern, extract the static variable
    RVAs they return, and initialize them to point to a shared writable buffer.
    """
    # TLS getter pattern: MOV EAX, FS:[0x2C]; MOV ECX, [_tls_index]; MOV ECX, [EAX+ECX*4]
    TLS_BLOCK_ACCESS = bytes([0x64, 0xA1, 0x2C, 0x00, 0x00, 0x00, 0x8B, 0x0D])
    TLS_DEREF = bytes([0x8B, 0x0C, 0x88])
    SLOT_SIZE = 64  # bytes per TLS variable slot

    for fname in os.listdir(work_dir):
        if not fname.lower().endswith('.dll'):
            continue
        path = os.path.join(work_dir, fname)
        with open(path, "rb") as f:
            dll_data = bytearray(f.read())

        pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        base = pe.OPTIONAL_HEADER.ImageBase
        soi = pe.OPTIONAL_HEADER.SizeOfImage

        xpat_sec = None
        for sec in pe.sections:
            if b'.xpat' in sec.Name:
                xpat_sec = sec
                break
        if xpat_sec is None:
            pe.close()
            continue

        xpat_data = pe.get_data(xpat_sec.VirtualAddress, xpat_sec.Misc_VirtualSize)

        # Find all TLS getter return variable RVAs
        var_rvas = []
        i = 0
        while i < len(xpat_data) - 30:
            if (xpat_data[i:i+8] == TLS_BLOCK_ACCESS
                    and xpat_data[i+12:i+15] == TLS_DEREF):
                # Found TLS block access. Scan ahead for MOV EAX, imm32 (B8)
                for j in range(15, min(50, len(xpat_data) - i - 5)):
                    if xpat_data[i+j] == 0xB8:
                        addr = struct.unpack_from("<I", xpat_data, i+j+1)[0]
                        if base <= addr < base + soi:
                            rva = addr - base
                            if rva not in var_rvas:
                                var_rvas.append(rva)
                        break
                i += 15
            else:
                i += 1

        if not var_rvas:
            pe.close()
            continue

        # Allocate a shared buffer at the end of .xpat for all TLS variables
        sec_hdr_off = xpat_sec.get_file_offset()
        old_vsize = xpat_sec.Misc_VirtualSize
        old_raw = xpat_sec.SizeOfRawData

        buf_voffset = (old_vsize + 3) & ~3
        total_buf_size = SLOT_SIZE * len(var_rvas)
        new_vsize = buf_voffset + total_buf_size
        new_raw = _align(new_vsize, 0x1000)

        # Check if there's room to grow .xpat without overlapping next section
        next_sec_va = None
        for sec in pe.sections:
            if sec.VirtualAddress > xpat_sec.VirtualAddress:
                if next_sec_va is None or sec.VirtualAddress < next_sec_va:
                    next_sec_va = sec.VirtualAddress
        available_va = (next_sec_va - xpat_sec.VirtualAddress) if next_sec_va else 0x7FFFFFFF
        if new_vsize > available_va:
            pe.close()
            log.warning(f"  {fname}: skipping TLS init (need 0x{new_vsize:X}, "
                        f"available 0x{available_va:X} before next section)")
            continue

        # Expand raw data if needed
        sec_file_start = xpat_sec.PointerToRawData
        if new_raw > old_raw:
            insert_point = sec_file_start + old_raw
            extra = new_raw - old_raw
            dll_data[insert_point:insert_point] = b'\x00' * extra
            # Update subsequent sections' PointerToRawData
            sec_table_off = (pe.FILE_HEADER.get_file_offset() + 20 +
                             pe.FILE_HEADER.SizeOfOptionalHeader)
            for si in range(pe.FILE_HEADER.NumberOfSections):
                s_off = sec_table_off + si * 40
                s_prd = struct.unpack_from("<I", dll_data, s_off + 20)[0]
                if s_prd > sec_file_start:
                    struct.pack_into("<I", dll_data, s_off + 20, s_prd + extra)

        # Update .xpat section header
        struct.pack_into("<I", dll_data, sec_hdr_off + 8, new_vsize)
        struct.pack_into("<I", dll_data, sec_hdr_off + 16, new_raw)

        # Update SizeOfImage if needed
        new_soi = _align(xpat_sec.VirtualAddress + new_vsize,
                         pe.OPTIONAL_HEADER.SectionAlignment)
        if new_soi > soi:
            soi_off = pe.OPTIONAL_HEADER.get_file_offset() + 56
            struct.pack_into("<I", dll_data, soi_off, new_soi)

        pe.close()

        # Initialize each static variable to point to its buffer slot
        reloc_rvas = []
        for idx, var_rva in enumerate(var_rvas):
            slot_rva = xpat_sec.VirtualAddress + buf_voffset + idx * SLOT_SIZE
            slot_abs = base + slot_rva
            # Write the slot address into the static variable
            var_file_off = None
            for sec in pefile.PE(data=bytes(dll_data), fast_load=True).sections:
                if sec.VirtualAddress <= var_rva < sec.VirtualAddress + max(
                        sec.Misc_VirtualSize, sec.SizeOfRawData):
                    var_file_off = sec.PointerToRawData + (var_rva - sec.VirtualAddress)
                    break
            if var_file_off is not None and var_file_off + 4 <= len(dll_data):
                struct.pack_into("<I", dll_data, var_file_off, slot_abs)
                reloc_rvas.append(var_rva)

        # Add relocation entries for the initialized variables
        if reloc_rvas:
            dll_data = rebuild_relocs(dll_data, reloc_rvas)

        with open(path, "wb") as f:
            f.write(dll_data)
        log.info(f"  {fname}: initialized {len(reloc_rvas)} TLS static variables "
                 f"with buffer slots ({total_buf_size}B total)")


# PD2 DLLs whose .xpat hooks should be stubbed (code depends on PD2 CRT init)
# Only stub SGD2FreeDisplayFix — SGD2FreeRes hooks replace critical display init
# code whose original bytes are incomplete in the catalog.
TLS_DEPENDENT_PD2_DLLS = {
    "sgd2freedisplayfix.dll",
    "sgd2freeres.dll",
    "bh.dll",
    # BH.dll is a display/UI mod (maphack, item filter, item info overlay).
    # Its hooks modify rendering/display, not data formats.  The deep call
    # chains hit max recursion depth, leaving unresolved internal calls that
    # return 0 from the safe stub — if a caller uses that as a function
    # pointer, it crashes at EIP=0.
    # ProjectDiablo/PD2_EXT hooks are the core data-format transplant —
    # they've been copied to .xpat and MUST be kept.
}

# DLLs where SGD2FreeRes hooks must NOT be stubbed because they handle
# display initialization (resolution setup, surface creation) that works
# correctly with the force-default resolution patch.
SGD2FREERES_STUB_SKIP_DLLS = {
    "d2ddraw.dll",
    "d2gfx.dll",
    "d2direct3d.dll",
    "d2glide.dll",
    "d2gdi.dll",
}


def stub_tls_dependent_hooks(work_dir: str, catalog: list,
                             orig_dir: str = None):
    """Post-processing: neutralize hooks to PD2 DLLs that won't be loaded.

    Two strategies depending on hook type:
    - CALL hooks: restore original 5 bytes at the call site AND any companion
      NOP hooks adjacent to the CALL.  Companion NOPs replace instructions
      that were subsumed by the PD2 hook; without restoring them, partial
      instruction restoration corrupts the code (e.g. 5-byte push imm32
      split across CALL orig + NOP region).
    - JMP hooks: stub the .xpat target with XOR EAX,EAX; RET since NOP-ing
      a JMP would change control flow.  Also write the original hook bytes
      back if available, to restore the original JMP target.

    Additionally, .xpat targets are stubbed (XOR EAX,EAX; RET) as a safety
    net for any indirect callers.
    """
    from collections import defaultdict

    # Group CALL/JMP hooks by source DLL (skip NOPs — they're just padding)
    hooks_by_src = defaultdict(list)
    for h in catalog:
        if h["type"] not in ("CALL", "JMP"):
            continue
        tmod = (h.get("tmod") or "").lower()
        if tmod in TLS_DEPENDENT_PD2_DLLS:
            hooks_by_src[h["src"]].append(h)

    # Index NOP hooks by (src_dll_lower, rva) for companion lookup
    nop_hooks = {}  # (src_lower, rva) -> hook entry
    for h in catalog:
        if h["type"] == "NOP":
            nop_hooks[(h["src"].lower(), h["rva"])] = h

    # Cache backup DLL data for restoring companion NOPs
    backup_cache = {}  # src_lower -> (bytes, PE)

    def _get_backup(src_lower):
        if src_lower not in backup_cache:
            if not orig_dir:
                backup_cache[src_lower] = None
                return None
            bpath = None
            for bf in os.listdir(orig_dir):
                if bf.lower() == src_lower:
                    bpath = os.path.join(orig_dir, bf)
                    break
            if not bpath:
                backup_cache[src_lower] = None
                return None
            with open(bpath, "rb") as f:
                bdata = f.read()
            try:
                bpe = pefile.PE(data=bdata, fast_load=True)
                backup_cache[src_lower] = (bdata, bpe)
            except pefile.PEFormatError:
                backup_cache[src_lower] = None
        return backup_cache[src_lower]

    STUB = b'\x33\xC0\xC3'  # XOR EAX,EAX; RET
    NOP5 = b'\x90' * 5

    for src_dll, hooks in hooks_by_src.items():
        if src_dll.lower() in SKIP_TRANSPLANT_DLLS:
            continue
        path = os.path.join(work_dir, src_dll)
        if not os.path.isfile(path):
            for fname in os.listdir(work_dir):
                if fname.lower() == src_dll.lower():
                    path = os.path.join(work_dir, fname)
                    break
            else:
                continue

        with open(path, "rb") as f:
            dll_data = bytearray(f.read())

        pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        base = pe.OPTIONAL_HEADER.ImageBase
        nop_calls = 0
        restored_companions = 0
        stubbed_jmps = 0
        stubbed_targets = set()
        src_lower = src_dll.lower()

        for h in hooks:
            hook_rva = h["rva"]
            file_off = pe.get_offset_from_rva(hook_rva)
            if file_off is None or file_off + 5 > len(dll_data):
                continue

            opcode = dll_data[file_off]
            if opcode not in (0xE8, 0xE9):
                continue

            # Compute the .xpat target RVA from the rel32 operand
            rel32 = struct.unpack_from("<i", dll_data, file_off + 1)[0]
            target_rva = hook_rva + 5 + rel32

            # Stub the .xpat target as safety net (if not already done)
            if target_rva not in stubbed_targets:
                target_off = pe.get_offset_from_rva(target_rva)
                if target_off is not None and target_off + len(STUB) <= len(dll_data):
                    dll_data[target_off:target_off + len(STUB)] = STUB
                stubbed_targets.add(target_rva)

            if opcode == 0xE8:  # CALL
                # Restore original bytes at the call site.  The orig field
                # has the 5 bytes that were there before PD2's CALL hook.
                orig_hex = h.get("orig", "")
                if orig_hex and len(orig_hex) >= 10:
                    orig_bytes = bytes.fromhex(orig_hex[:10])
                    dll_data[file_off:file_off + 5] = orig_bytes
                else:
                    dll_data[file_off:file_off + 5] = NOP5
                nop_calls += 1

                # Restore companion NOP hooks adjacent to this CALL.
                # PD2 hooks often replace more than 5 bytes: the CALL hook
                # covers the first 5, and a companion NOP covers the rest.
                # Without restoring the NOP, instructions split across the
                # CALL/NOP boundary are corrupted (e.g. push imm32).
                companion_rva = hook_rva + 5
                nh = nop_hooks.get((src_lower, companion_rva))
                if nh:
                    nop_sz = nh["sz"]
                    nop_orig_hex = nh.get("orig", "")
                    nop_orig = bytes.fromhex(nop_orig_hex) if nop_orig_hex else b""
                    # If catalog orig is truncated, read from backup
                    if len(nop_orig) < nop_sz:
                        bak = _get_backup(src_lower)
                        if bak:
                            bdata, bpe = bak
                            boff = bpe.get_offset_from_rva(companion_rva)
                            if boff is not None and boff + nop_sz <= len(bdata):
                                nop_orig = bdata[boff:boff + nop_sz]
                    if len(nop_orig) >= nop_sz:
                        nop_off = pe.get_offset_from_rva(companion_rva)
                        if nop_off is not None and nop_off + nop_sz <= len(dll_data):
                            dll_data[nop_off:nop_off + nop_sz] = nop_orig[:nop_sz]
                            restored_companions += 1

            else:  # JMP (0xE9)
                orig_hex = h.get("orig", "")
                if orig_hex and len(orig_hex) >= 10:
                    orig_bytes = bytes.fromhex(orig_hex[:10])
                    dll_data[file_off:file_off + 5] = orig_bytes
                stubbed_jmps += 1

        pe.close()
        if nop_calls or stubbed_jmps:
            with open(path, "wb") as f:
                f.write(dll_data)
            parts = [f"{src_dll}: restored {nop_calls} CALL sites"]
            if restored_companions:
                parts[0] += f" (+{restored_companions} companion NOPs)"
            parts.append(f"handled {stubbed_jmps} JMP hooks "
                         f"({len(stubbed_targets)} .xpat targets stubbed)")
            log.info(f"  {', '.join(parts)}")

    # Clean up backup cache
    for cached in backup_cache.values():
        if cached:
            cached[1].close()


def revert_unresolved_hooks(work_dir: str, catalog: list,
                            orig_dir: str = None):
    """Post-processing: revert CALL/JMP hooks with unresolved targets.

    These are hooks where tmod is None — the target module wasn't resolved
    during catalog extraction.  Their rel32 operands compute to addresses
    outside the DLL image, meaning they point to garbage.  They must be
    reverted to original bytes to prevent crashes.

    Unlike stub_tls_dependent_hooks (which handles hooks to known PD2 DLLs),
    these hooks have no valid target at all.
    """
    from collections import defaultdict

    hooks_by_src = defaultdict(list)
    for h in catalog:
        if h["type"] not in ("CALL", "JMP"):
            continue
        tmod = h.get("tmod")
        if tmod is not None and tmod != "":
            continue  # Has a resolved target module — skip
        hooks_by_src[h["src"].lower()].append(h)

    if not hooks_by_src:
        log.info("  No unresolved CALL/JMP hooks found")
        return

    # Cache original DLL data for fallback reads
    orig_cache = {}

    def get_orig_bytes(src_dll_lower, rva, sz):
        if not orig_dir:
            return None
        if src_dll_lower not in orig_cache:
            orig_path = None
            if os.path.isdir(orig_dir):
                for fname in os.listdir(orig_dir):
                    if fname.lower() == src_dll_lower:
                        orig_path = os.path.join(orig_dir, fname)
                        break
            if not orig_path or not os.path.isfile(orig_path):
                orig_cache[src_dll_lower] = None
                return None
            with open(orig_path, "rb") as f:
                orig_data = bytearray(f.read())
            try:
                orig_pe = pefile.PE(data=bytes(orig_data), fast_load=True)
                orig_cache[src_dll_lower] = (orig_data, orig_pe)
            except Exception:
                orig_cache[src_dll_lower] = None
                return None

        cached = orig_cache[src_dll_lower]
        if cached is None:
            return None
        orig_data, orig_pe = cached
        try:
            off = orig_pe.get_offset_from_rva(rva)
            if off is not None and off + sz <= len(orig_data):
                return bytes(orig_data[off:off + sz])
        except Exception:
            pass
        return None

    NOP5 = b'\x90' * 5

    for src_dll_lower, hooks in hooks_by_src.items():
        if src_dll_lower in SKIP_TRANSPLANT_DLLS:
            continue
        src_dll = hooks[0]["src"]
        path = os.path.join(work_dir, src_dll)
        if not os.path.isfile(path):
            for fname in os.listdir(work_dir):
                if fname.lower() == src_dll_lower:
                    path = os.path.join(work_dir, fname)
                    break
            else:
                continue

        with open(path, "rb") as f:
            dll_data = bytearray(f.read())

        pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        image_size = pe.OPTIONAL_HEADER.SizeOfImage
        reverted = 0
        from_backup = 0

        for h in hooks:
            hook_rva = h["rva"]
            file_off = pe.get_offset_from_rva(hook_rva)
            if file_off is None or file_off + 5 > len(dll_data):
                continue

            opcode = dll_data[file_off]
            if opcode not in (0xE8, 0xE9):
                continue

            # Verify target is outside image (confirms it's garbage)
            rel32 = struct.unpack_from("<i", dll_data, file_off + 1)[0]
            target_rva = hook_rva + 5 + rel32
            if 0 <= target_rva < image_size:
                # Target is within image — might be valid, skip
                continue

            # Restore original bytes
            orig_hex = h.get("orig", "")
            if orig_hex and len(orig_hex) >= 10:
                orig_bytes = bytes.fromhex(orig_hex[:10])
                dll_data[file_off:file_off + 5] = orig_bytes
                reverted += 1
            else:
                # Try backup DLL
                backup_bytes = get_orig_bytes(src_dll_lower, hook_rva, 5)
                if backup_bytes and len(backup_bytes) == 5:
                    dll_data[file_off:file_off + 5] = backup_bytes
                    reverted += 1
                    from_backup += 1
                else:
                    # Last resort: NOP
                    dll_data[file_off:file_off + 5] = NOP5
                    reverted += 1

        pe.close()

        if reverted:
            with open(path, "wb") as f:
                f.write(dll_data)
            parts = [f"{src_dll}: reverted {reverted} unresolved CALL/JMP hooks"]
            if from_backup:
                parts.append(f"{from_backup} from backup")
            log.info(f"  {' ('.join(parts)}{')'  if len(parts) > 1 else ''}")

    # Clean up
    for cached in orig_cache.values():
        if cached:
            cached[1].close()


def redirect_pd2_addr_patches(work_dir: str, catalog: list,
                              transplant_maps: dict, pd2_bases: dict):
    """Redirect PD2 absolute addresses in PATCH hooks to transplanted locations.

    PATCH hooks in the output_exe DLLs contain absolute pointers to PD2 DLLs
    (0x10xxxxxx).  These were written by PD2 at runtime to redirect D2 code
    to PD2 data tables and functions.  Since PD2 DLLs won't be loaded, these
    addresses must point to the transplanted copies in .xpat/.xdat instead.

    Must run BEFORE revert_all_patch_hooks so that redirected patches no longer
    contain PD2 addresses and won't be reverted.
    """
    from collections import defaultdict

    PD2_ADDR_LOW = 0x10000000
    PD2_ADDR_HIGH = 0x10500000

    patches_by_src = defaultdict(list)
    for h in catalog:
        if h["type"] != "PATCH":
            continue
        patches_by_src[h["src"].lower()].append(h)

    for src_dll_lower, patches in patches_by_src.items():
        # Case-insensitive lookup in transplant_maps
        tmap = None
        for k, v in transplant_maps.items():
            if k.lower() == src_dll_lower:
                tmap = v
                break
        if tmap is None:
            continue

        code_sec = tmap["code_sec"]
        data_sec = tmap["data_sec"]
        code_rva = tmap["code_rva"]
        data_rva = tmap["data_rva"]
        target_base = tmap["target_base"]

        path = os.path.join(work_dir, patches[0]["src"])
        if not os.path.isfile(path):
            for fname in os.listdir(work_dir):
                if fname.lower() == src_dll_lower:
                    path = os.path.join(work_dir, fname)
                    break
            else:
                continue

        with open(path, "rb") as f:
            dll_data = bytearray(f.read())

        pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        redirected = 0
        not_found = 0
        new_reloc_rvas = []

        for h in patches:
            new_hex = h.get("new", "")
            if not new_hex:
                continue
            new_bytes = bytes.fromhex(new_hex)
            sz = len(new_bytes)
            # Check if catalog "new" bytes contain PD2 address
            cat_has_pd2 = False
            for ci in range(sz - 3):
                cv = struct.unpack_from("<I", new_bytes, ci)[0]
                if PD2_ADDR_LOW <= cv < PD2_ADDR_HIGH:
                    cat_has_pd2 = True
                    break
            if not cat_has_pd2:
                continue

            rva = h["rva"]
            file_off = pe.get_offset_from_rva(rva)
            if file_off is None or file_off + sz > len(dll_data):
                continue

            # Scan for PD2 absolute addresses in ACTUAL DLL bytes
            modified = False
            for i in range(max(1, sz - 3)):
                val = struct.unpack_from("<I", dll_data, file_off + i)[0]
                if val < PD2_ADDR_LOW or val >= PD2_ADDR_HIGH:
                    # Not a PD2 address in actual bytes — apply from catalog
                    val = struct.unpack_from("<I", new_bytes, i)[0]
                    if val < PD2_ADDR_LOW or val >= PD2_ADDR_HIGH:
                        continue
                    # Write the catalog PD2 value first so we can redirect it
                    struct.pack_into("<I", dll_data, file_off + i, val)
                if val < PD2_ADDR_LOW or val >= PD2_ADDR_HIGH:
                    continue

                # Determine which PD2 DLL this address belongs to
                for pd2_dll, pd2_base in pd2_bases.items():
                    if pd2_base != PD2_ADDR_LOW:
                        continue  # All PD2 DLLs share 0x10000000
                    ptr_rva = val - pd2_base

                    # Try code section (.xpat)
                    code_offset = code_sec.get_offset(pd2_dll, ptr_rva)
                    if code_offset is not None:
                        new_val = target_base + code_rva + code_offset
                        struct.pack_into("<I", dll_data, file_off + i, new_val)
                        new_reloc_rvas.append(rva + i)
                        modified = True
                        break

                    # Try data section (.xdat)
                    if data_rva is not None:
                        data_offset = data_sec.translate(pd2_dll, ptr_rva)
                        if data_offset is not None:
                            new_val = target_base + data_rva + data_offset
                            struct.pack_into("<I", dll_data, file_off + i, new_val)
                            new_reloc_rvas.append(rva + i)
                            modified = True
                            break

                if not modified:
                    not_found += 1

            if modified:
                redirected += 1

        pe.close()

        if redirected or not_found:
            log.info(f"  {patches[0]['src']}: {redirected} redirected, "
                     f"{not_found} not in transplant set")
        if redirected:
            with open(path, "wb") as f:
                f.write(dll_data)
            # Add relocation entries for the redirected patches
            if new_reloc_rvas:
                with open(path, "rb") as f:
                    dll_data2 = bytearray(f.read())
                dll_data2 = rebuild_relocs(dll_data2, new_reloc_rvas)
                with open(path, "wb") as f:
                    f.write(dll_data2)
            log.info(f"  {patches[0]['src']}: redirected {redirected} PATCH hooks "
                     f"({len(new_reloc_rvas)} new reloc entries)")


def revert_all_patch_hooks(work_dir: str, catalog: list,
                           orig_dir: str = None):
    """Post-processing: revert NOP hooks and PD2-address PATCH hooks.

    Two categories are reverted:
    1. NOP hooks — trailing bytes of multi-byte instructions replaced with 0x90.
       When a CALL hook covers the first 5 bytes of a 6+ byte instruction, a NOP
       hook covers the remaining byte(s).  Without reverting the NOP, the restored
       CALL bytes + 0x90 form the wrong instruction.
    2. PATCH hooks whose modified bytes contain PD2 DLL addresses (0x10000000+).
       These are function pointer/address patches pointing to PD2 DLLs that won't
       be loaded.  Without reverting, code jumps to unmapped memory.

    PATCH hooks that modify data format constants (item bit-widths, table sizes,
    conditional jumps, etc.) are KEPT — they're needed for PD2 data compatibility.

    For large NOP hooks where the catalog only stores the first 8 bytes of
    original data, full original bytes are read from orig_dir (backup DLLs).
    """
    from collections import defaultdict

    PD2_ADDR_LOW = 0x10000000
    PD2_ADDR_HIGH = 0x10500000

    def _patch_has_pd2_addr(h):
        """Check if a PATCH hook's modified bytes contain an absolute PD2 address."""
        new_hex = h.get("new", "")
        if not new_hex:
            return False
        new_bytes = bytes.fromhex(new_hex)
        sz = len(new_bytes)
        for i in range(sz - 3):
            val = struct.unpack_from("<I", new_bytes, i)[0]
            if PD2_ADDR_LOW <= val < PD2_ADDR_HIGH:
                return True
        return False

    def _patch_is_rel32_outside_image(h, dll_data, pe):
        """Check if a PATCH modifies (part of) a CALL/JMP rel32 operand targeting outside the image.

        Handles both full and partial rel32 modifications:
        - sz=4 at E8/E9+1 (full rel32)
        - sz=3 at E8/E9+2 (upper 3 bytes)
        - sz=2 at E8/E9+3 (upper 2 bytes)
        - sz=1 at E8/E9+4 (upper byte)
        """
        sz = h["sz"]
        if sz < 1 or sz > 4:
            return False
        rva = h["rva"]
        # The CALL/JMP opcode would be at rva - (5 - sz)
        # because the rel32 occupies bytes [opcode+1 .. opcode+4]
        # and this patch covers the last sz bytes of that range
        for call_offset in range(1, 5):
            # Would the E8/E9 opcode be at rva - call_offset?
            call_rva = rva - call_offset
            if call_rva < 0:
                continue
            # Check: does the patch fall within the 4-byte rel32 operand?
            rel32_start = call_rva + 1
            rel32_end = call_rva + 5
            if rva >= rel32_start and rva + sz <= rel32_end:
                call_off = pe.get_offset_from_rva(call_rva)
                if call_off is None or call_off >= len(dll_data):
                    continue
                if dll_data[call_off] not in (0xE8, 0xE9):
                    continue
                # Read the full rel32 from current DLL bytes
                rel32_off = call_off + 1
                if rel32_off + 4 > len(dll_data):
                    continue
                rel32 = struct.unpack_from("<i", dll_data, rel32_off)[0]
                target_rva = call_rva + 5 + rel32
                image_size = pe.OPTIONAL_HEADER.SizeOfImage
                if target_rva < 0 or target_rva >= image_size:
                    return True
        return False

    # DLLs where PATCH hooks are KEPT (data format compatibility).
    # These DLLs handle item parsing, save format, stat tables etc.
    # All other DLLs get ALL PATCH hooks reverted (video, audio, network,
    # UI features that don't affect PD2 data compatibility).
    KEEP_PATCH_DLLS = {"d2game.dll", "d2common.dll", "d2client.dll"}

    # Build set of CALL/JMP hook RVAs per DLL.  PATCH hooks adjacent to these
    # are "coupled" (they modify trailing bytes of split instructions) and must
    # always be reverted regardless of content.
    call_hook_rvas = defaultdict(set)  # src_dll_lower -> set of RVAs
    for h in catalog:
        if h["type"] in ("CALL", "JMP"):
            call_hook_rvas[h["src"].lower()].add(h["rva"])

    def _patch_is_coupled_with_call(h, src_dll_lower):
        """Check if PATCH hook is adjacent to a CALL/JMP hook (split instruction)."""
        rva = h["rva"]
        rvas = call_hook_rvas.get(src_dll_lower, set())
        # PATCH at RVA X is coupled if there's a CALL at X-5 (PATCH follows CALL)
        # or CALL at X-4, X-3, X-2, X-1 (PATCH overlaps with CALL)
        for offset in range(1, 6):
            if (rva - offset) in rvas:
                return True
        return False

    patches_by_src = defaultdict(list)
    for h in catalog:
        if h["type"] in ("NOP", "PATCH"):
            patches_by_src[h["src"].lower()].append(h)

    # Cache original DLL data for fallback reads
    orig_cache = {}  # src_dll_lower -> (bytearray, pefile.PE)

    def get_orig_bytes(src_dll_lower, rva, sz):
        """Read original bytes from backup DLL at given RVA."""
        if not orig_dir:
            return None
        if src_dll_lower not in orig_cache:
            # Find the backup file
            orig_path = None
            if os.path.isdir(orig_dir):
                for fname in os.listdir(orig_dir):
                    if fname.lower() == src_dll_lower:
                        orig_path = os.path.join(orig_dir, fname)
                        break
            if not orig_path or not os.path.isfile(orig_path):
                orig_cache[src_dll_lower] = None
                return None
            with open(orig_path, "rb") as f:
                orig_data = bytearray(f.read())
            try:
                orig_pe = pefile.PE(data=bytes(orig_data), fast_load=True)
                orig_cache[src_dll_lower] = (orig_data, orig_pe)
            except Exception:
                orig_cache[src_dll_lower] = None
                return None

        cached = orig_cache[src_dll_lower]
        if cached is None:
            return None
        orig_data, orig_pe = cached
        try:
            off = orig_pe.get_offset_from_rva(rva)
            if off is not None and off + sz <= len(orig_data):
                return bytes(orig_data[off:off + sz])
        except Exception:
            pass
        return None

    for src_dll_lower, patches in patches_by_src.items():
        if src_dll_lower in SKIP_TRANSPLANT_DLLS:
            continue
        path = os.path.join(work_dir, patches[0]["src"])  # Use original case
        if not os.path.isfile(path):
            # Try case-insensitive match
            for fname in os.listdir(work_dir):
                if fname.lower() == src_dll_lower:
                    path = os.path.join(work_dir, fname)
                    break
            else:
                continue

        with open(path, "rb") as f:
            dll_data = bytearray(f.read())

        pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        reverted = 0
        reverted_pd2 = 0
        from_backup = 0
        skipped = 0
        kept = 0

        # Build set of CALL/JMP hook RVAs that are KEPT (transplanted).
        # NOP hooks adjacent to these must also be kept.
        kept_call_rvas = set()
        for ch in catalog:
            if ch["src"].lower() == src_dll_lower and ch["type"] in ("CALL", "JMP"):
                kept_call_rvas.add(ch["rva"])

        for h in patches:
            # For PATCH hooks in data format DLLs, only revert if they:
            # 1. Contain PD2 absolute addresses
            # 2. Have rel32 targets outside the DLL image
            # Keep data format patches (item bit-widths, stat tables, etc.).
            # Companion PATCHes coupled with transplanted CALL hooks are
            # KEPT — they contain post-CALL logic (RET, JNZ, etc.) that
            # the transplanted function depends on.
            # For all other DLLs, revert ALL PATCH hooks.
            if h["type"] == "PATCH":
                if src_dll_lower in KEEP_PATCH_DLLS:
                    if not (_patch_has_pd2_addr(h) or
                            _patch_is_rel32_outside_image(h, dll_data, pe)):
                        kept += 1
                        continue

            # NOP hooks that are companions to kept CALL/JMP hooks must stay.
            # A NOP at RVA X is a companion if there's a CALL at X-5 (the NOP
            # fills trailing bytes after a 5-byte E8/E9 replaced a 6+ byte insn).
            if h["type"] == "NOP":
                is_companion = False
                for offset in range(1, 8):
                    if (h["rva"] - offset) in kept_call_rvas:
                        is_companion = True
                        break
                if is_companion:
                    kept += 1
                    continue

            rva = h["rva"]
            sz = h["sz"]
            orig_hex = h.get("orig", "")
            orig_bytes = bytes.fromhex(orig_hex) if orig_hex else b""

            # If catalog orig is truncated, try backup DLL for full bytes
            if len(orig_bytes) < sz:
                backup_bytes = get_orig_bytes(src_dll_lower, rva, sz)
                if backup_bytes and len(backup_bytes) == sz:
                    orig_bytes = backup_bytes
                    from_backup += 1

            if not orig_bytes:
                skipped += 1
                continue

            restore_len = min(len(orig_bytes), sz)
            file_off = pe.get_offset_from_rva(rva)
            if file_off is None or file_off + restore_len > len(dll_data):
                skipped += 1
                continue

            dll_data[file_off:file_off + restore_len] = orig_bytes[:restore_len]
            reverted += 1
            if h["type"] == "PATCH":
                reverted_pd2 += 1

        pe.close()

        if reverted:
            with open(path, "wb") as f:
                f.write(dll_data)
            nop_count = reverted - reverted_pd2
            parts = [f"{os.path.basename(path)}: reverted {nop_count} NOP + {reverted_pd2} PD2-addr PATCH hooks"]
            if from_backup:
                parts.append(f"{from_backup} from backup")
            if skipped:
                parts.append(f"{skipped} skipped")
            log.info(f"  {' ('.join(parts)}{')'  if len(parts) > 1 else ''}")

    # Clean up cached PE objects
    for cached in orig_cache.values():
        if cached:
            cached[1].close()


def restore_nop_patches(work_dir: str, catalog: list, orig_dir: str):
    """Restore original .text bytes where PD2 silently NOP'd vanilla code.

    PD2 modifies some .text regions outside the hook catalog (no NOP/PATCH
    entries). These "silent patches" typically replace instructions with NOP
    sleds, leaving parameter pushes orphaned and corrupting the stack.

    This pass compares .text of each transplanted DLL with the backup and
    restores original bytes where the transplanted version has 0x90 but the
    backup doesn't. Regions overlapping with catalog hooks are skipped.
    """
    # Build set of all catalog hook ranges per DLL
    hook_ranges = defaultdict(list)  # dll_lower -> [(rva_start, rva_end)]
    for h in catalog:
        src = h["src"].lower()
        rva = h["rva"]
        sz = h.get("sz", 5)
        hook_ranges[src].append((rva, rva + sz))

    for fname in os.listdir(work_dir):
        if not fname.lower().endswith(('.dll', '.exe')):
            continue
        dll_lower = fname.lower()
        if dll_lower in SKIP_TRANSPLANT_DLLS:
            continue

        # Find backup file
        backup_path = None
        for bf in os.listdir(orig_dir):
            if bf.lower() == dll_lower:
                backup_path = os.path.join(orig_dir, bf)
                break
        if not backup_path:
            continue

        trans_path = os.path.join(work_dir, fname)
        with open(trans_path, "rb") as f:
            trans_data = bytearray(f.read())
        with open(backup_path, "rb") as f:
            backup_data = f.read()

        try:
            pe_trans = pefile.PE(data=bytes(trans_data), fast_load=True)
            pe_bak = pefile.PE(data=backup_data, fast_load=True)
        except pefile.PEFormatError:
            continue

        # Only process .text section
        text_sec = None
        for sec in pe_trans.sections:
            name = sec.Name.rstrip(b'\x00').decode(errors='replace')
            if name == '.text':
                text_sec = sec
                break
        if not text_sec:
            pe_trans.close()
            pe_bak.close()
            continue

        text_rva = text_sec.VirtualAddress
        text_vs = text_sec.Misc_VirtualSize
        trans_off = pe_trans.get_offset_from_rva(text_rva)
        bak_off = pe_bak.get_offset_from_rva(text_rva)
        if trans_off is None or bak_off is None:
            pe_trans.close()
            pe_bak.close()
            continue

        size = min(text_vs, len(trans_data) - trans_off, len(backup_data) - bak_off)

        # Build hook coverage set for this DLL
        hook_rvas = set()
        for rva_s, rva_e in hook_ranges.get(dll_lower, []):
            for r in range(rva_s, rva_e):
                hook_rvas.add(r)

        # Scan for NOP patches: contiguous regions of 0x90 in transplant
        # that differ from backup and aren't in hook catalog
        restored_regions = 0
        restored_bytes = 0
        i = 0
        while i < size:
            rva = text_rva + i
            tb = trans_data[trans_off + i]
            bb = backup_data[bak_off + i]
            if tb == 0x90 and bb != 0x90 and rva not in hook_rvas:
                # Found NOP where backup has non-NOP - scan forward for extent
                nop_start = i
                while i < size:
                    rva_i = text_rva + i
                    if rva_i in hook_rvas:
                        break
                    tb_i = trans_data[trans_off + i]
                    bb_i = backup_data[bak_off + i]
                    if tb_i != bb_i:
                        i += 1
                    elif tb_i == 0x90 and bb_i == 0x90:
                        break
                    else:
                        break
                end = i

                # Extend backward: include adjacent modified bytes before
                # the NOP region (e.g., modified push immediate values)
                start = nop_start
                while start > 0:
                    prev = start - 1
                    prev_rva = text_rva + prev
                    if prev_rva in hook_rvas:
                        break
                    if trans_data[trans_off + prev] != backup_data[bak_off + prev]:
                        start = prev
                    else:
                        break

                if end - start >= 3:  # Only restore patches >= 3 bytes
                    for j in range(start, end):
                        trans_data[trans_off + j] = backup_data[bak_off + j]
                    restored_regions += 1
                    restored_bytes += (end - start)
            else:
                i += 1

        pe_trans.close()
        pe_bak.close()

        if restored_regions:
            with open(trans_path, "wb") as f:
                f.write(trans_data)
            log.info(f"  {fname}: restored {restored_regions} NOP patches "
                     f"({restored_bytes} bytes) from backup")


def sanitize_relocs(work_dir: str):
    """Post-processing: fix relocation entries that would cause crashes.

    Three categories of bad relocation entries:
    1. Entries in original sections (.text etc.) pointing to PD2 addresses
       (from PATCH hooks applied by PD2 before backup). These need the VALUE
       fixed (redirect to transplanted code or safe stub) since the reloc
       entry is inherited from the original D2 DLL.
    2. Entries in original sections at NOP-patched locations (0x90909090).
       These need the reloc entry DISABLED (type set to 0).
    3. Entries in .xpat/.xdat pointing to OTHER D2 DLLs (cross-DLL TLS
       references). These need the reloc entry DISABLED since the delta
       from this DLL's relocation is wrong for cross-DLL addresses.
    """
    PD2_BASE_LOW = 0x10000000
    PD2_BASE_HIGH = 0x10500000  # Max PD2 DLL end

    for fname in os.listdir(work_dir):
        if not fname.lower().endswith('.dll'):
            continue
        path = os.path.join(work_dir, fname)
        with open(path, "rb") as f:
            dll_data = bytearray(f.read())

        try:
            pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        except pefile.PEFormatError:
            continue
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"],
        ])

        if not hasattr(pe, 'DIRECTORY_ENTRY_BASERELOC'):
            pe.close()
            continue

        image_base = pe.OPTIONAL_HEADER.ImageBase
        size_of_image = pe.OPTIONAL_HEADER.SizeOfImage

        # Find .xpat section to locate safe stub
        xpat_rva = None
        for sec in pe.sections:
            if b'.xpat' in sec.Name:
                xpat_rva = sec.VirtualAddress
                break

        if xpat_rva is None:
            pe.close()
            continue  # No transplanted sections

        safe_stub_abs = image_base + xpat_rva + SAFE_STUB_OFFSET

        # Scan relocation table and find entries needing fixes
        fixed_values = 0
        disabled_entries = 0

        reloc_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
        reloc_rva = reloc_dd.VirtualAddress
        reloc_size = reloc_dd.Size
        reloc_file_off = pe.get_offset_from_rva(reloc_rva)
        if reloc_file_off is None:
            pe.close()
            continue

        # Walk relocation blocks directly in the binary
        pos = reloc_file_off
        end = reloc_file_off + reloc_size
        while pos + 8 <= end:
            page_rva = struct.unpack_from("<I", dll_data, pos)[0]
            block_size = struct.unpack_from("<I", dll_data, pos + 4)[0]
            if block_size < 8:
                break

            num_entries = (block_size - 8) // 2
            for i in range(num_entries):
                entry_off = pos + 8 + i * 2
                entry_val = struct.unpack_from("<H", dll_data, entry_off)[0]
                entry_type = entry_val >> 12
                entry_offset = entry_val & 0xFFF

                if entry_type != 3:  # Only process HIGHLOW
                    continue

                rva = page_rva + entry_offset
                file_off = pe.get_offset_from_rva(rva)
                if file_off is None or file_off + 4 > len(dll_data):
                    continue

                val = struct.unpack_from("<I", dll_data, file_off)[0]

                # Check if value is within this DLL's address range
                if image_base <= val < image_base + size_of_image:
                    continue  # Valid — no fix needed

                # Category 1: PD2 address in original sections
                if PD2_BASE_LOW <= val < PD2_BASE_HIGH:
                    # Redirect to safe stub (function pointer → xor eax,eax; ret)
                    struct.pack_into("<I", dll_data, file_off, safe_stub_abs)
                    fixed_values += 1
                    continue

                # Category 2: NOP bytes (0x90909090)
                if val == 0x90909090:
                    # Disable this relocation entry (set type to 0 = ABSOLUTE/padding)
                    struct.pack_into("<H", dll_data, entry_off, entry_offset)  # type=0
                    disabled_entries += 1
                    continue

                # Category 3: Address outside this DLL (cross-DLL reference)
                # This includes cross-DLL TLS references
                if val < image_base or val >= image_base + size_of_image:
                    # Disable this relocation entry
                    struct.pack_into("<H", dll_data, entry_off, entry_offset)  # type=0
                    disabled_entries += 1
                    continue

            pos += block_size

        pe.close()

        if fixed_values or disabled_entries:
            with open(path, "wb") as f:
                f.write(dll_data)
            log.info(f"  {fname}: sanitized relocs — "
                     f"{fixed_values} PD2 values fixed, "
                     f"{disabled_entries} entries disabled")


def sort_reloc_blocks(work_dir: str):
    """Post-processing: sort relocation blocks by page RVA.

    Multiple calls to rebuild_relocs (TLS injection, deferred relocs,
    missing text relocs) append new blocks at the end of the .reloc section.
    This can leave blocks unsorted, which causes Windows to skip relocations
    for DLLs that get loaded at a non-preferred base address.
    """
    for fname in os.listdir(work_dir):
        if not fname.lower().endswith(('.dll', '.exe')):
            continue
        path = os.path.join(work_dir, fname)
        with open(path, "rb") as f:
            dll_data = bytearray(f.read())

        pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        reloc_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
        reloc_rva = reloc_dd.VirtualAddress
        reloc_size = reloc_dd.Size
        if not reloc_rva or not reloc_size:
            pe.close()
            continue

        reloc_off = pe.get_offset_from_rva(reloc_rva)
        if reloc_off is None:
            pe.close()
            continue

        # Parse all relocation blocks, discarding invalid ones
        size_of_image = pe.OPTIONAL_HEADER.SizeOfImage
        blocks = []  # list of (page_rva, block_bytes)
        discarded = 0
        pos = reloc_off
        end = reloc_off + reloc_size
        while pos + 8 <= end:
            page_rva = struct.unpack_from("<I", dll_data, pos)[0]
            block_size = struct.unpack_from("<I", dll_data, pos + 4)[0]
            if block_size < 8:
                break
            # Validate: page_rva must be page-aligned and within image
            if (page_rva & 0xFFF) != 0 or page_rva >= size_of_image:
                log.warning(f"    {fname}: discarding corrupt reloc block "
                            f"page_rva=0x{page_rva:08X} size={block_size}")
                discarded += 1
                pos += block_size
                continue
            blocks.append((page_rva, bytes(dll_data[pos:pos + block_size])))
            pos += block_size

        # Check if already sorted (and no discards needed)
        page_rvas = [b[0] for b in blocks]
        if page_rvas == sorted(page_rvas) and discarded == 0:
            pe.close()
            continue

        # Sort blocks by page RVA
        blocks.sort(key=lambda b: b[0])

        # Merge blocks for the same page (multiple blocks can exist for same page)
        merged = {}
        for page_rva, block_data in blocks:
            if page_rva not in merged:
                merged[page_rva] = []
            # Extract entries from block (skip 8-byte header)
            block_size = len(block_data)
            num_entries = (block_size - 8) // 2
            for i in range(num_entries):
                entry = struct.unpack_from("<H", block_data, 8 + i * 2)[0]
                merged[page_rva].append(entry)

        # Rebuild sorted relocation data
        sorted_data = bytearray()
        for page_rva in sorted(merged.keys()):
            entries = merged[page_rva]
            # Deduplicate entries
            entries = sorted(set(entries))
            num = len(entries)
            # Pad to even number of entries (blocks must be DWORD-aligned)
            if num % 2 != 0:
                entries.append(0)  # padding entry (type=0, offset=0)
                num += 1
            block_size = 8 + num * 2
            sorted_data.extend(struct.pack("<II", page_rva, block_size))
            for e in entries:
                sorted_data.extend(struct.pack("<H", e))

        # Write sorted data back
        if len(sorted_data) <= reloc_size:
            # Fits in existing space — write and zero-pad remainder
            dll_data[reloc_off:reloc_off + len(sorted_data)] = sorted_data
            if len(sorted_data) < reloc_size:
                dll_data[reloc_off + len(sorted_data):reloc_off + reloc_size] = (
                    b'\x00' * (reloc_size - len(sorted_data)))
            # Update DataDir size
            dd_base = pe.OPTIONAL_HEADER.get_file_offset() + 96
            reloc_dd_offset = dd_base + 5 * 8
            struct.pack_into("<II", dll_data, reloc_dd_offset,
                             reloc_rva, len(sorted_data))

            with open(path, "wb") as f:
                f.write(dll_data)
            log.info(f"  {fname}: sorted {len(blocks)} reloc blocks "
                     f"into {len(merged)} merged blocks")
        else:
            log.warning(f"  {fname}: sorted relocs too large "
                        f"({len(sorted_data)} > {reloc_size}), skipping")

        pe.close()


def rebase_overflowing_dlls(work_dir: str, mod_info: dict):
    """Rebase DLLs whose transplanted SizeOfImage overflows their address gap.

    Instead of letting Windows relocate the DLL to a random address (which
    breaks the D2 engine's assumptions), shift ImageBase down so the DLL
    fits in an adjacent gap.  All absolute addresses are updated via the
    existing relocation entries.
    """
    all_bases = sorted(set(mi["base"] for mi in mod_info.values()))

    for fname in os.listdir(work_dir):
        if not fname.lower().endswith('.dll'):
            continue
        path = os.path.join(work_dir, fname)
        with open(path, "rb") as f:
            dll_data = bytearray(f.read())

        try:
            pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        except pefile.PEFormatError:
            continue

        base = pe.OPTIONAL_HEADER.ImageBase
        soi = pe.OPTIONAL_HEADER.SizeOfImage

        # Check if DLL overflows its gap
        higher = [b for b in all_bases if b > base]
        gap = (higher[0] - base) if higher else 0xFFFFFF
        if soi <= gap:
            pe.close()
            continue

        # Check for .xpat section (only rebase transplanted DLLs)
        has_xpat = any(b'.xpat' in s.Name for s in pe.sections)
        if not has_xpat:
            pe.close()
            continue

        # Find the highest end address of all DLLs below the current base.
        # Must check both work_dir (transplanted, larger SoI) and backup.
        lower = [b for b in all_bases if b < base]
        if not lower:
            pe.close()
            continue

        # Build a map of DLL base → max end address from all sources
        dll_ends = {}  # base → end
        backup_dir = os.path.join(os.path.dirname(work_dir), '..', '..',
                                  '..', '..', 'Diablo2', 'ProjectD2_backup')
        backup_dir = os.path.normpath(backup_dir)
        for search_dir in [work_dir, backup_dir]:
            if not os.path.isdir(search_dir):
                continue
            for bname in os.listdir(search_dir):
                if not bname.lower().endswith(('.dll', '.exe')):
                    continue
                bpath = os.path.join(search_dir, bname)
                try:
                    bpe = pefile.PE(bpath, fast_load=True)
                    b = bpe.OPTIONAL_HEADER.ImageBase
                    e = b + bpe.OPTIONAL_HEADER.SizeOfImage
                    if b in dll_ends:
                        dll_ends[b] = max(dll_ends[b], e)
                    else:
                        dll_ends[b] = e
                    bpe.close()
                except:
                    pass

        # Find highest end of any DLL below us
        max_lower_end = 0
        for b in lower:
            end = dll_ends.get(b, b)
            if end > max_lower_end:
                max_lower_end = end

        # Align new base to 0x10000 (64KB granularity, standard for DLLs)
        new_base = (max_lower_end + 0xFFFF) & ~0xFFFF  # round up to 64KB
        new_end = new_base + soi

        # Verify the new position fits before the next DLL
        next_base = higher[0] if higher else new_end + 0x100000
        if new_end > next_base:
            log.warning(f"  {fname}: cannot rebase — no room "
                        f"(need 0x{soi:X}, available 0x{next_base - new_base:X})")
            pe.close()
            continue

        delta = new_base - base
        log.info(f"  {fname}: rebasing 0x{base:08X} → 0x{new_base:08X} "
                 f"(delta={delta:+d}, SoI=0x{soi:X})")

        # Parse relocations
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"],
        ])

        # Apply relocations: for each HIGHLOW reloc entry, add delta to the value
        reloc_count = 0
        if hasattr(pe, 'DIRECTORY_ENTRY_BASERELOC'):
            for block in pe.DIRECTORY_ENTRY_BASERELOC:
                for entry in block.entries:
                    if entry.type != 3:  # IMAGE_REL_BASED_HIGHLOW
                        continue
                    rva = entry.rva
                    file_off = pe.get_offset_from_rva(rva)
                    if file_off is None or file_off + 4 > len(dll_data):
                        continue
                    old_val = struct.unpack_from("<I", dll_data, file_off)[0]
                    new_val = (old_val + delta) & 0xFFFFFFFF
                    struct.pack_into("<I", dll_data, file_off, new_val)
                    reloc_count += 1

        # Update ImageBase in the PE header
        ib_offset = pe.OPTIONAL_HEADER.get_file_offset() + 28  # ImageBase offset in OptionalHeader
        struct.pack_into("<I", dll_data, ib_offset, new_base)

        pe.close()

        with open(path, "wb") as f:
            f.write(dll_data)
        log.info(f"    Applied {reloc_count} relocations")

    return


def add_missing_text_relocs(work_dir: str, mod_info: dict):
    """Add relocation entries for absolute addresses in original sections that
    lack them.  Old MSVC linkers omitted relocation entries for DLLs that were
    never expected to load at a non-preferred base.  When the transplant grows
    SizeOfImage past the address gap, the loader relocates the DLL and these
    un-relocated absolute addresses break.

    This scans:
    1. Executable sections (.text) for x86 instruction patterns that embed
       absolute 32-bit addresses within [ImageBase, ImageBase+SizeOfImage).
    2. Data sections (.data, .rdata) for 4-byte-aligned values that look like
       absolute pointers into the DLL's own address space.

    Adds relocation entries for any that are missing.
    """
    all_bases = sorted(set(mi["base"] for mi in mod_info.values()))

    for fname in os.listdir(work_dir):
        if not fname.lower().endswith('.dll'):
            continue
        path = os.path.join(work_dir, fname)
        with open(path, "rb") as f:
            dll_data = bytearray(f.read())

        try:
            pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        except pefile.PEFormatError:
            continue
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"],
        ])

        base = pe.OPTIONAL_HEADER.ImageBase
        soi = pe.OPTIONAL_HEADER.SizeOfImage

        # Compute address gap for this DLL
        higher = [b for b in all_bases if b > base]
        gap = (higher[0] - base) if higher else 0xFFFFFF
        if soi <= gap:
            pe.close()
            continue  # DLL fits in gap — will load at preferred base

        # Check for .xpat section (only process transplanted DLLs)
        has_xpat = any(b'.xpat' in s.Name for s in pe.sections)
        if not has_xpat:
            pe.close()
            continue

        # Collect existing relocation RVAs
        existing = set()
        if hasattr(pe, 'DIRECTORY_ENTRY_BASERELOC'):
            for block in pe.DIRECTORY_ENTRY_BASERELOC:
                for entry in block.entries:
                    if entry.type == 3:
                        existing.add(entry.rva)

        # Scan executable sections for missing absolute address references
        missing_rvas = []
        for sec in pe.sections:
            chars = sec.Characteristics
            # Skip non-executable and transplanted/reloc sections
            if not (chars & 0x20000000):  # IMAGE_SCN_MEM_EXECUTE
                continue
            sec_name = sec.Name.rstrip(b'\x00').decode('ascii', errors='replace')
            if sec_name in ('.xpat',):
                continue  # Transplanted sections already have complete relocs

            raw_data = sec.get_data()
            scan_size = min(len(raw_data), sec.SizeOfRawData)
            sec_va = sec.VirtualAddress

            i = 0
            while i < scan_size - 5:
                b0 = raw_data[i]

                # PUSH imm32: 68 XX XX XX XX
                if b0 == 0x68 and i + 4 < scan_size:
                    val = struct.unpack_from('<I', raw_data, i + 1)[0]
                    rva = sec_va + i + 1
                    if base <= val < base + soi and rva not in existing:
                        missing_rvas.append(rva)
                        existing.add(rva)
                    i += 5
                    continue

                # MOV EAX, [abs32]: A1 XX XX XX XX
                if b0 == 0xA1 and i + 4 < scan_size:
                    val = struct.unpack_from('<I', raw_data, i + 1)[0]
                    rva = sec_va + i + 1
                    if base <= val < base + soi and rva not in existing:
                        missing_rvas.append(rva)
                        existing.add(rva)
                    i += 5
                    continue

                # MOV [abs32], EAX: A3 XX XX XX XX
                if b0 == 0xA3 and i + 4 < scan_size:
                    val = struct.unpack_from('<I', raw_data, i + 1)[0]
                    rva = sec_va + i + 1
                    if base <= val < base + soi and rva not in existing:
                        missing_rvas.append(rva)
                        existing.add(rva)
                    i += 5
                    continue

                # Two-byte opcode + ModR/M with mod=00, rm=101 ([disp32])
                # Covers: MOV, CMP, TEST, LEA, ADD, SUB, AND, OR, XOR, etc.
                # Also: CALL [abs], JMP [abs] (FF /2, FF /4)
                if i + 5 < scan_size:
                    b1 = raw_data[i + 1]
                    mod = (b1 >> 6) & 3
                    rm = b1 & 7
                    if mod == 0 and rm == 5:
                        # Check if this is a valid opcode that uses ModR/M
                        is_modrm_opcode = (
                            b0 in (0x01, 0x03, 0x09, 0x0B, 0x11, 0x13,
                                   0x19, 0x1B, 0x21, 0x23, 0x29, 0x2B,
                                   0x31, 0x33, 0x39, 0x3B,
                                   0x85, 0x87, 0x88, 0x89, 0x8A, 0x8B,
                                   0x8D, 0xFF, 0xD9, 0xDD, 0xDB)
                        )
                        if is_modrm_opcode:
                            val = struct.unpack_from('<I', raw_data, i + 2)[0]
                            rva = sec_va + i + 2
                            if base <= val < base + soi and rva not in existing:
                                missing_rvas.append(rva)
                                existing.add(rva)
                            i += 6
                            continue

                i += 1

        # Scan data sections (.data, .rdata) for absolute pointers.
        # Every 4-byte-aligned value in [ImageBase, ImageBase+SizeOfImage)
        # is likely an absolute address that needs relocation.
        data_reloc_count = 0
        for sec in pe.sections:
            sec_name = sec.Name.rstrip(b'\x00').decode('ascii', errors='replace')
            if sec_name not in ('.data', '.rdata'):
                continue
            raw_data = sec.get_data()
            scan_size = min(len(raw_data), sec.SizeOfRawData)
            sec_va = sec.VirtualAddress
            for i in range(0, scan_size - 3, 4):
                val = struct.unpack_from('<I', raw_data, i)[0]
                if base <= val < base + soi:
                    rva = sec_va + i
                    if rva not in existing:
                        missing_rvas.append(rva)
                        existing.add(rva)
                        data_reloc_count += 1
        if data_reloc_count:
            log.info(f"  {fname}: found {data_reloc_count} missing "
                     f".data/.rdata relocs")

        pe.close()

        if missing_rvas:
            dll_data = rebuild_relocs(dll_data, missing_rvas)
            with open(path, "wb") as f:
                f.write(dll_data)
            log.info(f"  {fname}: added {len(missing_rvas)} missing .text relocs "
                     f"(SoI=0x{soi:X} > gap=0x{gap:X})")


def _patch_pd2_proxy_imports(work_dir: str):
    """Patch DLLs that import PD2_EXT.dll -> VERSION.dll.

    PD2_EXT.dll is a proxy DLL that forwards VERSION.dll APIs
    (GetFileVersionInfoA, GetFileVersionInfoSizeA, VerQueryValueA).
    Since we remove PD2_EXT.dll, redirect imports to the real VERSION.dll.
    Both names are 11 chars, so we can overwrite in-place.
    """
    for fname in os.listdir(work_dir):
        if not fname.lower().endswith(('.dll', '.exe')):
            continue
        path = os.path.join(work_dir, fname)
        with open(path, "rb") as f:
            data = bytearray(f.read())

        # Search for "PD2_EXT.dll\0" in the file and replace with "VERSION.dll\0"
        old = b'PD2_EXT.dll\x00'
        new = b'VERSION.dll\x00'
        pos = data.find(old)
        if pos != -1:
            data[pos:pos + len(new)] = new
            with open(path, "wb") as f:
                f.write(data)
            log.info(f"  Patched {fname}: PD2_EXT.dll -> VERSION.dll import")


def main():
    with open(REPORT_PATH) as f:
        report = json.load(f)
    with open(CATALOG_PATH) as f:
        catalog = json.load(f)

    # Module info (runtime bases — used for target D2 DLLs)
    mod_info = {}
    for m in report["modules"]:
        mod_info[m["name"].lower()] = {
            "base": int(m["base_address"], 16),
            "size": m["size"],
            "name": m["name"],
        }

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

    # Load PD2 DLL info (using PREFERRED base from PE, not runtime base)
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

    total_funcs = 0
    total_call_fixups = 0
    total_data_fixups = 0
    results = []
    deferred_relocs = {}  # src_dll -> [reloc_rvas] — rebuilt after TLS injection
    transplant_maps = {}  # src_dll -> {code_sec, data_sec, code_rva, data_rva}

    for src_dll, hooks in sorted(hooks_by_source.items()):
        log.info(f"\n{'='*60}")
        log.info(f"  {src_dll} ({len(hooks)} hooks)")
        log.info(f"{'='*60}")

        work_path = os.path.join(WORK_DIR, src_dll)
        if not os.path.isfile(work_path):
            log.warning(f"  Not found, skipping")
            continue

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

        if not code_sec.data:
            log.info(f"  No code to transplant")
            continue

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

        code_aligned = _align(len(code_sec.data), 0x1000)
        data_aligned = _align(len(data_sec.data), 0x1000) if data_sec.data else 0
        need = code_aligned + data_aligned

        if data_sec.data and need > available and code_aligned + 0 <= available:
            # Not enough room for separate sections — combine .xpat+.xdat
            combined = bytearray(code_sec.data)
            padding = (16 - (len(combined) % 16)) % 16
            combined.extend(b'\x00' * padding)
            data_offset_in_combined = len(combined)
            combined.extend(data_sec.data)
            log.info(f"  Combining .xpat+.xdat into single section "
                     f"(gap=0x{available:X}, need=0x{need:X})")
            try:
                dll_data, code_rva = append_section(
                    dll_data, b'.xpat\x00\x00\x00', combined,
                    characteristics=0xE0000060  # CODE|EXECUTE|READ|WRITE|INITIALIZED_DATA
                )
            except RuntimeError as e:
                log.error(f"  Section append failed: {e}")
                continue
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
                    dll_data, b'.xpat\x00\x00\x00', code_sec.data,
                    characteristics=0xE0000020  # CODE | EXECUTE | READ | WRITE
                )
            except RuntimeError as e:
                log.error(f"  Section append failed: {e}")
                continue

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
        if all_reloc_rvas:
            deferred_relocs[src_dll] = all_reloc_rvas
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
        transplant_maps[src_dll] = {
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

        total_funcs += stats["funcs"]
        total_call_fixups += fix_stats["call_fixups"]
        total_data_fixups += fix_stats["data_fixups"]
        results.append({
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
        })

    # Save PD2 preferred bases before cleanup (needed for post-processing)
    pd2_bases = {dll: info["pref_base"] for dll, info in pd2_info.items()}

    # Cleanup
    for info in pd2_info.values():
        info["pe"].close()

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

    # Post-processing: fix section permissions and disable SafeSEH.
    # 1. Make .reloc writable: game init code clears memory through .reloc
    #    (up to original SizeOfImage), which needs write access.
    # 2. Disable SafeSEH: transplanted code may register the safe stub as
    #    an SEH handler, but it's not in the PE's SafeSEH table.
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

    # Post-processing: fix SEH handler registrations in .xpat.
    # Transplanted code uses "PUSH handler_addr; MOV EAX, FS:[0]; PUSH EAX"
    # to register SEH handlers. The handler address was replaced with the safe stub
    # (XOR EAX,EAX; RET → returns 0 = ExceptionContinueExecution), which causes
    # infinite retry loops when the faulting instruction can never succeed.
    # Replace with SEH stub (returns 1 = ExceptionContinueSearch).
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

    # Patch TLS-dependent setter/getter functions in .xpat.
    # MSVC CRT __declspec(thread) accessor functions return a pointer to a
    # static variable. Without PD2's CRT init, that variable is NULL.
    # Add NULL checks to prevent crashes.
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

    # Pattern 2: TLS getter — reads *(*tls_getter()) → mov eax, [eax]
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

    # Post-processing: force default resolution in SGD2FreeRes resolution getter.
    # The transplanted resolution getter (.xpat function from SGD2FreeRes) has:
    #   mode 0 → returns 640x480 (safe)
    #   mode 1 → scans complex data structures requiring PD2 CRT init (crashes)
    # Pattern: 55 8B EC 56 8B 75 0C 85 F6 75 13 8B 45 08 5E
    #          C7 00 E0 01 00 00 C7 40 04 80 02 00 00 5D C3
    # The JNZ (75 13) at offset 9 skips the 640x480 default when mode != 0.
    # Patch: NOP the JNZ so all modes return 640x480.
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
                # NOP the JNZ at offset 9 (2 bytes: 75 13 → 90 90)
                dll_data[pos + 9] = 0x90
                dll_data[pos + 10] = 0x90
                patched += 1
                pos += len(RES_GETTER_SIG)
            else:
                pos += 1
        if patched:
            with open(path, "wb") as f:
                f.write(dll_data)
            log.info(f"  {fname}: forced {patched} resolution getter(s) to default 640x480")

    # Post-processing: patch NULL dereference guards in .xpat
    # Transplanted PD2 functions read BSS globals from .xdat that are 0 (not
    # initialized without PD2). When the code immediately dereferences the
    # NULL pointer, it crashes. Fix: replace the zero .xdat values with a
    # pointer to a "null sentinel" — a zero-filled region within .xdat's
    # alignment padding. This way, code dereferences a valid pointer to zeros
    # instead of dereferencing NULL.
    log.info(f"\n{'='*60}")
    log.info(f"  NULL DEREFERENCE GUARD PATCH")
    log.info(f"{'='*60}")
    sentinel_writes = []  # deferred: (path, file_off, level2_abs, sentinel_rva)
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
        SENTINEL_SIZE = 0x100  # 256 bytes — ample for struct offsets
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
            # all zeros — no reloc needed.
            new_reloc_rvas.append(sentinel_rva)  # level-1 pointer reloc
            # Disable any existing reloc entries that fall within the
            # sentinel region — they could relocate our zeros or pointer.
            dll_data = _disable_relocs_in_range(
                dll_data, sentinel_rva, sentinel_rva + SENTINEL_SIZE)
            dll_data = rebuild_relocs(dll_data, new_reloc_rvas)
            # DON'T write sentinel pointer yet — the final sort_reloc_blocks
            # may zero-pad the reloc area, overwriting it.  Defer to after sort.
            # Store sentinel_rva (stable) rather than file offset (may shift).
            sentinel_writes.append((path, sentinel_rva, sentinel_level2_abs))
            with open(path, "wb") as f:
                f.write(dll_data)
            log.info(f"  {fname}: redirected {patched} null .xdat pointers to "
                     f"sentinel at RVA 0x{sentinel_rva:06X} "
                     f"(level2 at +16, pointer deferred)")

    # Final relocation block sort — sentinel patching and other post-processing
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
