"""Code and data section builders for transplanted functions."""
from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass, field

from .config import SAFE_STUB, SAFE_STUB_OFFSET, SEH_STUB, SEH_STUB_OFFSET

log = logging.getLogger("transplant_v2")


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
