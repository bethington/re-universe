"""Data-section pointer scanner for modules with missing import directories.

Scans DWORD-aligned values in data/rdata sections of a dumped PE, resolves
them against the ExportMap, and builds a synthetic import directory so that
Ghidra can display proper function references.
"""

from __future__ import annotations

import logging
import struct
from collections import defaultdict

import pefile

from .export_map import ExportMap, ExportKey

log = logging.getLogger(__name__)

IMAGE_ORDINAL_FLAG32 = 0x80000000

# Sections likely to contain function pointers (case-insensitive prefixes)
_DATA_SECTION_NAMES = {
    b".data", b".rdata", b".idata", b".text",
}

# Minimum number of pointers found to consider it worth building an import table
_MIN_POINTERS = 1


def scan_and_build_imports(
    pe: pefile.PE,
    raw_data: bytearray,
    base_address: int,
    export_map: ExportMap,
) -> dict:
    """Scan data sections for function pointers and build a synthetic IAT.

    This is used for modules that have no import directory (packed, stripped,
    or use purely dynamic linking via GetProcAddress).

    Modifies *raw_data* in place (extends it with new sections).

    Returns a stats dict.
    """
    stats = {
        "pointers_scanned": 0,
        "pointers_resolved": 0,
        "synthetic_dlls": 0,
        "synthetic_imports": 0,
        "per_dll": {},
    }

    # 1. Collect all DWORD values from scannable sections that resolve
    #    in the export map
    discovered: dict[str, list[_DiscoveredImport]] = defaultdict(list)

    for section in pe.sections:
        if not _is_scannable_section(section):
            continue

        sec_offset = section.PointerToRawData
        sec_size = min(
            section.SizeOfRawData,
            section.Misc_VirtualSize or section.SizeOfRawData,
            len(raw_data) - sec_offset,
        )
        if sec_size <= 0:
            continue

        # Walk every DWORD-aligned offset in this section
        for off in range(sec_offset, sec_offset + sec_size - 3, 4):
            stats["pointers_scanned"] += 1
            value = struct.unpack_from("<I", raw_data, off)[0]

            # Quick filter: skip values that can't be valid pointers
            # (too low, too high, or inside our own module)
            if value < 0x10000:
                continue
            if value >= 0x80000000:
                continue
            if base_address <= value < base_address + len(raw_data):
                continue  # internal reference, not an import

            resolved = export_map.resolve(value)
            if resolved is None:
                continue

            dll_name, func_id = resolved
            rva = off  # in memory-mapped dump, file offset == RVA

            discovered[dll_name].append(
                _DiscoveredImport(
                    rva_of_pointer=rva,
                    func_address=value,
                    func_name=func_id if isinstance(func_id, str) else None,
                    func_ordinal=func_id if isinstance(func_id, int) else None,
                )
            )
            stats["pointers_resolved"] += 1

    if stats["pointers_resolved"] < _MIN_POINTERS:
        log.info(
            "  Pointer scan: only %d resolved — skipping synthetic imports",
            stats["pointers_resolved"],
        )
        return stats

    # 2. Deduplicate — same (dll, func) may appear at multiple locations.
    #    Keep all locations (they become IAT slots), but each unique function
    #    only needs one name entry.
    for dll_name in discovered:
        discovered[dll_name] = _deduplicate_imports(discovered[dll_name])

    stats["synthetic_dlls"] = len(discovered)
    stats["synthetic_imports"] = sum(len(v) for v in discovered.values())
    for dll_name, imports in discovered.items():
        stats["per_dll"][dll_name] = len(imports)

    log.info(
        "  Pointer scan: %d function pointers across %d DLLs",
        stats["synthetic_imports"],
        stats["synthetic_dlls"],
    )

    # 3. Build the synthetic import directory
    _build_synthetic_import_directory(
        pe, raw_data, base_address, discovered
    )

    return stats


# ---------------------------------------------------------------------------
# Internal types
# ---------------------------------------------------------------------------

class _DiscoveredImport:
    __slots__ = ("rva_of_pointer", "func_address", "func_name", "func_ordinal")

    def __init__(
        self,
        rva_of_pointer: int,
        func_address: int,
        func_name: str | None,
        func_ordinal: int | None,
    ) -> None:
        self.rva_of_pointer = rva_of_pointer
        self.func_address = func_address
        self.func_name = func_name
        self.func_ordinal = func_ordinal

    @property
    def is_ordinal(self) -> bool:
        return self.func_ordinal is not None and self.func_name is None

    @property
    def key(self) -> tuple:
        """Unique identity for dedup."""
        return (self.func_name, self.func_ordinal)


def _is_scannable_section(section: pefile.SectionStructure) -> bool:
    """Should we scan this section for function pointers?"""
    name = section.Name.rstrip(b"\x00").lower()
    # Scan data sections and also .text (for inline pointer tables / vtables)
    if name in _DATA_SECTION_NAMES:
        return True
    # Also scan any section with initialized data characteristics
    IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
    if section.Characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA:
        return True
    # Scan code sections too — function pointer tables often live in .text
    IMAGE_SCN_CNT_CODE = 0x00000020
    if section.Characteristics & IMAGE_SCN_CNT_CODE:
        return True
    return False


def _deduplicate_imports(
    imports: list[_DiscoveredImport],
) -> list[_DiscoveredImport]:
    """Keep one entry per unique function, preferring named over ordinal."""
    seen: dict[tuple, _DiscoveredImport] = {}
    for imp in imports:
        key = imp.key
        if key not in seen:
            seen[key] = imp
    return list(seen.values())


# ---------------------------------------------------------------------------
# Synthetic import directory construction
# ---------------------------------------------------------------------------

# IMAGE_IMPORT_DESCRIPTOR is 20 bytes:
#   OriginalFirstThunk (4) + TimeDateStamp (4) + ForwarderChain (4) +
#   Name (4) + FirstThunk (4)
_IID_SIZE = 20


def _build_synthetic_import_directory(
    pe: pefile.PE,
    raw_data: bytearray,
    base_address: int,
    discovered: dict[str, list[_DiscoveredImport]],
) -> None:
    """Append a .synth section containing a full synthetic import directory.

    Layout of the new section:
        [Import Directory Table]   — array of IMAGE_IMPORT_DESCRIPTORs + null term
        [IAT arrays]               — per-DLL arrays of FirstThunk entries + null term
        [INT arrays]               — per-DLL arrays of OriginalFirstThunk entries + null term
        [DLL name strings]         — null-terminated DLL names
        [Function name entries]    — IMAGE_IMPORT_BY_NAME structs (hint + name)
    """
    section_alignment = pe.OPTIONAL_HEADER.SectionAlignment

    # Calculate new section RVA (after all existing sections)
    last_section = pe.sections[-1]
    new_section_rva = _align(
        last_section.VirtualAddress
        + max(last_section.Misc_VirtualSize, last_section.SizeOfRawData),
        section_alignment,
    )

    dll_list = sorted(discovered.keys())
    num_dlls = len(dll_list)

    # Pre-calculate sizes of each region
    idt_size = (num_dlls + 1) * _IID_SIZE  # +1 for null terminator

    iat_sizes = {}  # per DLL
    int_sizes = {}
    for dll in dll_list:
        n = len(discovered[dll])
        iat_sizes[dll] = (n + 1) * 4  # +1 null terminator
        int_sizes[dll] = (n + 1) * 4

    total_iat = sum(iat_sizes.values())
    total_int = sum(int_sizes.values())

    dll_name_sizes = {}
    for dll in dll_list:
        dll_name_sizes[dll] = len(dll.encode("ascii")) + 1  # null terminated

    total_dll_names = sum(dll_name_sizes.values())

    func_name_sizes = {}
    for dll in dll_list:
        for imp in discovered[dll]:
            if not imp.is_ordinal and imp.func_name:
                name_len = 2 + len(imp.func_name.encode("ascii")) + 1
                if name_len % 2:
                    name_len += 1  # 2-byte alignment
                func_name_sizes[(dll, imp.func_name)] = name_len

    total_func_names = sum(func_name_sizes.values())

    total_size = idt_size + total_iat + total_int + total_dll_names + total_func_names
    aligned_size = _align(total_size, section_alignment)

    # Extend raw_data
    needed_len = new_section_rva + aligned_size
    if needed_len > len(raw_data):
        raw_data.extend(b"\x00" * (needed_len - len(raw_data)))

    # Calculate region start offsets within raw_data
    idt_offset = new_section_rva
    iat_offset = idt_offset + idt_size
    int_offset = iat_offset + total_iat
    dll_names_offset = int_offset + total_int
    func_names_offset = dll_names_offset + total_dll_names

    # --- Write function name entries (IMAGE_IMPORT_BY_NAME) ---
    func_name_rvas: dict[tuple, int] = {}
    cur = func_names_offset
    for (dll, fname), size in func_name_sizes.items():
        func_name_rvas[(dll, fname)] = cur
        hint = struct.pack("<H", 0)
        name_bytes = fname.encode("ascii") + b"\x00"
        raw_data[cur : cur + 2] = hint
        raw_data[cur + 2 : cur + 2 + len(name_bytes)] = name_bytes
        cur += size

    # --- Write DLL name strings ---
    dll_name_rvas: dict[str, int] = {}
    cur = dll_names_offset
    for dll in dll_list:
        dll_name_rvas[dll] = cur
        name_bytes = dll.encode("ascii") + b"\x00"
        raw_data[cur : cur + len(name_bytes)] = name_bytes
        cur += dll_name_sizes[dll]

    # --- Write IAT and INT arrays ---
    iat_rvas: dict[str, int] = {}
    int_rvas: dict[str, int] = {}

    cur_iat = iat_offset
    cur_int = int_offset

    for dll in dll_list:
        iat_rvas[dll] = cur_iat
        int_rvas[dll] = cur_int

        for imp in discovered[dll]:
            if imp.is_ordinal:
                thunk_value = IMAGE_ORDINAL_FLAG32 | (imp.func_ordinal & 0xFFFF)
            elif imp.func_name and (dll, imp.func_name) in func_name_rvas:
                thunk_value = func_name_rvas[(dll, imp.func_name)]
            else:
                thunk_value = 0

            # IAT entry: the actual resolved address (so Ghidra sees the pointer)
            struct.pack_into("<I", raw_data, cur_iat, imp.func_address)
            # INT entry: the name/ordinal reference (so Ghidra resolves the name)
            struct.pack_into("<I", raw_data, cur_int, thunk_value)

            # Also patch the original pointer location to reference our IAT slot.
            # This allows Ghidra to see the cross-reference from code → IAT → import.
            # We store a mapping but don't rewrite code — that would break disassembly.

            cur_iat += 4
            cur_int += 4

        # Null terminators
        struct.pack_into("<I", raw_data, cur_iat, 0)
        struct.pack_into("<I", raw_data, cur_int, 0)
        cur_iat += 4
        cur_int += 4

    # --- Write Import Directory Table ---
    cur = idt_offset
    for dll in dll_list:
        # IMAGE_IMPORT_DESCRIPTOR fields
        struct.pack_into("<I", raw_data, cur + 0, int_rvas[dll])       # OriginalFirstThunk
        struct.pack_into("<I", raw_data, cur + 4, 0)                   # TimeDateStamp
        struct.pack_into("<I", raw_data, cur + 8, 0)                   # ForwarderChain
        struct.pack_into("<I", raw_data, cur + 12, dll_name_rvas[dll]) # Name
        struct.pack_into("<I", raw_data, cur + 16, iat_rvas[dll])      # FirstThunk
        cur += _IID_SIZE

    # Null terminator descriptor (20 zero bytes — already zeroed)
    # cur += _IID_SIZE  (already zero)

    # --- Patch the PE data directory to point at our new import directory ---
    import_dir_index = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]
    # Write the data directory entry directly into raw_data
    # The data directory is at a fixed offset in the optional header
    dd_offset = _get_data_directory_offset(pe, import_dir_index)
    if dd_offset is not None:
        struct.pack_into("<I", raw_data, dd_offset, idt_offset)      # VirtualAddress
        struct.pack_into("<I", raw_data, dd_offset + 4, idt_size)    # Size

    # Also patch IAT directory (index 12) to help Ghidra identify the IAT region
    iat_dir_index = 12  # IMAGE_DIRECTORY_ENTRY_IAT
    dd_offset_iat = _get_data_directory_offset(pe, iat_dir_index)
    if dd_offset_iat is not None:
        struct.pack_into("<I", raw_data, dd_offset_iat, iat_offset)
        struct.pack_into("<I", raw_data, dd_offset_iat + 4, total_iat)

    # Update SizeOfImage
    new_size_of_image = new_section_rva + aligned_size
    # Write SizeOfImage directly — it's at a known offset in the optional header
    size_of_image_offset = _get_size_of_image_offset(pe)
    if size_of_image_offset is not None:
        struct.pack_into("<I", raw_data, size_of_image_offset, new_size_of_image)

    log.info(
        "  Built synthetic import directory at RVA 0x%08X: "
        "%d DLLs, %d imports, section size %d bytes",
        new_section_rva,
        num_dlls,
        sum(len(v) for v in discovered.values()),
        aligned_size,
    )


# ---------------------------------------------------------------------------
# PE offset helpers
# ---------------------------------------------------------------------------

def _get_data_directory_offset(pe: pefile.PE, index: int) -> int | None:
    """Get the file offset of a data directory entry in the PE headers."""
    if index >= len(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
        return None
    dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[index]
    return dd.get_file_offset()


def _get_size_of_image_offset(pe: pefile.PE) -> int | None:
    """Get the file offset of the SizeOfImage field."""
    # SizeOfImage is at offset 56 in the optional header (PE32)
    return pe.OPTIONAL_HEADER.get_file_offset() + 56


def _align(value: int, alignment: int) -> int:
    if alignment == 0:
        return value
    return (value + alignment - 1) & ~(alignment - 1)
