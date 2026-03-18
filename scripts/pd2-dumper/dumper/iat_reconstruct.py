"""IAT (Import Address Table) reconstruction for memory-dumped PEs.

Rebuilds the Original First Thunk / Import Name Table so that static
analysis tools (Ghidra) can resolve imported function names.
"""

from __future__ import annotations

import logging
import struct
from typing import Union

import pefile

from .export_map import ExportMap

log = logging.getLogger(__name__)

IMAGE_ORDINAL_FLAG32 = 0x80000000


def reconstruct_iat(
    pe: pefile.PE,
    raw_data: bytearray,
    base_address: int,
    export_map: ExportMap,
) -> dict:
    """Rebuild import name tables from live IAT pointers.

    *pe* is the already-fixed pefile.PE object (from pe_fixer).
    *raw_data* is the full dumped memory (mutable — will be extended).
    *base_address* is the module's load address.
    *export_map* is the pre-built global export resolution table.

    Returns a stats dict with resolution counts.
    """
    stats = {
        "total_imports": 0,
        "resolved": 0,
        "unresolved": 0,
        "dlls_processed": 0,
        "int_preserved": 0,
        "int_rebuilt": 0,
        "per_dll": {},
    }

    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        log.info("No import directory found — nothing to reconstruct.")
        return stats

    # First pass: collect all new name entries we need to create
    new_entries: list[_ImportEntry] = []
    descriptors_needing_rebuild: list[_DescriptorPatch] = []

    for imp_dll in pe.DIRECTORY_ENTRY_IMPORT:
        dll_name = imp_dll.dll.decode("ascii", errors="replace") if imp_dll.dll else "?"
        dll_stats = {"total": 0, "resolved": 0, "unresolved": 0}

        needs_rebuild = _int_needs_rebuild(pe, imp_dll, raw_data, base_address)

        if not needs_rebuild:
            # INT is intact — just count
            for entry in imp_dll.imports:
                dll_stats["total"] += 1
                dll_stats["resolved"] += 1
                stats["total_imports"] += 1
                stats["resolved"] += 1
            stats["int_preserved"] += 1
        else:
            # Need to rebuild INT from IAT
            desc_entries: list[_ImportEntry] = []
            for entry in imp_dll.imports:
                dll_stats["total"] += 1
                stats["total_imports"] += 1

                if entry.address is None:
                    continue

                # Read the IAT slot value (live function pointer)
                iat_rva = entry.address - base_address
                if iat_rva + 4 > len(raw_data):
                    dll_stats["unresolved"] += 1
                    stats["unresolved"] += 1
                    desc_entries.append(
                        _ImportEntry(ordinal=0, name=None, hint=0)
                    )
                    continue

                func_ptr = struct.unpack_from("<I", raw_data, iat_rva)[0]
                resolved = export_map.resolve(func_ptr)

                if resolved is not None:
                    _dll, func_id = resolved
                    if isinstance(func_id, int):
                        desc_entries.append(
                            _ImportEntry(ordinal=func_id, name=None, hint=0)
                        )
                    else:
                        desc_entries.append(
                            _ImportEntry(ordinal=None, name=func_id, hint=0)
                        )
                    dll_stats["resolved"] += 1
                    stats["resolved"] += 1
                else:
                    # Unresolved — check if IAT value looks like an ordinal
                    if func_ptr & IMAGE_ORDINAL_FLAG32:
                        ordinal = func_ptr & 0xFFFF
                        desc_entries.append(
                            _ImportEntry(ordinal=ordinal, name=None, hint=0)
                        )
                        dll_stats["resolved"] += 1
                        stats["resolved"] += 1
                    else:
                        dll_stats["unresolved"] += 1
                        stats["unresolved"] += 1
                        desc_entries.append(
                            _ImportEntry(
                                ordinal=None,
                                name=f"__unknown_{func_ptr:08X}",
                                hint=0,
                            )
                        )

            new_entries.extend(desc_entries)
            descriptors_needing_rebuild.append(
                _DescriptorPatch(
                    descriptor=imp_dll,
                    entries=desc_entries,
                )
            )
            stats["int_rebuilt"] += 1

        stats["dlls_processed"] += 1
        stats["per_dll"][dll_name] = dll_stats

    # Second pass: allocate space and write new INT + name strings
    if descriptors_needing_rebuild:
        _write_new_int_section(
            pe, raw_data, base_address, descriptors_needing_rebuild
        )

    return stats


# ---------------------------------------------------------------------------
# Internal types
# ---------------------------------------------------------------------------

class _ImportEntry:
    __slots__ = ("ordinal", "name", "hint")

    def __init__(
        self,
        ordinal: int | None,
        name: str | None,
        hint: int,
    ) -> None:
        self.ordinal = ordinal
        self.name = name
        self.hint = hint

    @property
    def is_ordinal(self) -> bool:
        return self.ordinal is not None and self.name is None


class _DescriptorPatch:
    __slots__ = ("descriptor", "entries")

    def __init__(self, descriptor, entries: list[_ImportEntry]) -> None:
        self.descriptor = descriptor
        self.entries = entries


# ---------------------------------------------------------------------------
# INT validation
# ---------------------------------------------------------------------------

def _int_needs_rebuild(
    pe: pefile.PE, imp_dll, raw_data: bytearray, base_address: int
) -> bool:
    """Check whether the INT (OriginalFirstThunk) is still valid.

    Returns True if the INT is missing, zeroed, or points outside the image.
    """
    oft_rva = imp_dll.struct.OriginalFirstThunk
    if oft_rva == 0:
        return True

    # Check that OFT actually points inside the image
    if oft_rva >= len(raw_data):
        return True

    # Read first thunk entry — should be non-zero if valid
    if oft_rva + 4 > len(raw_data):
        return True

    first_entry = struct.unpack_from("<I", raw_data, oft_rva)[0]
    # If the first entry looks like a valid RVA or ordinal, INT is likely OK
    if first_entry == 0:
        # Empty INT — might be valid (no imports) or corrupted
        # Check if IAT also has a zero first entry
        ft_rva = imp_dll.struct.FirstThunk
        if ft_rva and ft_rva + 4 <= len(raw_data):
            iat_first = struct.unpack_from("<I", raw_data, ft_rva)[0]
            if iat_first != 0:
                return True  # IAT has entries but INT is empty → rebuild
        return False  # Both empty → genuinely no imports for this DLL

    return False


# ---------------------------------------------------------------------------
# New section allocation and writing
# ---------------------------------------------------------------------------

def _write_new_int_section(
    pe: pefile.PE,
    raw_data: bytearray,
    base_address: int,
    patches: list[_DescriptorPatch],
) -> None:
    """Append a new .idata2 section with rebuilt INT entries and name strings.

    Modifies *raw_data* in place (extends it).
    """
    section_alignment = pe.OPTIONAL_HEADER.SectionAlignment

    # Calculate where the new section will start (next aligned boundary)
    last_section = pe.sections[-1]
    new_section_rva = _align(
        last_section.VirtualAddress
        + max(last_section.Misc_VirtualSize, last_section.SizeOfRawData),
        section_alignment,
    )

    # Pre-calculate total space needed:
    # For each descriptor: (N+1) * 4 bytes for INT array (N entries + null terminator)
    # For each named import: 2 (hint) + len(name) + 1 (null) bytes
    total_thunks = 0
    total_names_size = 0
    for patch in patches:
        total_thunks += len(patch.entries) + 1  # +1 for null terminator
        for entry in patch.entries:
            if not entry.is_ordinal and entry.name:
                total_names_size += 2 + len(entry.name) + 1
                # Align each name entry to 2 bytes
                if (2 + len(entry.name) + 1) % 2:
                    total_names_size += 1

    thunks_size = total_thunks * 4
    new_section_size = thunks_size + total_names_size
    aligned_size = _align(new_section_size, section_alignment)

    # Extend raw_data to accommodate
    current_len = len(raw_data)
    needed_len = new_section_rva + aligned_size
    if needed_len > current_len:
        raw_data.extend(b"\x00" * (needed_len - current_len))

    # Write INT arrays and name strings
    thunk_offset = new_section_rva
    name_offset = new_section_rva + thunks_size  # names go after all thunks

    for patch in patches:
        # Record the RVA where this descriptor's new INT starts
        int_rva = thunk_offset

        for entry in patch.entries:
            if entry.is_ordinal:
                thunk_value = IMAGE_ORDINAL_FLAG32 | (entry.ordinal & 0xFFFF)
            elif entry.name:
                # Write IMAGE_IMPORT_BY_NAME at name_offset
                hint_bytes = struct.pack("<H", entry.hint)
                name_bytes = entry.name.encode("ascii", errors="replace") + b"\x00"
                raw_data[name_offset : name_offset + 2] = hint_bytes
                raw_data[name_offset + 2 : name_offset + 2 + len(name_bytes)] = (
                    name_bytes
                )
                entry_total = 2 + len(name_bytes)
                if entry_total % 2:
                    entry_total += 1  # pad to 2-byte alignment

                thunk_value = name_offset  # RVA to IMAGE_IMPORT_BY_NAME
                name_offset += entry_total
            else:
                thunk_value = 0  # broken entry

            struct.pack_into("<I", raw_data, thunk_offset, thunk_value)
            thunk_offset += 4

        # Null terminator for this INT array
        struct.pack_into("<I", raw_data, thunk_offset, 0)
        thunk_offset += 4

        # Patch the import descriptor's OriginalFirstThunk
        oft_file_offset = pe.get_offset_from_rva(
            patch.descriptor.struct.get_file_offset()
            - pe.OPTIONAL_HEADER.ImageBase
            + base_address
        ) if False else None

        # Direct approach: write the OFT RVA into the raw data at the
        # descriptor's file position
        desc_rva = patch.descriptor.struct.get_file_offset()
        # In our memory-mapped layout, file offset == RVA for the OFT field
        # OriginalFirstThunk is the first field of IMAGE_IMPORT_DESCRIPTOR
        if desc_rva + 4 <= len(raw_data):
            struct.pack_into("<I", raw_data, desc_rva, int_rva)

    # Update SizeOfImage to include the new section
    pe.OPTIONAL_HEADER.SizeOfImage = new_section_rva + aligned_size

    log.info(
        "Created .idata2 section at RVA 0x%08X, size %d bytes "
        "(%d thunk entries, %d name bytes)",
        new_section_rva,
        aligned_size,
        total_thunks,
        total_names_size,
    )


def _align(value: int, alignment: int) -> int:
    """Round *value* up to the next multiple of *alignment*."""
    if alignment == 0:
        return value
    return (value + alignment - 1) & ~(alignment - 1)
