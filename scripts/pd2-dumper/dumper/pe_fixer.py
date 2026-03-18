"""PE header corrections for memory-dumped binaries.

Fixes section layout, ImageBase, and stale data directories so that the
dumped file is importable by Ghidra as a standard PE.
"""

from __future__ import annotations

import pefile


# pefile data directory indices
_DIR_BOUND_IMPORT = 11
_DIR_SECURITY = 4


def fix_dumped_pe(raw_memory: bytearray, actual_base: int) -> pefile.PE:
    """Apply all header corrections to a memory-dumped PE image.

    Returns a pefile.PE object with the fixes applied.  Call
    ``pe.write()`` to get the corrected bytes.
    """
    pe = pefile.PE(data=bytes(raw_memory), fast_load=False)

    # 1. ImageBase → actual load address
    pe.OPTIONAL_HEADER.ImageBase = actual_base

    # 2. FileAlignment = SectionAlignment (memory layout IS the file layout)
    pe.OPTIONAL_HEADER.FileAlignment = pe.OPTIONAL_HEADER.SectionAlignment

    # 3. Fix each section's file pointers to match virtual layout
    for section in pe.sections:
        section.PointerToRawData = section.VirtualAddress
        section.SizeOfRawData = max(
            section.Misc_VirtualSize, section.SizeOfRawData
        )

    # 4. Clear Bound Import directory (stale pre-resolved addresses)
    _clear_data_directory(pe, _DIR_BOUND_IMPORT)

    # 5. Clear Security / Certificate directory (invalid post-dump)
    _clear_data_directory(pe, _DIR_SECURITY)

    return pe


def has_valid_pe_signature(data: bytes | bytearray) -> bool:
    """Quick check: does *data* start with MZ and contain a PE signature?"""
    if len(data) < 0x40:
        return False
    if data[0:2] != b"MZ":
        return False
    pe_offset = int.from_bytes(data[0x3C:0x40], "little")
    if pe_offset + 4 > len(data):
        return False
    return data[pe_offset : pe_offset + 4] == b"PE\x00\x00"


def splice_header_from_disk(
    memory_data: bytearray, disk_path: str
) -> bytearray:
    """Replace a damaged in-memory PE header with the on-disk version.

    Reads the PE header (up to the first section) from *disk_path* and
    copies it over the beginning of *memory_data*.
    """
    try:
        disk_pe = pefile.PE(disk_path, fast_load=True)
    except (pefile.PEFormatError, FileNotFoundError, OSError):
        return memory_data  # can't help — return as-is

    # Copy everything before the first section
    first_section_offset = min(
        (s.PointerToRawData for s in disk_pe.sections if s.PointerToRawData),
        default=0x200,
    )
    with open(disk_path, "rb") as f:
        header_bytes = f.read(first_section_offset)

    patched = bytearray(memory_data)
    patched[: len(header_bytes)] = header_bytes
    disk_pe.close()
    return patched


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _clear_data_directory(pe: pefile.PE, index: int) -> None:
    """Zero out a data directory entry if it exists."""
    if index < len(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
        pe.OPTIONAL_HEADER.DATA_DIRECTORY[index].VirtualAddress = 0
        pe.OPTIONAL_HEADER.DATA_DIRECTORY[index].Size = 0
