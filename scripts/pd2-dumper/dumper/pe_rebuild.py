"""Rebuild a memory dump into an executable PE file.

Strategy: Start from the original on-disk PE (which has correct structure,
alignment, relocations, and import tables) and ONLY patch the section data
with the in-memory content (which contains PD2's runtime modifications).

This preserves the exact PE layout the Windows loader expects while
capturing the patched code/data.

For modules that were relocated at runtime, we un-apply the relocation
delta so the patched code matches the original ImageBase.
"""

from __future__ import annotations

import logging
import os
import struct

import pefile

log = logging.getLogger(__name__)

_IMAGE_REL_BASED_ABSOLUTE = 0
_IMAGE_REL_BASED_HIGHLOW = 3


def rebuild_executable(
    memory_data: bytearray,
    actual_base: int,
    disk_path: str | None,
) -> bytearray | None:
    """Rebuild a memory dump into an executable PE.

    Strategy: copy the on-disk PE, then overwrite section contents with the
    in-memory (patched) data. Un-apply relocations if the module was loaded
    at a different base than its preferred ImageBase.
    """
    if not disk_path or not os.path.isfile(disk_path):
        log.error("No on-disk PE available at %s — cannot rebuild executable", disk_path)
        return None

    # Read the original file
    with open(disk_path, "rb") as f:
        output = bytearray(f.read())

    # Parse both PEs
    try:
        disk_pe = pefile.PE(data=bytes(output), fast_load=False)
    except pefile.PEFormatError as e:
        log.error("Cannot parse on-disk PE: %s", e)
        return None

    try:
        mem_pe = pefile.PE(data=bytes(memory_data), fast_load=False)
    except pefile.PEFormatError as e:
        log.error("Cannot parse in-memory PE: %s", e)
        disk_pe.close()
        return None

    original_base = disk_pe.OPTIONAL_HEADER.ImageBase
    reloc_delta = actual_base - original_base

    # Handle 64-bit ImageBase loaded as 32-bit (e.g., d2gl's ddraw.dll)
    if original_base > 0xFFFFFFFF:
        log.info(
            "  Module has 64-bit ImageBase 0x%X — skipping section patching",
            original_base,
        )
        # For 64-bit base PEs, just strip ASLR and return the original
        _strip_aslr(output, disk_pe)
        disk_pe.close()
        mem_pe.close()
        return output

    if reloc_delta != 0:
        log.info(
            "  Relocated: preferred=0x%08X, runtime=0x%08X, delta=%+d",
            original_base, actual_base, reloc_delta,
        )

    # ── Patch section data from memory into the on-disk file ─────────
    patched_sections = 0
    for disk_sec in disk_pe.sections:
        sec_name = disk_sec.Name.rstrip(b'\x00').decode('ascii', errors='replace')
        va = disk_sec.VirtualAddress
        virt_size = disk_sec.Misc_VirtualSize or disk_sec.SizeOfRawData
        file_offset = disk_sec.PointerToRawData
        raw_size = disk_sec.SizeOfRawData

        # Skip sections with no file data (BSS-like)
        if file_offset == 0 or raw_size == 0:
            continue

        # Skip non-code sections — we only want to patch executable code.
        # .reloc: preserve original relocations
        # .data: contains runtime state (globals, handles), not patches
        # .rsrc: resources don't change
        # Only patch sections with EXECUTE or CODE characteristics
        IMAGE_SCN_MEM_EXECUTE = 0x20000000
        IMAGE_SCN_CNT_CODE = 0x00000020
        is_code = disk_sec.Characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE)
        if not is_code:
            log.debug("  Skipping non-code section %s (preserving original)", sec_name)
            continue

        # Read in-memory section data (at VirtualAddress offset in memory_data)
        if va + virt_size > len(memory_data):
            log.debug("  Section %s: memory data too short, skipping", sec_name)
            continue

        mem_section = memory_data[va : va + virt_size]

        # If module was relocated, un-apply relocations on this section's data
        if reloc_delta != 0 and hasattr(disk_pe, 'DIRECTORY_ENTRY_BASERELOC'):
            mem_section = bytearray(mem_section)  # make mutable copy
            unapplied = _unapply_section_relocations(
                mem_section, va, virt_size, disk_pe, reloc_delta
            )
            if unapplied > 0:
                log.debug("  Section %s: un-applied %d relocations", sec_name, unapplied)

        # Copy into the output at the file offset, limited to raw_size
        copy_len = min(len(mem_section), raw_size)
        output[file_offset : file_offset + copy_len] = mem_section[:copy_len]
        patched_sections += 1

    log.debug("  Patched %d sections with in-memory data", patched_sections)

    # ── Restore IAT from original on-disk PE ─────────────────────────
    # The in-memory IAT contains resolved function pointers (absolute
    # addresses). The PE loader needs the original IAT entries (RVAs to
    # IMAGE_IMPORT_BY_NAME structs) to resolve imports on load.
    with open(disk_path, "rb") as f:
        original_data = f.read()
    _restore_iat(output, original_data, disk_pe)

    # ── Strip ASLR flag ──────────────────────────────────────────────
    _strip_aslr(output, disk_pe)

    disk_pe.close()
    mem_pe.close()

    return output


def _unapply_section_relocations(
    section_data: bytearray,
    section_va: int,
    section_size: int,
    disk_pe: pefile.PE,
    delta: int,
) -> int:
    """Un-apply relocations that fall within this section.

    Reads relocation entries from the on-disk PE and subtracts *delta*
    from each relocated DWORD that falls within [section_va, section_va + section_size).
    """
    count = 0
    section_end = section_va + section_size

    for reloc_block in disk_pe.DIRECTORY_ENTRY_BASERELOC:
        for entry in reloc_block.entries:
            if entry.type == _IMAGE_REL_BASED_ABSOLUTE:
                continue

            rva = entry.rva
            if rva < section_va or rva >= section_end:
                continue

            if entry.type == _IMAGE_REL_BASED_HIGHLOW:
                offset_in_section = rva - section_va
                if offset_in_section + 4 <= len(section_data):
                    current = struct.unpack_from("<I", section_data, offset_in_section)[0]
                    restored = (current - delta) & 0xFFFFFFFF
                    struct.pack_into("<I", section_data, offset_in_section, restored)
                    count += 1

    return count


def _restore_iat(output: bytearray, original_data: bytes, disk_pe: pefile.PE) -> None:
    """Restore the IAT from the original on-disk PE.

    After patching sections with in-memory data, the IAT (FirstThunk arrays)
    contains resolved function pointers. The PE loader needs the original
    unresolved entries (RVAs/ordinals pointing to import name strings).
    We also restore the Bound Import directory region and the entire
    import descriptor table area.
    """
    if not hasattr(disk_pe, 'DIRECTORY_ENTRY_IMPORT'):
        return

    restored = 0
    for imp in disk_pe.DIRECTORY_ENTRY_IMPORT:
        # Restore the FirstThunk (IAT) array for each imported DLL.
        # Each entry is a 4-byte DWORD (for 32-bit PE).
        ft_rva = imp.struct.FirstThunk
        if ft_rva == 0:
            continue

        # Walk the original IAT entries until we hit a null terminator
        offset = disk_pe.get_offset_from_rva(ft_rva)
        if offset is None:
            continue

        pos = offset
        while pos + 4 <= len(original_data):
            original_entry = struct.unpack_from("<I", original_data, pos)[0]
            if original_entry == 0:
                # Also copy the null terminator
                output[pos : pos + 4] = original_data[pos : pos + 4]
                break
            output[pos : pos + 4] = original_data[pos : pos + 4]
            restored += 1
            pos += 4

    if restored > 0:
        log.debug("  Restored %d IAT entries from original PE", restored)


def _strip_aslr(output: bytearray, pe: pefile.PE) -> None:
    """Strip the DYNAMIC_BASE (ASLR) flag from DllCharacteristics."""
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
    if pe.OPTIONAL_HEADER.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE:
        pe.OPTIONAL_HEADER.DllCharacteristics &= ~IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
        patched = bytearray(pe.write())
        # Only update the headers portion (before first section)
        first_section_offset = min(
            (s.PointerToRawData for s in pe.sections if s.PointerToRawData > 0),
            default=len(output),
        )
        output[:first_section_offset] = patched[:first_section_offset]
        log.debug("  Stripped ASLR flag")
