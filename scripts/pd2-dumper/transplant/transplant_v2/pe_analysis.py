"""Read-only PE structure analysis helpers."""
from __future__ import annotations

import pefile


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
