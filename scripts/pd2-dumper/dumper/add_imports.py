"""Add synthetic imports to a PE file.

Appends a new section containing additional import descriptors that force
the PE loader to load specified DLLs before the entry point runs. This is
used to ensure PD2's injected DLLs (ProjectDiablo.dll, PD2_EXT.dll, BH.dll)
are loaded at startup so that inline hooks in the patched D2 code have
valid jump targets.

The approach:
1. Parse the existing PE and read its import directory
2. Build a new section (.synth) containing:
   - Copies of all original import descriptors
   - New import descriptors for the synthetic DLLs
   - Null terminator descriptor
   - IAT and INT arrays for the new imports
   - DLL name strings and IMAGE_IMPORT_BY_NAME structs
3. Append the section to the PE file
4. Update the Import data directory to point at the new section
"""

from __future__ import annotations

import logging
import struct

import pefile

log = logging.getLogger(__name__)

# 32-bit PE: each IMAGE_IMPORT_DESCRIPTOR is 20 bytes
_IID_SIZE = 20
# 32-bit thunk entry size
_THUNK_SIZE = 4
# Ordinal flag for 32-bit
_IMAGE_ORDINAL_FLAG32 = 0x80000000


def add_synthetic_imports(
    pe_data: bytearray,
    imports: list[tuple[str, str | int]],
) -> bytearray:
    """Add synthetic imports to a PE file.

    Args:
        pe_data: The PE file contents (modified in place and returned).
        imports: List of (dll_name, function_name_or_ordinal) tuples.
                 If function is an int, it's treated as an ordinal import.

    Returns:
        Modified PE data with synthetic imports added.
    """
    pe = pefile.PE(data=bytes(pe_data), fast_load=False)

    # Group imports by DLL
    dll_imports: dict[str, list[str | int]] = {}
    for dll_name, func in imports:
        dll_imports.setdefault(dll_name, []).append(func)

    # Get existing import descriptors
    existing_iids = []
    if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        for imp in pe.DIRECTORY_ENTRY_IMPORT:
            existing_iids.append(imp.struct)

    num_new_dlls = len(dll_imports)
    total_iids = len(existing_iids) + num_new_dlls + 1  # +1 for null terminator

    # ── Calculate section layout ──────────────────────────────────────
    # Layout within the new section:
    #   [All import descriptors (existing + new + null terminator)]
    #   [IAT entries for each new DLL (thunk + null terminator)]
    #   [INT entries for each new DLL (thunk + null terminator)]
    #   [DLL name strings]
    #   [IMAGE_IMPORT_BY_NAME structs for named imports]

    section_data = bytearray()

    # Reserve space for all IIDs
    iid_offset = 0
    iid_total_size = total_iids * _IID_SIZE
    section_data.extend(b'\x00' * iid_total_size)

    # Build IAT, INT, names for each new DLL
    new_dll_info = []  # (dll_name, iat_offset, int_offset, name_offset, funcs)

    for dll_name, funcs in dll_imports.items():
        # IAT array
        iat_offset = len(section_data)
        for _ in funcs:
            section_data.extend(b'\x00' * _THUNK_SIZE)
        section_data.extend(b'\x00' * _THUNK_SIZE)  # null terminator

        # INT array (same structure)
        int_offset = len(section_data)
        for _ in funcs:
            section_data.extend(b'\x00' * _THUNK_SIZE)
        section_data.extend(b'\x00' * _THUNK_SIZE)  # null terminator

        # DLL name string
        name_offset = len(section_data)
        section_data.extend(dll_name.encode('ascii') + b'\x00')

        # Align to 2 bytes
        if len(section_data) % 2:
            section_data.extend(b'\x00')

        new_dll_info.append((dll_name, iat_offset, int_offset, name_offset, funcs))

    # IMAGE_IMPORT_BY_NAME structs for named imports
    func_rva_map = {}  # (dll_name, func) -> offset in section
    for dll_name, _, _, _, funcs in new_dll_info:
        for func in funcs:
            if isinstance(func, str):
                # Align to 2 bytes
                if len(section_data) % 2:
                    section_data.extend(b'\x00')
                func_rva_map[(dll_name, func)] = len(section_data)
                # Hint (2 bytes, 0) + name string + null
                section_data.extend(struct.pack("<H", 0))
                section_data.extend(func.encode('ascii') + b'\x00')

    # Pad to file alignment
    file_alignment = pe.OPTIONAL_HEADER.FileAlignment
    padding = (file_alignment - (len(section_data) % file_alignment)) % file_alignment
    section_data.extend(b'\x00' * padding)

    # ── Calculate the RVA for the new section ─────────────────────────
    # Find the next available VA after all existing sections
    section_alignment = pe.OPTIONAL_HEADER.SectionAlignment
    last_section = pe.sections[-1]
    last_va_end = last_section.VirtualAddress + max(
        last_section.Misc_VirtualSize, last_section.SizeOfRawData
    )
    new_section_rva = _align(last_va_end, section_alignment)

    # ── Fill in the import descriptors ────────────────────────────────
    # First, copy existing IIDs
    pos = 0
    for iid in existing_iids:
        struct.pack_into("<IIIII", section_data, pos,
            iid.OriginalFirstThunk,
            iid.TimeDateStamp,
            iid.ForwarderChain,
            iid.Name,
            iid.FirstThunk,
        )
        pos += _IID_SIZE

    # Then add new IIDs
    for dll_name, iat_offset, int_offset, name_offset, funcs in new_dll_info:
        iat_rva = new_section_rva + iat_offset
        int_rva = new_section_rva + int_offset
        name_rva = new_section_rva + name_offset

        struct.pack_into("<IIIII", section_data, pos,
            int_rva,        # OriginalFirstThunk
            0,              # TimeDateStamp
            0,              # ForwarderChain
            name_rva,       # Name (DLL name)
            iat_rva,        # FirstThunk (IAT)
        )
        pos += _IID_SIZE

    # Null terminator IID is already zeroed

    # ── Fill in IAT and INT thunk entries ─────────────────────────────
    for dll_name, iat_offset, int_offset, name_offset, funcs in new_dll_info:
        for i, func in enumerate(funcs):
            if isinstance(func, int):
                # Ordinal import
                thunk_value = _IMAGE_ORDINAL_FLAG32 | func
            else:
                # Named import — RVA to IMAGE_IMPORT_BY_NAME
                thunk_value = new_section_rva + func_rva_map[(dll_name, func)]

            # Write to both IAT and INT
            struct.pack_into("<I", section_data, iat_offset + i * _THUNK_SIZE, thunk_value)
            struct.pack_into("<I", section_data, int_offset + i * _THUNK_SIZE, thunk_value)

    # ── Build the section header ──────────────────────────────────────
    raw_size = len(section_data)
    virtual_size = raw_size

    # Find file offset for new section (after all existing section data)
    last_section_end = last_section.PointerToRawData + last_section.SizeOfRawData
    new_file_offset = _align(last_section_end, file_alignment)

    # Build section header bytes
    section_header = bytearray(40)
    section_header[0:8] = b'.synth\x00\x00'
    struct.pack_into("<I", section_header, 8, virtual_size)   # VirtualSize
    struct.pack_into("<I", section_header, 12, new_section_rva)  # VirtualAddress
    struct.pack_into("<I", section_header, 16, raw_size)      # SizeOfRawData
    struct.pack_into("<I", section_header, 20, new_file_offset)  # PointerToRawData
    struct.pack_into("<I", section_header, 36,
        0xC0000040)  # Characteristics: READ | WRITE | INITIALIZED_DATA

    # ── Patch the PE ──────────────────────────────────────────────────
    output = bytearray(pe_data)

    # Increment NumberOfSections
    num_sections_offset = pe.FILE_HEADER.get_file_offset() + 2  # NumberOfSections is at offset 2 in FILE_HEADER
    old_num = struct.unpack_from("<H", output, num_sections_offset)[0]
    struct.pack_into("<H", output, num_sections_offset, old_num + 1)

    # Write the new section header after the last existing section header
    # Section headers start right after the optional header
    section_table_offset = (pe.FILE_HEADER.get_file_offset() + 20 +
                           pe.FILE_HEADER.SizeOfOptionalHeader)
    new_header_offset = section_table_offset + old_num * 40
    # Verify we have space (must fit before first section data)
    first_section_data = min(s.PointerToRawData for s in pe.sections if s.PointerToRawData > 0)
    if new_header_offset + 40 > first_section_data:
        log.error("No space for new section header (need %d, first section at %d)",
                  new_header_offset + 40, first_section_data)
        pe.close()
        return pe_data

    output[new_header_offset : new_header_offset + 40] = section_header

    # Pad file to new_file_offset if needed
    if len(output) < new_file_offset:
        output.extend(b'\x00' * (new_file_offset - len(output)))

    # Append section data
    if len(output) < new_file_offset + raw_size:
        output.extend(b'\x00' * (new_file_offset + raw_size - len(output)))
    output[new_file_offset : new_file_offset + raw_size] = section_data

    # Update SizeOfImage
    new_size_of_image = _align(new_section_rva + virtual_size, section_alignment)
    size_of_image_offset = pe.OPTIONAL_HEADER.get_file_offset() + 56  # SizeOfImage offset
    struct.pack_into("<I", output, size_of_image_offset, new_size_of_image)

    # Update Import data directory to point to new section
    import_dir_index = 1  # IMAGE_DIRECTORY_ENTRY_IMPORT
    data_dir_offset = pe.OPTIONAL_HEADER.get_file_offset() + 96 + import_dir_index * 8
    struct.pack_into("<II", output, data_dir_offset,
        new_section_rva + iid_offset,  # VirtualAddress
        iid_total_size,                # Size
    )

    # Also update IAT data directory to include the new IAT entries
    iat_dir_index = 12  # IMAGE_DIRECTORY_ENTRY_IAT
    # We need to encompass both original and new IAT
    # For simplicity, point IAT dir at original location but expand size
    # Actually, the IAT directory just needs to cover the new IAT entries
    # for the loader to mark them writable. The original IAT is already covered.
    # Let's add a separate IAT region for the new imports.
    # Actually the IAT directory is informational — the loader uses the
    # FirstThunk from each import descriptor. We can leave IAT dir as-is.

    pe.close()

    log.info("  Added %d synthetic imports from %d DLLs (.synth section at RVA 0x%X, %d bytes)",
             sum(len(f) for f in dll_imports.values()), num_new_dlls,
             new_section_rva, raw_size)

    return output


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)
