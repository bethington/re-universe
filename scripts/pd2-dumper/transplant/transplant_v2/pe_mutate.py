"""PE structure mutations — import injection and relocation management."""
from __future__ import annotations

import logging
import struct
from collections import defaultdict

import pefile

from transplant import _align, append_section

log = logging.getLogger("transplant_v2")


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
