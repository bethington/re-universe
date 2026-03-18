"""Relocation sanitization, sorting, and address space management."""

from __future__ import annotations
import logging
import os
import struct
from collections import defaultdict
import pefile
from .config import SAFE_STUB_OFFSET, PD2_DLLS
from .pe_mutate import rebuild_relocs

log = logging.getLogger("transplant_v2")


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
    """Rebase transplanted DLLs whose SizeOfImage overflows their address gap.

    Moves overflowing DLLs to a fresh address range (0x20000000+) with 8 MB
    spacing so they never need runtime relocation.  Three phases:
      1. Survey: identify overflowing DLLs, assign new bases
      2. Apply intra-module relocs (via the DLL's own relocation table)
      3. Fix cross-DLL references in .xpat/.xdat sections — when DLL A's
         transplanted code references DLL B (which was also rebased), update
         those absolute addresses by B's rebase delta.
    """
    _REBASE_START = 0x20000000   # far from D2's 0x6Fxxxxxx range
    _REBASE_SPACING = 0x00800000  # 8 MB between DLLs

    all_bases = sorted(set(mi["base"] for mi in mod_info.values()))

    # ── Phase 1: survey and assign new bases ────────────────────────────
    # rebase_plan: { filename: (old_base, old_soi, new_base, delta) }
    rebase_plan = {}
    next_free = _REBASE_START

    for fname in sorted(os.listdir(work_dir)):
        if not fname.lower().endswith('.dll'):
            continue
        path = os.path.join(work_dir, fname)
        try:
            pe = pefile.PE(path, fast_load=True)
        except pefile.PEFormatError:
            continue

        base = pe.OPTIONAL_HEADER.ImageBase
        soi = pe.OPTIONAL_HEADER.SizeOfImage

        # Only rebase transplanted DLLs that overflow their gap
        has_xpat = any(b'.xpat' in s.Name for s in pe.sections)
        if not has_xpat:
            pe.close()
            continue

        higher = [b for b in all_bases if b > base]
        gap = (higher[0] - base) if higher else 0xFFFFFF
        if soi <= gap:
            pe.close()
            continue

        new_base = (next_free + 0xFFFF) & ~0xFFFF  # align to 64 KB
        delta = new_base - base
        rebase_plan[fname] = (base, soi, new_base, delta)
        next_free = new_base + soi + _REBASE_SPACING
        pe.close()

    if not rebase_plan:
        log.info("  No DLLs need rebasing")
        return

    for fname, (old_base, soi, new_base, delta) in rebase_plan.items():
        log.info(f"  Plan: {fname}: 0x{old_base:08X} -> 0x{new_base:08X} "
                 f"(delta={delta:+X}, SoI=0x{soi:X})")

    # ── Phase 2: apply intra-module relocs and update ImageBase ─────────
    for fname, (old_base, soi, new_base, delta) in rebase_plan.items():
        path = os.path.join(work_dir, fname)
        with open(path, "rb") as f:
            dll_data = bytearray(f.read())

        pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"],
        ])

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
                    # Only relocate values that actually point into THIS DLL's
                    # old address range.  Cross-DLL references (pointing to
                    # other DLLs) must NOT be adjusted by our own delta.
                    if old_base <= old_val < old_base + soi:
                        new_val = (old_val + delta) & 0xFFFFFFFF
                        struct.pack_into("<I", dll_data, file_off, new_val)
                        reloc_count += 1

        # Update ImageBase in the PE header
        ib_offset = pe.OPTIONAL_HEADER.get_file_offset() + 28
        struct.pack_into("<I", dll_data, ib_offset, new_base)

        pe.close()

        with open(path, "wb") as f:
            f.write(dll_data)
        log.info(f"  {fname}: rebased, {reloc_count} intra-module relocs applied")

    # ── Phase 3: fix cross-DLL refs in transplanted sections ────────────
    # For each rebased DLL, scan .xpat and .xdat for absolute addresses
    # pointing into OTHER rebased DLLs' OLD ranges, and apply their deltas.
    for fname in rebase_plan:
        path = os.path.join(work_dir, fname)
        with open(path, "rb") as f:
            dll_data = bytearray(f.read())

        pe = pefile.PE(data=bytes(dll_data), fast_load=True)

        # Find .xpat and .xdat sections
        transplant_sections = []
        for sec in pe.sections:
            sec_name = sec.Name.rstrip(b'\x00').decode(errors='replace')
            if sec_name in ('.xpat', '.xdat'):
                transplant_sections.append((
                    sec_name,
                    sec.PointerToRawData,
                    sec.SizeOfRawData,
                ))

        pe.close()

        if not transplant_sections:
            continue

        own_old_base = rebase_plan[fname][0]
        cross_fix_count = 0

        for sec_name, raw_off, raw_size in transplant_sections:
            end = min(raw_off + raw_size, len(dll_data) - 3)
            for off in range(raw_off, end, 4):
                val = struct.unpack_from("<I", dll_data, off)[0]
                # Check if this value points into any OTHER rebased DLL
                for other_fname, (other_old, other_soi, _, other_delta) in rebase_plan.items():
                    if other_old == own_old_base:
                        continue  # skip self (already handled by relocs)
                    if other_old <= val < other_old + other_soi:
                        new_val = (val + other_delta) & 0xFFFFFFFF
                        struct.pack_into("<I", dll_data, off, new_val)
                        cross_fix_count += 1
                        break

        if cross_fix_count > 0:
            with open(path, "wb") as f:
                f.write(dll_data)
            log.info(f"  {fname}: {cross_fix_count} cross-DLL refs updated")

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

                # Opcode + ModR/M: compute full instruction length and
                # check for [disp32] addressing that may need relocation.
                # We MUST skip the full instruction to avoid landing inside
                # it and misidentifying displacement/immediate bytes as
                # opcodes (e.g. 0x68 inside a MOV interpreted as PUSH).
                if i + 1 < scan_size:
                    b1 = raw_data[i + 1]
                    mod = (b1 >> 6) & 3
                    rm = b1 & 7

                    # Opcodes that use ModR/M byte (no trailing immediate)
                    _MODRM_NO_IMM = frozenset((
                        0x01, 0x03, 0x09, 0x0B, 0x11, 0x13,
                        0x19, 0x1B, 0x21, 0x23, 0x29, 0x2B,
                        0x31, 0x33, 0x39, 0x3B,
                        0x85, 0x87, 0x88, 0x89, 0x8A, 0x8B,
                        0x8D, 0xFF, 0xD9, 0xDD, 0xDB,
                    ))
                    # Opcodes with ModR/M + trailing imm32
                    _MODRM_IMM32 = frozenset((
                        0xC7,  # MOV r/m32, imm32
                        0x81,  # ADD/OR/ADC/SBB/AND/SUB/XOR/CMP r/m32, imm32
                        0x69,  # IMUL r, r/m32, imm32
                    ))
                    # Opcodes with ModR/M + trailing imm8
                    _MODRM_IMM8 = frozenset((
                        0x80, 0x83,  # ALU r/m, imm8
                        0xC0, 0xC1,  # shift r/m, imm8
                        0x6B,        # IMUL r, r/m, imm8
                        0xC6,        # MOV r/m8, imm8
                    ))

                    is_modrm = b0 in _MODRM_NO_IMM
                    is_modrm_imm32 = b0 in _MODRM_IMM32
                    is_modrm_imm8 = b0 in _MODRM_IMM8

                    if is_modrm or is_modrm_imm32 or is_modrm_imm8:
                        # Compute ModR/M instruction length:
                        # opcode(1) + modrm(1) + SIB?(0-1) + disp(0,1,4) + imm(0,1,4)
                        inst_len = 2  # opcode + modrm
                        has_sib = (mod != 3 and rm == 4)
                        if has_sib:
                            inst_len += 1
                        # Displacement size
                        if mod == 0 and rm == 5:
                            inst_len += 4   # [disp32]
                        elif mod == 0 and has_sib:
                            sib_byte = raw_data[i + 2] if i + 2 < scan_size else 0
                            sib_base = sib_byte & 7
                            if sib_base == 5:
                                inst_len += 4  # SIB base=5 + mod=0 → disp32
                        elif mod == 1:
                            inst_len += 1   # disp8
                        elif mod == 2:
                            inst_len += 4   # disp32

                        # Trailing immediate
                        if is_modrm_imm32:
                            inst_len += 4
                        elif is_modrm_imm8:
                            inst_len += 1

                        # Only add reloc for [disp32] addressing (mod=0, rm=5)
                        if mod == 0 and rm == 5 and is_modrm and i + 5 < scan_size:
                            val = struct.unpack_from('<I', raw_data, i + 2)[0]
                            rva = sec_va + i + 2
                            if base <= val < base + soi and rva not in existing:
                                missing_rvas.append(rva)
                                existing.add(rva)

                        i += inst_len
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
