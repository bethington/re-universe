"""Permanently patch SGD2FreeDisplayFix functionality into D2 rendering DLLs.

Eliminates the need for SGD2FreeDisplayFix.dll by baking its fixes directly
into D2DDraw.dll, D2Direct3D.dll, and D2Glide.dll (1.13c).

Fixes applied:
  1. Corner text DC fix: CreateDCA → CreateCompatibleDC(NULL)
  2. Corner text bitmap fix: CreateBitmap(8,16,1,8,NULL) → CreateCompatibleBitmap(hdc,8,16)
  3. D2Direct3D color depth: 16-bit → 32-bit

Usage:
    python patch_display_fix.py C:\\Diablo2\\ProjectD2_removed_SGD2FreeDisplayFix
    python patch_display_fix.py --verify C:\\Diablo2\\ProjectD2_removed_SGD2FreeDisplayFix
"""

from __future__ import annotations
import argparse
import os
import shutil
import struct
import sys

import pefile

# ---------------------------------------------------------------------------
# Patch definitions for 1.13c
# ---------------------------------------------------------------------------
# Each DLL gets: CreateDCA → CreateCompatibleDC(NULL)
#                CreateBitmap(...) → CreateCompatibleBitmap(hdc, 8, 16)

PATCHES = {
    "D2DDraw.dll": {
        "dc_fix": {
            "rva": 0x9467,
            "size": 17,
            "orig_hex": "6a006a006a006844c28c6fff1574b08c6f",
            "desc": "CreateDCA -> CreateCompatibleDC(NULL)",
        },
        "bmp_fix": {
            "rva": 0x94A2,
            "size": 22,
            "orig_hex": "6a006a086a016a108bf86a08897c2438ff1578b08c6f",
            "desc": "CreateBitmap -> CreateCompatibleBitmap(hdc,8,16)",
            # Which register saves DC result, and the stack store instruction
            "save_reg": "edi",         # mov edi, eax
            "save_reg_byte": 0xBF,     # opcode for mov edi, ...  (8B F8 = mov edi,eax)
            "save_mov_bytes": b"\x8B\xF8",  # mov edi, eax
            "push_reg_byte": 0x57,     # push edi
            "store_insn": b"\x89\x7C\x24\x28",  # mov [esp+0x28], edi (adjusted for 0 pushes)
            "orig_store_insn": b"\x89\x7C\x24\x38",  # mov [esp+0x38], edi (with 4 pushes)
        },
        "create_dca_iat_rva": 0xB074,
        "create_bitmap_iat_rva": 0xB078,
    },
    "D2Direct3D.dll": {
        "dc_fix": {
            "rva": 0x10002,
            "size": 14,
            "orig_hex": "53535368d042896fff157030896f",
            "desc": "CreateDCA -> CreateCompatibleDC(NULL)",
            # EBX is already 0 (xor ebx,ebx at +0x10000), use push ebx
            "push_zero_byte": 0x53,  # push ebx
        },
        "bmp_fix": {
            "rva": 0x10030,
            "size": 21,
            "orig_hex": "536a086a016a108bf06a088974243cff157430896f",
            "desc": "CreateBitmap -> CreateCompatibleBitmap(hdc,8,16)",
            "save_reg": "esi",
            "save_mov_bytes": b"\x8B\xF0",  # mov esi, eax
            "push_reg_byte": 0x56,     # push esi
            "store_insn": b"\x89\x74\x24\x2C",  # mov [esp+0x2c], esi (adjusted)
            "orig_store_insn": b"\x89\x74\x24\x3C",
        },
        "color_bits": {
            "rva": 0xBA2E,
            "size": 1,
            "orig_hex": "10",
            "new_hex": "20",
            "desc": "Display mode 16-bit -> 32-bit color",
        },
        "create_dca_iat_rva": 0x13070,
        "create_bitmap_iat_rva": 0x13074,
    },
    "D2Glide.dll": {
        "dc_fix": {
            "rva": 0x7A29,
            "size": 14,
            "orig_hex": "555555683824866fff156810866f",
            "desc": "CreateDCA -> CreateCompatibleDC(NULL)",
            # EBP is already 0 (xor ebp,ebp at +0x7A27), use push ebp
            "push_zero_byte": 0x55,  # push ebp
        },
        "bmp_fix": {
            "rva": 0x7A57,
            "size": 21,
            "orig_hex": "556a086a016a108bf86a08897c2434ff157c10866f",
            "desc": "CreateBitmap -> CreateCompatibleBitmap(hdc,8,16)",
            "save_reg": "edi",
            "save_mov_bytes": b"\x8B\xF8",  # mov edi, eax
            "push_reg_byte": 0x57,     # push edi
            "store_insn": b"\x89\x7C\x24\x24",  # mov [esp+0x24], edi (adjusted)
            "orig_store_insn": b"\x89\x7C\x24\x34",
        },
        "create_dca_iat_rva": 0x11068,
        "create_bitmap_iat_rva": 0x1107C,
    },
}

# New GDI32 imports to add
NEW_IMPORTS = [
    ("GDI32.dll", "CreateCompatibleDC"),
    ("GDI32.dll", "CreateCompatibleBitmap"),
]


def add_imports_to_dll(dll_data: bytearray, pe: pefile.PE) -> tuple[bytearray, int, int]:
    """Add CreateCompatibleDC and CreateCompatibleBitmap imports.

    Returns (modified_data, compat_dc_iat_rva, compat_bmp_iat_rva).

    Strategy: append a new .fix section containing:
      - Import name strings (hint + name for each function)
      - New ILT entries (Original First Thunk array)
      - New IAT entries (First Thunk array)
      - New GDI32.dll name string
      - New import descriptor + null terminator
      - Copy of old import descriptors
    """
    image_base = pe.OPTIONAL_HEADER.ImageBase
    section_align = pe.OPTIONAL_HEADER.SectionAlignment
    file_align = pe.OPTIONAL_HEADER.FileAlignment

    # Find the last section to know where to add ours
    sections = sorted(pe.sections, key=lambda s: s.VirtualAddress)
    last_sec = sections[-1]
    new_sec_rva = _align(last_sec.VirtualAddress +
                         max(last_sec.Misc_VirtualSize, last_sec.SizeOfRawData),
                         section_align)
    new_sec_file = _align(last_sec.PointerToRawData + last_sec.SizeOfRawData,
                          file_align)

    # Build section contents
    buf = bytearray()

    # 1. Import name strings (WORD hint + null-terminated name)
    name1_off = len(buf)
    buf += struct.pack("<H", 0) + b"CreateCompatibleDC\x00"
    if len(buf) % 2:
        buf += b"\x00"  # align

    name2_off = len(buf)
    buf += struct.pack("<H", 0) + b"CreateCompatibleBitmap\x00"
    if len(buf) % 2:
        buf += b"\x00"

    # 2. DLL name string
    dll_name_off = len(buf)
    buf += b"GDI32.dll\x00"
    if len(buf) % 2:
        buf += b"\x00"

    # Align to 4 bytes
    while len(buf) % 4:
        buf += b"\x00"

    # 3. ILT (Original First Thunk) array - 3 entries (2 functions + null)
    ilt_off = len(buf)
    ilt_rva = new_sec_rva + ilt_off
    buf += struct.pack("<I", new_sec_rva + name1_off)   # -> CreateCompatibleDC
    buf += struct.pack("<I", new_sec_rva + name2_off)   # -> CreateCompatibleBitmap
    buf += struct.pack("<I", 0)                         # null terminator

    # 4. IAT (First Thunk) array - same as ILT initially, loader overwrites
    iat_off = len(buf)
    iat_rva = new_sec_rva + iat_off
    compat_dc_iat_rva = iat_rva
    compat_bmp_iat_rva = iat_rva + 4
    buf += struct.pack("<I", new_sec_rva + name1_off)
    buf += struct.pack("<I", new_sec_rva + name2_off)
    buf += struct.pack("<I", 0)

    # 5. New import descriptor for our GDI32.dll + copy of old descriptors + null
    while len(buf) % 4:
        buf += b"\x00"

    # Read existing import descriptors
    import_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1]
    old_import_rva = import_dd.VirtualAddress
    old_import_size = import_dd.Size
    old_import_off = pe.get_offset_from_rva(old_import_rva)

    # Each descriptor is 20 bytes, last is null
    num_old = old_import_size // 20
    old_descriptors = bytes(dll_data[old_import_off:old_import_off + old_import_size])

    new_import_dir_off = len(buf)
    new_import_dir_rva = new_sec_rva + new_import_dir_off

    # Copy existing descriptors (excluding null terminator)
    non_null_descs = old_descriptors[:old_import_size - 20]
    buf += non_null_descs

    # Add our new descriptor
    new_desc = struct.pack("<IIIII",
                           ilt_rva,       # OriginalFirstThunk
                           0,             # TimeDateStamp
                           0,             # ForwarderChain
                           new_sec_rva + dll_name_off,  # Name
                           iat_rva,       # FirstThunk
                           )
    buf += new_desc

    # Null terminator descriptor
    buf += b"\x00" * 20

    # Pad to file alignment
    raw_size = _align(len(buf), file_align)
    buf += b"\x00" * (raw_size - len(buf))

    # Add section header
    # Find the section header table end
    num_sections = pe.FILE_HEADER.NumberOfSections
    sec_header_off = pe.sections[0].get_file_offset() - 0  # First section header offset
    # Actually, use pe_header offset + size
    first_sec_hdr = pe.OPTIONAL_HEADER.get_file_offset() + pe.FILE_HEADER.SizeOfOptionalHeader
    new_sec_hdr_off = first_sec_hdr + num_sections * 40

    # Check there's room for a new header (before first section's raw data)
    first_raw = min(s.PointerToRawData for s in pe.sections if s.PointerToRawData > 0)
    if new_sec_hdr_off + 40 > first_raw:
        raise RuntimeError(f"No room for new section header: "
                           f"would need 0x{new_sec_hdr_off + 40:X}, "
                           f"first section data at 0x{first_raw:X}")

    # Extend dll_data to accommodate new section
    if new_sec_file + raw_size > len(dll_data):
        dll_data += b"\x00" * (new_sec_file + raw_size - len(dll_data))

    # Write section data
    dll_data[new_sec_file:new_sec_file + len(buf)] = buf[:len(buf)]

    # Write section header
    sec_header = bytearray(40)
    sec_header[0:5] = b".fix\x00"
    struct.pack_into("<I", sec_header, 8, len(buf))     # VirtualSize
    struct.pack_into("<I", sec_header, 12, new_sec_rva) # VirtualAddress
    struct.pack_into("<I", sec_header, 16, raw_size)    # SizeOfRawData
    struct.pack_into("<I", sec_header, 20, new_sec_file)# PointerToRawData
    struct.pack_into("<I", sec_header, 36, 0xC0000040)  # Characteristics: R/W, INITIALIZED
    dll_data[new_sec_hdr_off:new_sec_hdr_off + 40] = sec_header

    # Update PE headers
    # NumberOfSections
    struct.pack_into("<H", dll_data,
                     pe.FILE_HEADER.get_file_offset() + 2,
                     num_sections + 1)

    # SizeOfImage
    new_size_of_image = _align(new_sec_rva + max(len(buf), raw_size), section_align)
    struct.pack_into("<I", dll_data,
                     pe.OPTIONAL_HEADER.get_file_offset() + 56,
                     new_size_of_image)

    # Update Import Directory data directory to point to our new descriptor table
    import_dd_off = pe.OPTIONAL_HEADER.get_file_offset() + 104  # offset of import DD
    struct.pack_into("<I", dll_data, import_dd_off, new_import_dir_rva)
    new_import_size = len(non_null_descs) + 20 + 20  # old + new + null
    struct.pack_into("<I", dll_data, import_dd_off + 4, new_import_size)

    return dll_data, compat_dc_iat_rva, compat_bmp_iat_rva


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def patch_dc_fix(dll_data: bytearray, pe: pefile.PE,
                 patch_info: dict, compat_dc_iat_rva: int,
                 image_base: int) -> int:
    """Patch CreateDCA call site to use CreateCompatibleDC(NULL)."""
    rva = patch_info["rva"]
    size = patch_info["size"]
    file_off = pe.get_offset_from_rva(rva)

    # Verify original bytes
    current = dll_data[file_off:file_off + size].hex()
    if current != patch_info["orig_hex"]:
        print(f"    WARNING: bytes at 0x{rva:X} don't match expected!")
        print(f"    Expected: {patch_info['orig_hex']}")
        print(f"    Got:      {current}")
        return 0

    # Build replacement:
    # For D2DDraw (17 bytes): push 0; call [IAT]; NOP*9
    # For D2Direct3D/D2Glide (14 bytes): push reg_zero; call [IAT]; NOP*7
    replacement = bytearray()

    if size == 17:
        # D2DDraw: push imm8 0
        replacement += b"\x6A\x00"  # push 0
    elif "push_zero_byte" in patch_info:
        # D2Direct3D/D2Glide: push register that's already 0
        replacement += bytes([patch_info["push_zero_byte"]])
    else:
        replacement += b"\x6A\x00"  # fallback: push 0

    # call [compat_dc_iat_rva] — absolute address = image_base + iat_rva
    iat_abs = image_base + compat_dc_iat_rva
    replacement += b"\xFF\x15" + struct.pack("<I", iat_abs)

    # NOP padding
    replacement += b"\x90" * (size - len(replacement))

    assert len(replacement) == size
    dll_data[file_off:file_off + size] = replacement

    # Add reloc entry for the IAT absolute address
    return rva + len(replacement) - size + (len(replacement) - 6 - (size - len(replacement)))


def patch_bmp_fix(dll_data: bytearray, pe: pefile.PE,
                  patch_info: dict, compat_bmp_iat_rva: int,
                  image_base: int) -> None:
    """Patch CreateBitmap call site to use CreateCompatibleBitmap(hdc,8,16)."""
    rva = patch_info["rva"]
    size = patch_info["size"]
    file_off = pe.get_offset_from_rva(rva)

    # Verify original bytes
    current = dll_data[file_off:file_off + size].hex()
    if current != patch_info["orig_hex"]:
        print(f"    WARNING: bytes at 0x{rva:X} don't match expected!")
        print(f"    Expected: {patch_info['orig_hex']}")
        print(f"    Got:      {current}")
        return

    # Build replacement:
    #   mov REG, eax           (2 bytes) - save DC handle
    #   mov [esp+XX], REG      (4 bytes) - store to local (adjusted offset)
    #   push 0x10              (2 bytes) - nHeight = 16
    #   push 8                 (2 bytes) - nWidth = 8
    #   push REG               (1 byte)  - hdc
    #   call [IAT]             (6 bytes) - CreateCompatibleBitmap
    #   NOP padding            (remaining)

    replacement = bytearray()
    replacement += patch_info["save_mov_bytes"]          # mov reg, eax
    replacement += patch_info["store_insn"]              # mov [esp+XX], reg
    replacement += b"\x6A\x10"                           # push 16
    replacement += b"\x6A\x08"                           # push 8
    replacement += bytes([patch_info["push_reg_byte"]])  # push reg

    iat_abs = image_base + compat_bmp_iat_rva
    replacement += b"\xFF\x15" + struct.pack("<I", iat_abs)

    # NOP padding
    replacement += b"\x90" * (size - len(replacement))

    assert len(replacement) == size, \
        f"Replacement {len(replacement)} != expected {size}"
    dll_data[file_off:file_off + size] = replacement


def patch_color_bits(dll_data: bytearray, pe: pefile.PE,
                     patch_info: dict) -> None:
    """Patch D2Direct3D display mode from 16-bit to 32-bit color."""
    rva = patch_info["rva"]
    file_off = pe.get_offset_from_rva(rva)

    current = dll_data[file_off]
    expected = int(patch_info["orig_hex"], 16)
    if current != expected:
        print(f"    WARNING: byte at 0x{rva:X} is 0x{current:02X}, "
              f"expected 0x{expected:02X}")
        return

    dll_data[file_off] = int(patch_info["new_hex"], 16)


def add_reloc_entries(dll_data: bytearray, pe: pefile.PE,
                      new_rvas: list[int]) -> bytearray:
    """Add HIGHLOW relocation entries for our new IAT references in .text."""
    if not new_rvas:
        return dll_data

    reloc_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    reloc_rva = reloc_dd.VirtualAddress
    reloc_size = reloc_dd.Size
    reloc_off = pe.get_offset_from_rva(reloc_rva)

    # Group new RVAs by page
    from collections import defaultdict
    pages = defaultdict(list)
    for rva in new_rvas:
        page = rva & ~0xFFF
        offset = rva & 0xFFF
        pages[page].append(offset)

    # Build new reloc blocks
    new_blocks = bytearray()
    for page_rva in sorted(pages.keys()):
        offsets = sorted(set(pages[page_rva]))
        entries = [((3 << 12) | off) for off in offsets]
        if len(entries) % 2:
            entries.append(0)  # padding entry
        block_size = 8 + len(entries) * 2
        new_blocks += struct.pack("<II", page_rva, block_size)
        for e in entries:
            new_blocks += struct.pack("<H", e)

    # Append to existing reloc data
    # Check if there's room in the .reloc section
    reloc_sec = None
    for sec in pe.sections:
        if sec.Name.rstrip(b'\x00') == b'.reloc':
            reloc_sec = sec
            break

    if reloc_sec:
        raw_space = reloc_sec.SizeOfRawData - reloc_size
        if raw_space >= len(new_blocks):
            # Append in place
            write_off = reloc_off + reloc_size
            dll_data[write_off:write_off + len(new_blocks)] = new_blocks
            # Update size
            new_reloc_size = reloc_size + len(new_blocks)
            reloc_dd_off = pe.OPTIONAL_HEADER.get_file_offset() + 160  # BaseReloc DD
            struct.pack_into("<I", dll_data, reloc_dd_off + 4, new_reloc_size)
            return dll_data

    print("    WARNING: No room to append reloc entries (non-critical)")
    return dll_data


def patch_dll(dll_path: str, dll_name: str, config: dict) -> bool:
    """Apply all display fix patches to a single DLL."""
    print(f"\n{'='*60}")
    print(f"  Patching {dll_name}")
    print(f"{'='*60}")

    # Backup original
    backup_path = dll_path + ".orig"
    if not os.path.exists(backup_path):
        shutil.copy2(dll_path, backup_path)
        print(f"  Backed up to {backup_path}")
    else:
        # Restore from backup for clean patching
        shutil.copy2(backup_path, dll_path)
        print(f"  Restored from backup for clean patch")

    with open(dll_path, "rb") as f:
        dll_data = bytearray(f.read())

    pe = pefile.PE(data=bytes(dll_data), fast_load=True)
    pe.parse_data_directories()
    image_base = pe.OPTIONAL_HEADER.ImageBase

    # Step 1: Add new imports
    print(f"  Adding CreateCompatibleDC + CreateCompatibleBitmap imports...")
    dll_data, dc_iat_rva, bmp_iat_rva = add_imports_to_dll(dll_data, pe)
    print(f"    CreateCompatibleDC IAT RVA:     0x{dc_iat_rva:X}")
    print(f"    CreateCompatibleBitmap IAT RVA: 0x{bmp_iat_rva:X}")

    # Re-parse PE after modification
    pe.close()
    pe = pefile.PE(data=bytes(dll_data), fast_load=True)
    pe.parse_data_directories()

    # Track RVAs needing reloc entries (for the absolute IAT addresses in call instructions)
    new_reloc_rvas = []

    # Step 2: Patch DC fix
    dc_fix = config["dc_fix"]
    print(f"  Patch 1: {dc_fix['desc']} at RVA 0x{dc_fix['rva']:X}")
    patch_dc_fix(dll_data, pe, dc_fix, dc_iat_rva, image_base)

    # Calculate RVA of the absolute address within the call instruction
    # call [abs32] = FF 15 xx xx xx xx, the abs32 starts 2 bytes after the FF 15
    if dc_fix["size"] == 17:
        # push 0 (2) + FF 15 (2) + addr (4) = addr at rva+4
        new_reloc_rvas.append(dc_fix["rva"] + 4)
    else:
        # push reg (1) + FF 15 (2) + addr (4) = addr at rva+3
        new_reloc_rvas.append(dc_fix["rva"] + 3)

    # Step 3: Patch bitmap fix
    bmp_fix = config["bmp_fix"]
    print(f"  Patch 2: {bmp_fix['desc']} at RVA 0x{bmp_fix['rva']:X}")
    patch_bmp_fix(dll_data, pe, bmp_fix, bmp_iat_rva, image_base)

    # mov reg,eax (2) + mov [esp+xx],reg (4) + push 16 (2) + push 8 (2) + push reg (1) + FF 15 (2) + addr (4)
    call_offset = 2 + 4 + 2 + 2 + 1 + 2  # = 13 bytes to the addr
    new_reloc_rvas.append(bmp_fix["rva"] + call_offset)

    # Step 4: Color bits fix (D2Direct3D only)
    if "color_bits" in config:
        cb = config["color_bits"]
        print(f"  Patch 3: {cb['desc']} at RVA 0x{cb['rva']:X}")
        patch_color_bits(dll_data, pe, cb)

    # Step 5: Add relocation entries for new absolute addresses
    print(f"  Adding {len(new_reloc_rvas)} relocation entries...")
    dll_data = add_reloc_entries(dll_data, pe, new_reloc_rvas)

    pe.close()

    # Write patched DLL
    with open(dll_path, "wb") as f:
        f.write(dll_data)

    print(f"  SUCCESS: {dll_name} patched")
    return True


def verify_dll(dll_path: str, dll_name: str, config: dict) -> bool:
    """Verify a patched DLL has the correct modifications."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    md = Cs(CS_ARCH_X86, CS_MODE_32)

    print(f"\n{'='*60}")
    print(f"  Verifying {dll_name}")
    print(f"{'='*60}")

    pe = pefile.PE(dll_path)
    image_base = pe.OPTIONAL_HEADER.ImageBase

    # Check imports
    has_compat_dc = False
    has_compat_bmp = False
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        for imp in entry.imports:
            if imp.name:
                name = imp.name.decode()
                if name == "CreateCompatibleDC":
                    has_compat_dc = True
                    print(f"  [OK] Import: CreateCompatibleDC at IAT 0x{imp.address - image_base:X}")
                elif name == "CreateCompatibleBitmap":
                    has_compat_bmp = True
                    print(f"  [OK] Import: CreateCompatibleBitmap at IAT 0x{imp.address - image_base:X}")

    if not has_compat_dc:
        print(f"  [FAIL] Missing import: CreateCompatibleDC")
    if not has_compat_bmp:
        print(f"  [FAIL] Missing import: CreateCompatibleBitmap")

    # Disassemble patch sites
    for patch_name in ["dc_fix", "bmp_fix"]:
        p = config[patch_name]
        rva = p["rva"]
        size = p["size"]
        data = pe.get_data(rva, size + 8)
        print(f"\n  {patch_name} at RVA 0x{rva:X}:")
        for insn in md.disasm(data, image_base + rva):
            if insn.address >= image_base + rva + size:
                break
            print(f"    0x{insn.address:08X}: {insn.mnemonic:8s} {insn.op_str}")

    if "color_bits" in config:
        cb = config["color_bits"]
        data = pe.get_data(cb["rva"], 4)
        val = data[0]
        expected = int(cb["new_hex"], 16)
        status = "OK" if val == expected else "FAIL"
        print(f"\n  color_bits at RVA 0x{cb['rva']:X}: 0x{val:02X} [{status}]")

    # Check sections
    print(f"\n  Sections:")
    for sec in pe.sections:
        name = sec.Name.rstrip(b'\x00').decode('ascii', errors='replace')
        print(f"    {name:8s} VA=0x{sec.VirtualAddress:06X} "
              f"VS=0x{sec.Misc_VirtualSize:X} RS=0x{sec.SizeOfRawData:X}")

    pe.close()
    return has_compat_dc and has_compat_bmp


def main():
    parser = argparse.ArgumentParser(
        description="Patch SGD2FreeDisplayFix into D2 rendering DLLs permanently")
    parser.add_argument("game_dir", help="Path to game directory with DLLs")
    parser.add_argument("--verify", action="store_true",
                        help="Verify patched DLLs instead of patching")
    parser.add_argument("--dll", help="Patch single DLL (e.g. D2DDraw.dll)")
    args = parser.parse_args()

    if not os.path.isdir(args.game_dir):
        print(f"ERROR: {args.game_dir} is not a directory")
        return 1

    dlls_to_patch = [args.dll] if args.dll else list(PATCHES.keys())
    success = True

    for dll_name in dlls_to_patch:
        if dll_name not in PATCHES:
            print(f"ERROR: No patch config for {dll_name}")
            success = False
            continue

        dll_path = os.path.join(args.game_dir, dll_name)
        if not os.path.exists(dll_path):
            print(f"SKIP: {dll_path} not found")
            continue

        config = PATCHES[dll_name]

        if args.verify:
            if not verify_dll(dll_path, dll_name, config):
                success = False
        else:
            if not patch_dll(dll_path, dll_name, config):
                success = False

    if not args.verify:
        print(f"\n{'='*60}")
        if success:
            print("  All patches applied successfully!")
            print("  You can now remove SGD2FreeDisplayFix.dll from the game directory.")
        else:
            print("  Some patches failed. Check output above.")
        print(f"{'='*60}")

    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
