"""Permanently patch Diablo II 1.13c DLLs for a fixed 1068x600 widescreen mode.

This is a 1.13c-only permanent binary patcher. It combines two behaviors into
one deterministic patch pass:

1. Bake the SGD2FreeDisplayFix renderer fixes directly into D2DDraw,
   D2Direct3D, and D2Glide.
2. Rebuild the Diablo II 1.13c display pipeline around one fixed target
   resolution of 1068x600, including D2Client screen state, D2gfx display
   reporting, renderer surface widths, and centered menu/background helpers.

The patcher is intentionally strict. It expects pristine 1.13c binaries and
fails fast on byte mismatches instead of trying to patch unknown variants.

Usage:
    python patch_resolution.py C:\\Diablo2\\Game
    python patch_resolution.py --verify C:\\Diablo2\\Game
    python patch_resolution.py --dll D2Client.dll C:\\Diablo2\\Game
"""

from __future__ import annotations

import argparse
import os
import shutil
import struct
import sys
from dataclasses import dataclass

import pefile

BACKUP_SUFFIX = ".1068.orig"
TARGET_W = 1068
TARGET_H = 600
OLD_MODE0 = (640, 480)
OLD_MODE2 = (800, 600)
SHIFT_X = (TARGET_W - 640) // 2
SHIFT_Y = -60

NEW_IMPORTS = [
    ("GDI32.dll", "CreateCompatibleDC"),
    ("GDI32.dll", "CreateCompatibleBitmap"),
]


@dataclass(frozen=True)
class BytePatch:
    rva: int
    size: int
    orig_hex: str
    new_hex: str
    desc: str


DISPLAY_FIX_PATCHES = {
    "d2ddraw.dll": {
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
            "save_mov_bytes": b"\x8b\xf8",
            "push_reg_byte": 0x57,
            "store_insn": b"\x89\x7c\x24\x28",
        },
        "color_bits": None,
    },
    "d2direct3d.dll": {
        "dc_fix": {
            "rva": 0x10002,
            "size": 14,
            "orig_hex": "53535368d042896fff157030896f",
            "desc": "CreateDCA -> CreateCompatibleDC(NULL)",
            "push_zero_byte": 0x53,
        },
        "bmp_fix": {
            "rva": 0x10030,
            "size": 21,
            "orig_hex": "536a086a016a108bf06a088974243cff157430896f",
            "desc": "CreateBitmap -> CreateCompatibleBitmap(hdc,8,16)",
            "save_mov_bytes": b"\x8b\xf0",
            "push_reg_byte": 0x56,
            "store_insn": b"\x89\x74\x24\x2c",
        },
        "color_bits": BytePatch(
            0xBA2E, 1, "10", "20", "Display mode 16-bit -> 32-bit color"
        ),
    },
    "d2glide.dll": {
        "dc_fix": {
            "rva": 0x7A29,
            "size": 14,
            "orig_hex": "555555683824866fff156810866f",
            "desc": "CreateDCA -> CreateCompatibleDC(NULL)",
            "push_zero_byte": 0x55,
        },
        "bmp_fix": {
            "rva": 0x7A57,
            "size": 21,
            "orig_hex": "556a086a016a108bf86a08897c2434ff157c10866f",
            "desc": "CreateBitmap -> CreateCompatibleBitmap(hdc,8,16)",
            "save_mov_bytes": b"\x8b\xf8",
            "push_reg_byte": 0x57,
            "store_insn": b"\x89\x7c\x24\x24",
        },
        "color_bits": None,
    },
}

D2CLIENT_PATCHES = [
    BytePatch(
        0x10E09, 5, "b820030000", "b82c040000", "Resolution mode 2 width: 800 -> 1068"
    ),
    BytePatch(
        0x10E29, 5, "b880020000", "b82c040000", "Resolution mode 0 width: 640 -> 1068"
    ),
    BytePatch(
        0x10E39, 4, "e0010000", "58020000", "Resolution mode 0 height: 480 -> 600"
    ),
    BytePatch(
        0x10E43, 4, "00000000", "01000000", "Resolution mode 0 ArrangeMode: 0 -> 1"
    ),
    BytePatch(
        0x10DF5,
        8,
        "3bf00f8489000000",
        "9090909090909090",
        "Force mode setup: NOP early-exit check",
    ),
    BytePatch(0x10E02, 2, "7425", "7405", "Force mode 0 path into 600-height setup"),
    BytePatch(0x45219, 5, "b880020000", "b82c040000", "Fallback width: 640 -> 1068"),
    BytePatch(0x4522A, 4, "e0010000", "58020000", "Fallback height: 480 -> 600"),
    BytePatch(
        0x4523F, 4, "b8010000", "30020000", "Fallback secondary height: 440 -> 560"
    ),
    BytePatch(
        0x45332, 5, "b820030000", "b82c040000", "Fallback mode 2 width: 800 -> 1068"
    ),
    BytePatch(
        0xDBC48, 4, "80020000", "2c040000", ".data default ScreenSizeX: 640 -> 1068"
    ),
    BytePatch(
        0xDBC4C, 4, "e0010000", "58020000", ".data default ScreenSizeY: 480 -> 600"
    ),
]

D2GFX_PATCHES = [
    BytePatch(
        0x7FEA, 4, "80020000", "2c040000", "GetDisplaySize mode 0 width: 640 -> 1068"
    ),
    BytePatch(
        0x7FF0, 4, "e0010000", "58020000", "GetDisplaySize mode 0 height: 480 -> 600"
    ),
    BytePatch(
        0x8001, 4, "20030000", "2c040000", "GetDisplaySize mode 2 width: 800 -> 1068"
    ),
    BytePatch(
        0x8142, 4, "20030000", "2c040000", "EnumDisplayModes width cap 1: 800 -> 1068"
    ),
    BytePatch(
        0x83F1, 4, "20030000", "2c040000", "EnumDisplayModes width cap 2: 800 -> 1068"
    ),
    BytePatch(0x8748, 4, "20030000", "2c040000", "Screen width check: 800 -> 1068"),
    BytePatch(0x8751, 4, "20030000", "2c040000", "Minimum width fallback: 800 -> 1068"),
    BytePatch(0x876C, 4, "20030000", "2c040000", "Screen width gate: 800 -> 1068"),
]

RENDERER_PATCHES = {
    "d2ddraw.dll": [
        BytePatch(
            0x69FF, 4, "80020000", "2c040000", "Width variable default: 640 -> 1068"
        ),
        BytePatch(
            0x6A0B, 4, "20030000", "2c040000", "Width variable mode 2: 800 -> 1068"
        ),
        BytePatch(
            0x84CC, 4, "80020000", "2c040000", "Surface setup mode 0: 640 -> 1068"
        ),
        BytePatch(
            0x85C7, 4, "80020000", "2c040000", "Resolution init mode 0: 640 -> 1068"
        ),
        BytePatch(
            0x85D8, 4, "20030000", "2c040000", "Resolution init mode 2: 800 -> 1068"
        ),
        BytePatch(
            0x9345, 4, "80020000", "2c040000", "Width validation cap: 640 -> 1068"
        ),
        BytePatch(
            0xEB70,
            4,
            "80020000",
            "2c040000",
            "BitBlock table mode 0 width: 640 -> 1068",
        ),
        BytePatch(
            0xEB74,
            4,
            "20030000",
            "2c040000",
            "BitBlock table mode 1 width: 800 -> 1068",
        ),
        BytePatch(
            0xEB78,
            4,
            "20030000",
            "2c040000",
            "BitBlock table mode 2 width: 800 -> 1068",
        ),
    ],
    "d2direct3d.dll": [
        BytePatch(
            0xAEF9, 4, "80020000", "2c040000", "Surface width mode 0 (1): 640 -> 1068"
        ),
        BytePatch(
            0xAF31, 4, "80020000", "2c040000", "CreateSurface width: 640 -> 1068"
        ),
        BytePatch(
            0xB9AC, 4, "80020000", "2c040000", "Surface width mode 0 (2): 640 -> 1068"
        ),
        BytePatch(
            0xB9C2, 4, "20030000", "2c040000", "Surface width mode 2: 800 -> 1068"
        ),
        BytePatch(
            0xFD59, 4, "80020000", "2c040000", "Width validation cap: 640 -> 1068"
        ),
        BytePatch(
            0x17E68,
            4,
            "80020000",
            "2c040000",
            "BitBlock table mode 0 width: 640 -> 1068",
        ),
        BytePatch(
            0x17E6C,
            4,
            "20030000",
            "2c040000",
            "BitBlock table mode 1 width: 800 -> 1068",
        ),
        BytePatch(
            0x17E70,
            4,
            "20030000",
            "2c040000",
            "BitBlock table mode 2 width: 800 -> 1068",
        ),
    ],
    "d2glide.dll": [
        BytePatch(
            0xDCDB, 4, "80020000", "2c040000", "Surface width mode 0: 640 -> 1068"
        ),
        BytePatch(0xDAFB, 4, "20030000", "2c040000", "Width comparison: 800 -> 1068"),
        BytePatch(
            0xDCFC, 4, "20030000", "2c040000", "Surface width mode 2: 800 -> 1068"
        ),
        BytePatch(
            0x7919, 4, "80020000", "2c040000", "Width validation cap: 640 -> 1068"
        ),
    ],
    "d2gdi.dll": [
        BytePatch(
            0x62B7, 4, "20030000", "2c040000", "Setter1 default width: 800 -> 1068"
        ),
        BytePatch(
            0x62CD, 4, "80020000", "2c040000", "Setter1 mode 0 width: 640 -> 1068"
        ),
        BytePatch(
            0x6D3E, 4, "20030000", "2c040000", "BitBlock default width: 800 -> 1068"
        ),
        BytePatch(
            0x6D56, 4, "80020000", "2c040000", "BitBlock mode 0 width: 640 -> 1068"
        ),
        BytePatch(
            0x7057, 4, "20030000", "2c040000", "CelDisplay default width: 800 -> 1068"
        ),
        BytePatch(
            0x7071, 4, "80020000", "2c040000", "CelDisplay mode 0 width: 640 -> 1068"
        ),
        BytePatch(
            0x7153, 4, "20030000", "2c040000", "Setter3 default width: 800 -> 1068"
        ),
        BytePatch(
            0x7174, 4, "80020000", "2c040000", "Setter3 mode 0 width: 640 -> 1068"
        ),
        BytePatch(0xBB60, 4, "80020000", "2c040000", "Table mode 0 width: 640 -> 1068"),
        BytePatch(0xBB64, 4, "20030000", "2c040000", "Table mode 1 width: 800 -> 1068"),
    ],
}

SCREEN_SHIFT_BAILOUT = BytePatch(
    0xC39EB,
    6,
    "0f85c4030000",
    "909090909090",
    "Screen shift bail-out: force function to run",
)
SCREEN_SHIFT_BODY = BytePatch(
    0xC39F6,
    39,
    "83f8027516c705a0b9bc6f50000000c705a4b9bc6fc4ffffffeb0c891da0b9bc6f891da4b9bc6f",
    "891da4b9bc6f83f8029090b8d6000000a3a0b9bc6f6ac458a3a4b9bc6feb088d436ca3a0b9bc6f",
    "Screen shift: force centered 1068x600 offsets",
)
SCREEN_SHIFT_RELOC_PAGE = 0xC3000
SCREEN_SHIFT_RELOC_CHANGES = [(0x9FD, 0x9F8), (0xA13, 0xA0F)]

CLICK_THROUGH_PATCHES = [
    BytePatch(
        0xBCB30,
        10,
        "e87905f5ff83f802754e",
        "90909090909090909090",
        "Disable left-side screen click-through",
    ),
    BytePatch(
        0x8F880,
        10,
        "e829d8f7ff83f802757e",
        "90909090909090909090",
        "Disable right-side screen click-through",
    ),
]

D2CLIENT_RIGHT_BG_RVA = 0x270F1
D2CLIENT_LEFT_BG_RVA = 0x271ED
D2CLIENT_RIGHT_BG_ENTRY_ORIG = "5733c0506a"
D2CLIENT_LEFT_BG_ENTRY_ORIG = "576a056aff"
D2CLIENT_DRAW_PANEL_FUNC_RVA = 0xD096
MENU_BG_SECTION_NAME = b".bgfix\x00\x00"
MENU_BG_LEFT_X0 = 0x86
MENU_BG_LEFT_X1 = 0x186
MENU_BG_RIGHT_X0 = 0x216
MENU_BG_RIGHT_X1 = 0x2A6
MENU_BG_RIGHT_X2 = 0x34F

TARGET_DLLS = [
    "D2Client.dll",
    "D2gfx.dll",
    "D2DDraw.dll",
    "D2Direct3D.dll",
    "D2Glide.dll",
    "D2Gdi.dll",
]


class PatchError(RuntimeError):
    pass


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def _resolve_dll_path(game_dir: str, dll_name: str) -> str | None:
    direct = os.path.join(game_dir, dll_name)
    if os.path.exists(direct):
        return direct
    for entry in os.listdir(game_dir):
        if entry.lower() == dll_name.lower():
            return os.path.join(game_dir, entry)
    return None


def restore_pristine_copy(dll_path: str) -> None:
    backup_path = dll_path + BACKUP_SUFFIX
    if not os.path.exists(backup_path):
        shutil.copy2(dll_path, backup_path)
        print(f"  Backed up pristine baseline to {backup_path}")
    else:
        shutil.copy2(backup_path, dll_path)
        print(f"  Restored pristine baseline from {backup_path}")


def load_dll_data(dll_path: str) -> tuple[bytearray, pefile.PE]:
    with open(dll_path, "rb") as handle:
        dll_data = bytearray(handle.read())
    pe = pefile.PE(data=bytes(dll_data), fast_load=True)
    pe.parse_data_directories()
    return dll_data, pe


def write_dll_data(dll_path: str, dll_data: bytearray) -> None:
    with open(dll_path, "wb") as handle:
        handle.write(dll_data)


def expect_bytes(dll_data: bytearray, pe: pefile.PE, patch: BytePatch) -> int:
    file_off = pe.get_offset_from_rva(patch.rva)
    current = dll_data[file_off : file_off + patch.size].hex()
    if current != patch.orig_hex:
        raise PatchError(
            f"{patch.desc}: bytes at 0x{patch.rva:X} do not match\n"
            f"  expected: {patch.orig_hex}\n"
            f"  got:      {current}"
        )
    return file_off


def apply_byte_patch(dll_data: bytearray, pe: pefile.PE, patch: BytePatch) -> None:
    file_off = expect_bytes(dll_data, pe, patch)
    dll_data[file_off : file_off + patch.size] = bytes.fromhex(patch.new_hex)
    print(f"    OK   {patch.desc}")


def verify_byte_patch(pe: pefile.PE, patch: BytePatch) -> bool:
    return pe.get_data(patch.rva, patch.size).hex() == patch.new_hex


def add_imports_to_dll(
    dll_data: bytearray, pe: pefile.PE
) -> tuple[bytearray, int, int]:
    image_base = pe.OPTIONAL_HEADER.ImageBase
    del image_base
    section_align = pe.OPTIONAL_HEADER.SectionAlignment
    file_align = pe.OPTIONAL_HEADER.FileAlignment
    sections = sorted(pe.sections, key=lambda section: section.VirtualAddress)
    last_sec = sections[-1]
    new_sec_rva = _align(
        last_sec.VirtualAddress
        + max(last_sec.Misc_VirtualSize, last_sec.SizeOfRawData),
        section_align,
    )
    new_sec_file = _align(
        last_sec.PointerToRawData + last_sec.SizeOfRawData, file_align
    )

    buf = bytearray()
    name1_off = len(buf)
    buf += struct.pack("<H", 0) + b"CreateCompatibleDC\x00"
    if len(buf) % 2:
        buf += b"\x00"
    name2_off = len(buf)
    buf += struct.pack("<H", 0) + b"CreateCompatibleBitmap\x00"
    if len(buf) % 2:
        buf += b"\x00"
    dll_name_off = len(buf)
    buf += b"GDI32.dll\x00"
    if len(buf) % 2:
        buf += b"\x00"
    while len(buf) % 4:
        buf += b"\x00"

    ilt_off = len(buf)
    ilt_rva = new_sec_rva + ilt_off
    buf += struct.pack("<I", new_sec_rva + name1_off)
    buf += struct.pack("<I", new_sec_rva + name2_off)
    buf += struct.pack("<I", 0)

    iat_off = len(buf)
    iat_rva = new_sec_rva + iat_off
    compat_dc_iat_rva = iat_rva
    compat_bmp_iat_rva = iat_rva + 4
    buf += struct.pack("<I", new_sec_rva + name1_off)
    buf += struct.pack("<I", new_sec_rva + name2_off)
    buf += struct.pack("<I", 0)

    while len(buf) % 4:
        buf += b"\x00"

    import_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1]
    old_import_off = pe.get_offset_from_rva(import_dd.VirtualAddress)
    old_import_size = import_dd.Size
    old_descriptors = bytes(dll_data[old_import_off : old_import_off + old_import_size])
    non_null_descs = old_descriptors[: old_import_size - 20]
    new_import_dir_off = len(buf)
    new_import_dir_rva = new_sec_rva + new_import_dir_off
    buf += non_null_descs
    buf += struct.pack("<IIIII", ilt_rva, 0, 0, new_sec_rva + dll_name_off, iat_rva)
    buf += b"\x00" * 20

    raw_size = _align(len(buf), file_align)
    buf += b"\x00" * (raw_size - len(buf))

    num_sections = pe.FILE_HEADER.NumberOfSections
    first_sec_hdr = (
        pe.OPTIONAL_HEADER.get_file_offset() + pe.FILE_HEADER.SizeOfOptionalHeader
    )
    new_sec_hdr_off = first_sec_hdr + num_sections * 40
    first_raw = min(
        section.PointerToRawData
        for section in pe.sections
        if section.PointerToRawData > 0
    )
    if new_sec_hdr_off + 40 > first_raw:
        raise PatchError(
            f"No room for new section header: need 0x{new_sec_hdr_off + 40:X}, first section data at 0x{first_raw:X}"
        )

    if new_sec_file + raw_size > len(dll_data):
        dll_data += b"\x00" * (new_sec_file + raw_size - len(dll_data))

    dll_data[new_sec_file : new_sec_file + len(buf)] = buf
    sec_header = bytearray(40)
    sec_header[0:5] = b".fix\x00"
    struct.pack_into("<I", sec_header, 8, len(buf))
    struct.pack_into("<I", sec_header, 12, new_sec_rva)
    struct.pack_into("<I", sec_header, 16, raw_size)
    struct.pack_into("<I", sec_header, 20, new_sec_file)
    struct.pack_into("<I", sec_header, 36, 0xC0000040)
    dll_data[new_sec_hdr_off : new_sec_hdr_off + 40] = sec_header

    struct.pack_into(
        "<H", dll_data, pe.FILE_HEADER.get_file_offset() + 2, num_sections + 1
    )
    new_size_of_image = _align(new_sec_rva + raw_size, section_align)
    struct.pack_into(
        "<I", dll_data, pe.OPTIONAL_HEADER.get_file_offset() + 56, new_size_of_image
    )
    import_dd_off = pe.OPTIONAL_HEADER.get_file_offset() + 104
    struct.pack_into("<I", dll_data, import_dd_off, new_import_dir_rva)
    struct.pack_into("<I", dll_data, import_dd_off + 4, len(non_null_descs) + 40)
    return dll_data, compat_dc_iat_rva, compat_bmp_iat_rva


def patch_dc_fix(
    dll_data: bytearray,
    pe: pefile.PE,
    patch_info: dict,
    compat_dc_iat_rva: int,
    image_base: int,
) -> int:
    patch = BytePatch(
        patch_info["rva"],
        patch_info["size"],
        patch_info["orig_hex"],
        "",
        patch_info["desc"],
    )
    file_off = expect_bytes(dll_data, pe, patch)
    replacement = bytearray()
    if patch_info["size"] == 17:
        replacement += b"\x6a\x00"
    else:
        replacement += bytes([patch_info["push_zero_byte"]])
    replacement += b"\xff\x15" + struct.pack("<I", image_base + compat_dc_iat_rva)
    replacement += b"\x90" * (patch_info["size"] - len(replacement))
    dll_data[file_off : file_off + patch_info["size"]] = replacement
    print(f"    OK   {patch_info['desc']}")
    return patch_info["rva"] + (4 if patch_info["size"] == 17 else 3)


def patch_bmp_fix(
    dll_data: bytearray,
    pe: pefile.PE,
    patch_info: dict,
    compat_bmp_iat_rva: int,
    image_base: int,
) -> int:
    patch = BytePatch(
        patch_info["rva"],
        patch_info["size"],
        patch_info["orig_hex"],
        "",
        patch_info["desc"],
    )
    file_off = expect_bytes(dll_data, pe, patch)
    replacement = bytearray()
    replacement += patch_info["save_mov_bytes"]
    replacement += patch_info["store_insn"]
    replacement += b"\x6a\x10"
    replacement += b"\x6a\x08"
    replacement += bytes([patch_info["push_reg_byte"]])
    replacement += b"\xff\x15" + struct.pack("<I", image_base + compat_bmp_iat_rva)
    replacement += b"\x90" * (patch_info["size"] - len(replacement))
    dll_data[file_off : file_off + patch_info["size"]] = replacement
    print(f"    OK   {patch_info['desc']}")
    return patch_info["rva"] + 13


def add_reloc_entries(
    dll_data: bytearray, pe: pefile.PE, new_rvas: list[int]
) -> bytearray:
    if not new_rvas:
        return dll_data

    reloc_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    reloc_off = pe.get_offset_from_rva(reloc_dd.VirtualAddress)
    reloc_size = reloc_dd.Size
    pages: dict[int, list[int]] = {}
    for rva in new_rvas:
        page = rva & ~0xFFF
        pages.setdefault(page, []).append(rva & 0xFFF)

    new_blocks = bytearray()
    for page_rva in sorted(pages):
        entries = [((3 << 12) | off) for off in sorted(set(pages[page_rva]))]
        if len(entries) % 2:
            entries.append(0)
        block_size = 8 + len(entries) * 2
        new_blocks += struct.pack("<II", page_rva, block_size)
        for entry in entries:
            new_blocks += struct.pack("<H", entry)

    reloc_sec = None
    for sec in pe.sections:
        if sec.Name.rstrip(b"\x00") == b".reloc":
            reloc_sec = sec
            break
    if reloc_sec is None:
        raise PatchError("Missing .reloc section")

    raw_space = reloc_sec.SizeOfRawData - reloc_size
    if raw_space < len(new_blocks):
        raise PatchError("Not enough space in .reloc section for new entries")

    write_off = reloc_off + reloc_size
    dll_data[write_off : write_off + len(new_blocks)] = new_blocks
    reloc_dd_off = pe.OPTIONAL_HEADER.get_file_offset() + 160
    struct.pack_into("<I", dll_data, reloc_dd_off + 4, reloc_size + len(new_blocks))
    return dll_data


def apply_display_fix_phase(
    dll_data: bytearray, pe: pefile.PE, dll_name: str
) -> tuple[bytearray, pefile.PE]:
    config = DISPLAY_FIX_PATCHES[dll_name]
    image_base = pe.OPTIONAL_HEADER.ImageBase
    dll_data, dc_iat_rva, bmp_iat_rva = add_imports_to_dll(dll_data, pe)
    pe.close()
    pe = pefile.PE(data=bytes(dll_data), fast_load=True)
    pe.parse_data_directories()
    new_reloc_rvas = [
        patch_dc_fix(dll_data, pe, config["dc_fix"], dc_iat_rva, image_base),
        patch_bmp_fix(dll_data, pe, config["bmp_fix"], bmp_iat_rva, image_base),
    ]
    if config["color_bits"] is not None:
        apply_byte_patch(dll_data, pe, config["color_bits"])
    dll_data = add_reloc_entries(dll_data, pe, new_reloc_rvas)
    pe.close()
    pe = pefile.PE(data=bytes(dll_data), fast_load=True)
    pe.parse_data_directories()
    return dll_data, pe


def fix_screen_shift_reloc_entries(dll_data: bytearray, pe: pefile.PE) -> None:
    reloc_dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
    pos = pe.get_offset_from_rva(reloc_dd.VirtualAddress)
    end = pos + reloc_dd.Size
    while pos < end - 8:
        page_rva = struct.unpack_from("<I", dll_data, pos)[0]
        block_size = struct.unpack_from("<I", dll_data, pos + 4)[0]
        if block_size < 8:
            break
        if page_rva == SCREEN_SHIFT_RELOC_PAGE:
            num_entries = (block_size - 8) // 2
            for index in range(num_entries):
                entry_off = pos + 8 + index * 2
                entry = struct.unpack_from("<H", dll_data, entry_off)[0]
                if entry >> 12 != 3:
                    continue
                offset = entry & 0xFFF
                for old_off, new_off in SCREEN_SHIFT_RELOC_CHANGES:
                    if offset == old_off:
                        struct.pack_into("<H", dll_data, entry_off, (3 << 12) | new_off)
            return
        pos += block_size
    raise PatchError("Could not locate relocation page for screen shift patch")


def apply_screen_shift_phase(dll_data: bytearray, pe: pefile.PE) -> None:
    apply_byte_patch(dll_data, pe, SCREEN_SHIFT_BAILOUT)
    apply_byte_patch(dll_data, pe, SCREEN_SHIFT_BODY)
    fix_screen_shift_reloc_entries(dll_data, pe)
    print(f"    OK   Screen shift values: X={SHIFT_X} Y={SHIFT_Y}")


def get_new_section_placement(pe: pefile.PE) -> tuple[int, int, int, int]:
    section_align = pe.OPTIONAL_HEADER.SectionAlignment
    file_align = pe.OPTIONAL_HEADER.FileAlignment
    sections = sorted(pe.sections, key=lambda section: section.VirtualAddress)
    last_sec = sections[-1]
    new_sec_rva = _align(
        last_sec.VirtualAddress
        + max(last_sec.Misc_VirtualSize, last_sec.SizeOfRawData),
        section_align,
    )
    new_sec_file = _align(
        last_sec.PointerToRawData + last_sec.SizeOfRawData, file_align
    )
    return new_sec_rva, new_sec_file, section_align, file_align


def append_rel_call(code: bytearray, stub_rva: int, target_rva: int) -> None:
    call_rva = stub_rva + len(code)
    rel32 = target_rva - (call_rva + 5)
    code += b"\xe8" + struct.pack("<i", rel32)


def build_centered_right_background_stub(stub_rva: int) -> bytearray:
    code = bytearray()
    code += bytes.fromhex("5733c0506a056affb9120000008d7c2410f3ab6a3f89442454")
    code += b"\x68" + struct.pack("<I", MENU_BG_RIGHT_X0)
    code += bytes.fromhex("8d4424185089542450c744241c05000000")
    append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_FUNC_RVA)
    code += bytes.fromhex("6a006a056aff68fd000000")
    code += b"\x68" + struct.pack("<I", MENU_BG_RIGHT_X1)
    code += bytes.fromhex("8d4c241851c744241c06000000")
    append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_FUNC_RVA)
    code += bytes.fromhex("6a006a056aff68e4010000")
    code += b"\x68" + struct.pack("<I", MENU_BG_RIGHT_X2)
    code += bytes.fromhex("8d54241852c744241c07000000")
    append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_FUNC_RVA)
    code += bytes.fromhex("6a006a056aff6829020000")
    code += b"\x68" + struct.pack("<I", MENU_BG_RIGHT_X1)
    code += bytes.fromhex("8d44241850c744241c08000000")
    append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_FUNC_RVA)
    code += bytes.fromhex("6a006a056aff6829020000")
    code += b"\x68" + struct.pack("<I", MENU_BG_RIGHT_X0)
    code += bytes.fromhex("8d4c241851c744241c09000000")
    append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_FUNC_RVA)
    code += bytes.fromhex("5f83c448c3")
    return code


def build_centered_left_background_stub(stub_rva: int) -> bytearray:
    code = bytearray()
    code += bytes.fromhex("576a056aff68fd00000089442448")
    code += b"\x68" + struct.pack("<I", MENU_BG_LEFT_X0)
    code += bytes.fromhex("8d44241850897c245c897c241c")
    append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_FUNC_RVA)
    code += bytes.fromhex("576a056aff6a3f")
    code += b"\x68" + struct.pack("<I", MENU_BG_LEFT_X1)
    code += bytes.fromhex("8d4c241851c744241c01000000")
    append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_FUNC_RVA)
    code += bytes.fromhex("576a056aff68e4010000")
    code += b"\x68" + struct.pack("<I", MENU_BG_LEFT_X0)
    code += bytes.fromhex("8d54241852c744241c02000000")
    append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_FUNC_RVA)
    code += bytes.fromhex("576a056aff6829020000")
    code += b"\x68" + struct.pack("<I", MENU_BG_LEFT_X0)
    code += bytes.fromhex("8d44241850c744241c03000000")
    append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_FUNC_RVA)
    code += bytes.fromhex("576a056aff6829020000")
    code += b"\x68" + struct.pack("<I", MENU_BG_LEFT_X1)
    code += bytes.fromhex("8d4c241851c744241c04000000")
    append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_FUNC_RVA)
    code += bytes.fromhex("5f83c448c3")
    return code


def add_code_section(
    dll_data: bytearray,
    pe: pefile.PE,
    section_name: bytes,
    code_bytes: bytes,
    section_rva: int,
    section_file: int,
    section_align: int,
    file_align: int,
) -> bytearray:
    raw_size = _align(len(code_bytes), file_align)
    num_sections = pe.FILE_HEADER.NumberOfSections
    first_sec_hdr = (
        pe.OPTIONAL_HEADER.get_file_offset() + pe.FILE_HEADER.SizeOfOptionalHeader
    )
    new_sec_hdr_off = first_sec_hdr + num_sections * 40
    first_raw = min(
        section.PointerToRawData
        for section in pe.sections
        if section.PointerToRawData > 0
    )
    if new_sec_hdr_off + 40 > first_raw:
        raise PatchError(
            f"No room for new section header: need 0x{new_sec_hdr_off + 40:X}, first section data at 0x{first_raw:X}"
        )
    if section_file + raw_size > len(dll_data):
        dll_data += b"\x00" * (section_file + raw_size - len(dll_data))
    dll_data[section_file : section_file + len(code_bytes)] = code_bytes
    sec_header = bytearray(40)
    sec_header[0 : len(section_name)] = section_name
    struct.pack_into("<I", sec_header, 8, len(code_bytes))
    struct.pack_into("<I", sec_header, 12, section_rva)
    struct.pack_into("<I", sec_header, 16, raw_size)
    struct.pack_into("<I", sec_header, 20, section_file)
    struct.pack_into("<I", sec_header, 36, 0x60000020)
    dll_data[new_sec_hdr_off : new_sec_hdr_off + 40] = sec_header
    struct.pack_into(
        "<H", dll_data, pe.FILE_HEADER.get_file_offset() + 2, num_sections + 1
    )
    struct.pack_into(
        "<I",
        dll_data,
        pe.OPTIONAL_HEADER.get_file_offset() + 56,
        _align(section_rva + raw_size, section_align),
    )
    return dll_data


def write_rel_jump(
    dll_data: bytearray, pe: pefile.PE, src_rva: int, dst_rva: int
) -> None:
    src_off = pe.get_offset_from_rva(src_rva)
    rel32 = dst_rva - (src_rva + 5)
    dll_data[src_off : src_off + 5] = b"\xe9" + struct.pack("<i", rel32)


def apply_menu_background_hooks(
    dll_data: bytearray, pe: pefile.PE
) -> tuple[bytearray, pefile.PE]:
    right_patch = BytePatch(
        D2CLIENT_RIGHT_BG_RVA,
        5,
        D2CLIENT_RIGHT_BG_ENTRY_ORIG,
        "",
        "Right menu background helper entry",
    )
    left_patch = BytePatch(
        D2CLIENT_LEFT_BG_RVA,
        5,
        D2CLIENT_LEFT_BG_ENTRY_ORIG,
        "",
        "Left menu background helper entry",
    )
    expect_bytes(dll_data, pe, right_patch)
    expect_bytes(dll_data, pe, left_patch)
    section_rva, section_file, section_align, file_align = get_new_section_placement(pe)
    right_stub = build_centered_right_background_stub(section_rva)
    left_stub_rva = section_rva + len(right_stub)
    left_stub = build_centered_left_background_stub(left_stub_rva)
    dll_data = add_code_section(
        dll_data,
        pe,
        MENU_BG_SECTION_NAME,
        right_stub + left_stub,
        section_rva,
        section_file,
        section_align,
        file_align,
    )
    pe.close()
    pe = pefile.PE(data=bytes(dll_data), fast_load=True)
    pe.parse_data_directories()
    write_rel_jump(dll_data, pe, D2CLIENT_RIGHT_BG_RVA, section_rva)
    write_rel_jump(dll_data, pe, D2CLIENT_LEFT_BG_RVA, left_stub_rva)
    print("    OK   Menu background hooks: centered left/right helpers installed")
    return dll_data, pe


def apply_click_bounds_phase(dll_data: bytearray, pe: pefile.PE) -> None:
    for patch in CLICK_THROUGH_PATCHES:
        apply_byte_patch(dll_data, pe, patch)


def patch_dll(dll_path: str, dll_name: str) -> bool:
    print(f"\n{'=' * 60}")
    print(f"  Patching {dll_name}")
    print(f"{'=' * 60}")
    restore_pristine_copy(dll_path)
    dll_data, pe = load_dll_data(dll_path)
    name_lower = dll_name.lower()

    try:
        if name_lower in DISPLAY_FIX_PATCHES:
            dll_data, pe = apply_display_fix_phase(dll_data, pe, name_lower)

        if name_lower == "d2client.dll":
            for patch in D2CLIENT_PATCHES:
                apply_byte_patch(dll_data, pe, patch)
            apply_screen_shift_phase(dll_data, pe)
            dll_data, pe = apply_menu_background_hooks(dll_data, pe)
            apply_click_bounds_phase(dll_data, pe)
        elif name_lower == "d2gfx.dll":
            for patch in D2GFX_PATCHES:
                apply_byte_patch(dll_data, pe, patch)
        elif name_lower in RENDERER_PATCHES:
            for patch in RENDERER_PATCHES[name_lower]:
                apply_byte_patch(dll_data, pe, patch)
        else:
            raise PatchError(f"No patch configuration for {dll_name}")

        write_dll_data(dll_path, dll_data)
        print(f"  SUCCESS: {dll_name} patched for fixed {TARGET_W}x{TARGET_H}")
        return True
    except PatchError as exc:
        print(f"  FAIL: {exc}")
        return False
    finally:
        pe.close()


def verify_import(pe: pefile.PE, func_name: str) -> bool:
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return False
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        for imp in entry.imports:
            if imp.name and imp.name.decode(errors="ignore") == func_name:
                return True
    return False


def verify_dll(dll_path: str, dll_name: str) -> bool:
    print(f"\n{'=' * 60}")
    print(f"  Verifying {dll_name}")
    print(f"{'=' * 60}")
    pe = pefile.PE(dll_path)
    ok = True
    name_lower = dll_name.lower()

    try:
        if name_lower in DISPLAY_FIX_PATCHES:
            has_dc = verify_import(pe, "CreateCompatibleDC")
            has_bmp = verify_import(pe, "CreateCompatibleBitmap")
            print(f"  [{'OK' if has_dc else 'FAIL'}] Import CreateCompatibleDC")
            print(f"  [{'OK' if has_bmp else 'FAIL'}] Import CreateCompatibleBitmap")
            ok = ok and has_dc and has_bmp
            color_bits = DISPLAY_FIX_PATCHES[name_lower]["color_bits"]
            if color_bits is not None:
                status = verify_byte_patch(pe, color_bits)
                print(
                    f"  [{'OK' if status else 'FAIL'}] {color_bits.desc} (RVA 0x{color_bits.rva:X})"
                )
                ok = ok and status

        if name_lower == "d2client.dll":
            for patch in (
                D2CLIENT_PATCHES
                + [SCREEN_SHIFT_BAILOUT, SCREEN_SHIFT_BODY]
                + CLICK_THROUGH_PATCHES
            ):
                status = verify_byte_patch(pe, patch)
                print(
                    f"  [{'OK' if status else 'FAIL'}] {patch.desc} (RVA 0x{patch.rva:X})"
                )
                ok = ok and status
            right_hook = pe.get_data(D2CLIENT_RIGHT_BG_RVA, 1).hex() == "e9"
            left_hook = pe.get_data(D2CLIENT_LEFT_BG_RVA, 1).hex() == "e9"
            print(f"  [{'OK' if right_hook else 'FAIL'}] Right menu background hook")
            print(f"  [{'OK' if left_hook else 'FAIL'}] Left menu background hook")
            ok = ok and right_hook and left_hook
        elif name_lower == "d2gfx.dll":
            for patch in D2GFX_PATCHES:
                status = verify_byte_patch(pe, patch)
                print(
                    f"  [{'OK' if status else 'FAIL'}] {patch.desc} (RVA 0x{patch.rva:X})"
                )
                ok = ok and status
        elif name_lower in RENDERER_PATCHES:
            for patch in RENDERER_PATCHES[name_lower]:
                status = verify_byte_patch(pe, patch)
                print(
                    f"  [{'OK' if status else 'FAIL'}] {patch.desc} (RVA 0x{patch.rva:X})"
                )
                ok = ok and status
        else:
            print(f"  [FAIL] No verification config for {dll_name}")
            ok = False

        for sec in pe.sections:
            name = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace")
            print(
                f"    section {name:8s} VA=0x{sec.VirtualAddress:06X} VS=0x{sec.Misc_VirtualSize:X} RS=0x{sec.SizeOfRawData:X}"
            )
        return ok
    finally:
        pe.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Permanent 1.13c-only 1068x600 patcher with integrated display-fix renderer changes"
    )
    parser.add_argument(
        "game_dir",
        help="Path to a Diablo II 1.13c directory containing the target DLLs",
    )
    parser.add_argument(
        "--verify", action="store_true", help="Verify patched DLLs instead of patching"
    )
    parser.add_argument("--dll", help="Patch or verify a single DLL")
    args = parser.parse_args()

    if not os.path.isdir(args.game_dir):
        print(f"ERROR: {args.game_dir} is not a directory")
        return 1

    target_dlls = [args.dll] if args.dll else TARGET_DLLS
    success = True
    for dll_name in target_dlls:
        dll_path = _resolve_dll_path(args.game_dir, dll_name)
        if dll_path is None:
            print(f"SKIP: {dll_name} not found in {args.game_dir}")
            continue
        if args.verify:
            if not verify_dll(dll_path, os.path.basename(dll_path)):
                success = False
        else:
            if not patch_dll(dll_path, os.path.basename(dll_path)):
                success = False

    if not args.verify:
        print(f"\n{'=' * 60}")
        if success:
            print("  All integrated 1068x600 patches applied successfully!")
            print("  This pass includes the renderer display-fix transplant.")
            print(f"  Fixed resolution: {TARGET_W}x{TARGET_H}")
        else:
            print("  Some DLLs failed to patch. Check the byte mismatch output above.")
        print(f"{'=' * 60}")
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
