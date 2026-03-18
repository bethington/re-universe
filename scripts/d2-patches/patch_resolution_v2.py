"""Permanently patch Diablo II 1.13c DLLs for fixed 1068x600 widescreen.

Combines SGD2FreeDisplayFix renderer fixes (CreateDCA→CreateCompatibleDC,
CreateBitmap→CreateCompatibleBitmap) with resolution pipeline changes across
D2Client, D2gfx, and all renderer DLLs (D2DDraw, D2Direct3D, D2Glide, D2Gdi).

The patcher is strict: it expects pristine 1.13c binaries and fails fast on
byte mismatches. On re-run it restores from a .1068.orig backup first.

Usage:
    python patch_resolution_v2.py C:\\Diablo2\\ProjectD2_dlls_removed
    python patch_resolution_v2.py --verify C:\\Diablo2\\ProjectD2_dlls_removed
    python patch_resolution_v2.py --dll D2Client.dll C:\\Diablo2\\ProjectD2_dlls_removed
"""

from __future__ import annotations

import argparse
import os
import shutil
import struct
import sys
from dataclasses import dataclass

import pefile

# ═══════════════════════════════════════════════════════════════════════════
# Constants
# ═══════════════════════════════════════════════════════════════════════════

BACKUP_SUFFIX = ".orig"
TARGET_W = 1068
TARGET_H = 600
SHIFT_X = (TARGET_W - 640) // 2  # 214
SHIFT_Y = -60

TARGET_DLLS = [
    "D2Client.dll",
    "D2gfx.dll",
    "D2DDraw.dll",
    "D2Direct3D.dll",
    "D2Glide.dll",
    "D2Gdi.dll",
]

# ═══════════════════════════════════════════════════════════════════════════
# Layer 1: PEEditor — PE manipulation wrapper
# ═══════════════════════════════════════════════════════════════════════════


class PatchError(RuntimeError):
    pass


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


class PEEditor:
    """Wraps a PE file with clean read/write/section-add operations."""

    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as f:
            self.data = bytearray(f.read())
        self.pe = pefile.PE(data=bytes(self.data), fast_load=True)
        self.pe.parse_data_directories()

    @property
    def image_base(self) -> int:
        return self.pe.OPTIONAL_HEADER.ImageBase

    @property
    def section_align(self) -> int:
        return self.pe.OPTIONAL_HEADER.SectionAlignment

    @property
    def file_align(self) -> int:
        return self.pe.OPTIONAL_HEADER.FileAlignment

    def rva_to_offset(self, rva: int) -> int:
        return self.pe.get_offset_from_rva(rva)

    def read_at(self, rva: int, size: int) -> bytes:
        off = self.rva_to_offset(rva)
        return bytes(self.data[off : off + size])

    def write_at(self, rva: int, data: bytes) -> None:
        off = self.rva_to_offset(rva)
        self.data[off : off + len(data)] = data

    def expect_hex(self, rva: int, expected_hex: str, desc: str) -> int:
        """Verify bytes at rva match expected_hex. Returns file offset. Raises on mismatch."""
        size = len(expected_hex) // 2
        off = self.rva_to_offset(rva)
        actual = self.data[off : off + size].hex()
        if actual != expected_hex:
            raise PatchError(
                f"{desc}: bytes at RVA 0x{rva:X} mismatch\n"
                f"  expected: {expected_hex}\n"
                f"  got:      {actual}"
            )
        return off

    def verify_hex(self, rva: int, expected_hex: str) -> bool:
        size = len(expected_hex) // 2
        off = self.rva_to_offset(rva)
        return self.data[off : off + size].hex() == expected_hex

    def _next_section_placement(self) -> tuple[int, int]:
        """Returns (new_section_rva, new_section_file_offset)."""
        sections = sorted(self.pe.sections, key=lambda s: s.VirtualAddress)
        last = sections[-1]
        rva = _align(
            last.VirtualAddress + max(last.Misc_VirtualSize, last.SizeOfRawData),
            self.section_align,
        )
        foff = _align(last.PointerToRawData + last.SizeOfRawData, self.file_align)
        return rva, foff

    def _write_section_header(
        self, name: bytes, vsize: int, rva: int, raw_size: int, foff: int, chars: int
    ) -> None:
        num = self.pe.FILE_HEADER.NumberOfSections
        first_hdr = (
            self.pe.OPTIONAL_HEADER.get_file_offset()
            + self.pe.FILE_HEADER.SizeOfOptionalHeader
        )
        hdr_off = first_hdr + num * 40
        first_raw = min(
            s.PointerToRawData for s in self.pe.sections if s.PointerToRawData > 0
        )
        if hdr_off + 40 > first_raw:
            raise PatchError(
                f"No room for section header at 0x{hdr_off + 40:X}, "
                f"first section data at 0x{first_raw:X}"
            )

        hdr = bytearray(40)
        hdr[0 : len(name)] = name[:8]
        struct.pack_into("<I", hdr, 8, vsize)
        struct.pack_into("<I", hdr, 12, rva)
        struct.pack_into("<I", hdr, 16, raw_size)
        struct.pack_into("<I", hdr, 20, foff)
        struct.pack_into("<I", hdr, 36, chars)
        self.data[hdr_off : hdr_off + 40] = hdr

        # Update NumberOfSections
        struct.pack_into(
            "<H",
            self.data,
            self.pe.FILE_HEADER.get_file_offset() + 2,
            num + 1,
        )
        # Update SizeOfImage
        new_soi = _align(rva + raw_size, self.section_align)
        struct.pack_into(
            "<I",
            self.data,
            self.pe.OPTIONAL_HEADER.get_file_offset() + 56,
            new_soi,
        )

    def add_section(self, name: bytes, content: bytes, characteristics: int) -> int:
        """Append a new PE section. Returns section RVA."""
        rva, foff = self._next_section_placement()
        raw_size = _align(len(content), self.file_align)

        # Extend file if needed
        needed = foff + raw_size
        if needed > len(self.data):
            self.data += b"\x00" * (needed - len(self.data))

        # Write content
        self.data[foff : foff + len(content)] = content

        self._write_section_header(
            name, len(content), rva, raw_size, foff, characteristics
        )
        return rva

    def reparse(self) -> None:
        """Re-create self.pe from self.data after structural changes."""
        self.pe.close()
        self.pe = pefile.PE(data=bytes(self.data), fast_load=True)
        self.pe.parse_data_directories()

    def add_imports(self, imports: list[tuple[str, str]]) -> dict[str, int]:
        """Add new imports via a .fix section. Returns {func_name: iat_rva}."""
        # Build section content buffer
        buf = bytearray()

        # Group by DLL
        dll_funcs: dict[str, list[str]] = {}
        for dll, func in imports:
            dll_funcs.setdefault(dll, []).append(func)

        # We only support one DLL group for simplicity (GDI32.dll)
        # but the structure generalizes.
        name_offsets: dict[str, int] = {}  # func_name -> offset in buf
        for dll, funcs in dll_funcs.items():
            for func in funcs:
                if len(buf) % 2:
                    buf += b"\x00"
                name_offsets[func] = len(buf)
                buf += struct.pack("<H", 0) + func.encode("ascii") + b"\x00"

        # DLL name strings
        dll_name_offsets: dict[str, int] = {}
        for dll in dll_funcs:
            if len(buf) % 2:
                buf += b"\x00"
            dll_name_offsets[dll] = len(buf)
            buf += dll.encode("ascii") + b"\x00"

        while len(buf) % 4:
            buf += b"\x00"

        # For each DLL: ILT then IAT
        iat_rvas: dict[str, int] = (
            {}
        )  # func_name -> iat_rva (filled after we know section_rva)
        dll_thunk_info: list[tuple[str, int, int, list[str]]] = (
            []
        )  # (dll, ilt_off, iat_off, funcs)
        for dll, funcs in dll_funcs.items():
            ilt_off = len(buf)
            for func in funcs:
                buf += b"\x00\x00\x00\x00"  # placeholder
            buf += b"\x00\x00\x00\x00"  # null terminator

            iat_off = len(buf)
            for func in funcs:
                buf += b"\x00\x00\x00\x00"  # placeholder
            buf += b"\x00\x00\x00\x00"  # null terminator

            dll_thunk_info.append((dll, ilt_off, iat_off, funcs))

        while len(buf) % 4:
            buf += b"\x00"

        # Read existing import descriptors
        import_dd = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[1]
        old_off = self.rva_to_offset(import_dd.VirtualAddress)
        old_size = import_dd.Size
        non_null_descs = bytes(self.data[old_off : old_off + old_size - 20])

        # Import directory: existing + new + null sentinel
        import_dir_off = len(buf)
        buf += non_null_descs
        for dll, ilt_off, iat_off, funcs in dll_thunk_info:
            buf += struct.pack("<IIIII", 0, 0, 0, 0, 0)  # placeholder
        buf += b"\x00" * 20  # null sentinel

        # Pad to file alignment
        raw_size = _align(len(buf), self.file_align)
        buf += b"\x00" * (raw_size - len(buf))

        # Now we need the section RVA to fill in absolute values
        sec_rva, sec_foff = self._next_section_placement()

        # Fill ILT and IAT entries
        for dll, ilt_off, iat_off, funcs in dll_thunk_info:
            for i, func in enumerate(funcs):
                rva_val = sec_rva + name_offsets[func]
                struct.pack_into("<I", buf, ilt_off + i * 4, rva_val)
                struct.pack_into("<I", buf, iat_off + i * 4, rva_val)
                iat_rvas[func] = sec_rva + iat_off + i * 4

        # Fill new import descriptors
        desc_off = import_dir_off + len(non_null_descs)
        for dll, ilt_off, iat_off, funcs in dll_thunk_info:
            struct.pack_into(
                "<IIIII",
                buf,
                desc_off,
                sec_rva + ilt_off,
                0,
                0,
                sec_rva + dll_name_offsets[dll],
                sec_rva + iat_off,
            )
            desc_off += 20

        # Write section to file
        needed = sec_foff + raw_size
        if needed > len(self.data):
            self.data += b"\x00" * (needed - len(self.data))
        self.data[sec_foff : sec_foff + len(buf)] = buf

        self._write_section_header(
            b".fix\x00\x00\x00\x00", len(buf), sec_rva, raw_size, sec_foff, 0xC0000040
        )

        # Update import data directory
        dd_off = self.pe.OPTIONAL_HEADER.get_file_offset() + 104
        struct.pack_into("<I", self.data, dd_off, sec_rva + import_dir_off)
        struct.pack_into(
            "<I",
            self.data,
            dd_off + 4,
            len(non_null_descs) + len(dll_thunk_info) * 20 + 20,
        )

        self.reparse()
        return iat_rvas

    def add_reloc_entries(self, rvas: list[int]) -> None:
        """Append HIGHLOW relocation entries for the given RVAs."""
        if not rvas:
            return

        # Group by page
        pages: dict[int, list[int]] = {}
        for rva in rvas:
            page = rva & ~0xFFF
            pages.setdefault(page, []).append(rva & 0xFFF)

        # Build new blocks
        new_blocks = bytearray()
        for page_rva in sorted(pages):
            entries = [((3 << 12) | off) for off in sorted(set(pages[page_rva]))]
            if len(entries) % 2:
                entries.append(0)
            block_size = 8 + len(entries) * 2
            new_blocks += struct.pack("<II", page_rva, block_size)
            for e in entries:
                new_blocks += struct.pack("<H", e)

        # Find .reloc section and check padding
        reloc_dd = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
        reloc_off = self.rva_to_offset(reloc_dd.VirtualAddress)
        reloc_size = reloc_dd.Size

        reloc_sec = None
        for sec in self.pe.sections:
            if sec.Name.rstrip(b"\x00") == b".reloc":
                reloc_sec = sec
                break
        if reloc_sec is None:
            raise PatchError("Missing .reloc section")

        if reloc_sec.SizeOfRawData - reloc_size < len(new_blocks):
            raise PatchError("Not enough padding in .reloc for new entries")

        write_off = reloc_off + reloc_size
        self.data[write_off : write_off + len(new_blocks)] = new_blocks
        dd_off = self.pe.OPTIONAL_HEADER.get_file_offset() + 160
        struct.pack_into("<I", self.data, dd_off + 4, reloc_size + len(new_blocks))

    def modify_reloc_entry(
        self, page_rva: int, old_offset: int, new_offset: int
    ) -> None:
        """Find a specific reloc entry on the given page and change its offset."""
        reloc_dd = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[5]
        pos = self.rva_to_offset(reloc_dd.VirtualAddress)
        end = pos + reloc_dd.Size

        while pos < end - 8:
            block_page = struct.unpack_from("<I", self.data, pos)[0]
            block_size = struct.unpack_from("<I", self.data, pos + 4)[0]
            if block_size < 8:
                break
            if block_page == page_rva:
                num_entries = (block_size - 8) // 2
                for i in range(num_entries):
                    entry_off = pos + 8 + i * 2
                    entry = struct.unpack_from("<H", self.data, entry_off)[0]
                    if entry >> 12 != 3:
                        continue
                    if (entry & 0xFFF) == old_offset:
                        struct.pack_into(
                            "<H", self.data, entry_off, (3 << 12) | new_offset
                        )
                        return
                raise PatchError(
                    f"Reloc entry 0x{old_offset:X} not found on page 0x{page_rva:X}"
                )
            pos += block_size

        raise PatchError(f"Reloc page 0x{page_rva:X} not found")

    def has_import(self, func_name: str) -> bool:
        if not hasattr(self.pe, "DIRECTORY_ENTRY_IMPORT"):
            return False
        for entry in self.pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name and imp.name.decode(errors="ignore") == func_name:
                    return True
        return False

    def save(self) -> None:
        with open(self.path, "wb") as f:
            f.write(self.data)

    def close(self) -> None:
        self.pe.close()


# ═══════════════════════════════════════════════════════════════════════════
# Layer 2: Declarative Patch Data
# ═══════════════════════════════════════════════════════════════════════════


@dataclass(frozen=True)
class BytePatch:
    rva: int
    orig_hex: str
    new_hex: str
    desc: str

    @property
    def size(self) -> int:
        return len(self.orig_hex) // 2


@dataclass(frozen=True)
class DisplayFixTarget:
    """Per-renderer display fix configuration."""

    # DC fix site
    dc_rva: int
    dc_size: int
    dc_orig_hex: str
    dc_push_zero: bytes  # b"\x6a\x00" or single-byte push-reg

    # Bitmap fix site
    bmp_rva: int
    bmp_size: int
    bmp_orig_hex: str
    bmp_save_mov: bytes  # mov reg, eax
    bmp_store_insn: bytes  # mov [esp+XX], reg
    bmp_push_reg: int  # push reg opcode byte

    # Optional color depth patch
    color_patch: BytePatch | None


# ── D2Client patches ─────────────────────────────────────────────────────

D2CLIENT_PATCHES = [
    BytePatch(0x10E09, "b820030000", "b82c040000", "Res mode 2 width: 800→1068"),
    BytePatch(0x10E29, "b880020000", "b82c040000", "Res mode 0 width: 640→1068"),
    BytePatch(0x10E39, "e0010000", "58020000", "Res mode 0 height: 480→600"),
    BytePatch(0x10E43, "00000000", "01000000", "Res mode 0 ArrangeMode: 0→1"),
    BytePatch(0x10DF5, "3bf00f8489000000", "9090909090909090", "NOP early-exit check"),
    BytePatch(0x10E02, "7425", "7405", "Force mode 0 into 600-height path"),
    BytePatch(0x45219, "b880020000", "b82c040000", "Fallback width: 640→1068"),
    BytePatch(0x4522A, "e0010000", "58020000", "Fallback height: 480→600"),
    BytePatch(0x4523F, "b8010000", "30020000", "Fallback sec height: 440→560"),
    BytePatch(0x45332, "b820030000", "b82c040000", "Fallback mode 2 width: 800→1068"),
    BytePatch(0xDBC48, "80020000", "2c040000", ".data ScreenSizeX: 640→1068"),
    BytePatch(0xDBC4C, "e0010000", "58020000", ".data ScreenSizeY: 480→600"),
]

# ── D2gfx patches ────────────────────────────────────────────────────────

D2GFX_PATCHES = [
    BytePatch(0x7FEA, "80020000", "2c040000", "GetDisplaySize mode 0 W: 640→1068"),
    BytePatch(0x7FF0, "e0010000", "58020000", "GetDisplaySize mode 0 H: 480→600"),
    BytePatch(0x8001, "20030000", "2c040000", "GetDisplaySize mode 2 W: 800→1068"),
    BytePatch(0x8142, "20030000", "2c040000", "EnumDisplayModes cap 1: 800→1068"),
    BytePatch(0x83F1, "20030000", "2c040000", "EnumDisplayModes cap 2: 800→1068"),
    BytePatch(0x8748, "20030000", "2c040000", "Screen width check: 800→1068"),
    BytePatch(0x8751, "20030000", "2c040000", "Min width fallback: 800→1068"),
    BytePatch(0x876C, "20030000", "2c040000", "Screen width gate: 800→1068"),
]

# ── Display fix targets (renderer DLLs) ──────────────────────────────────

DISPLAY_FIX_TARGETS = {
    "d2ddraw.dll": DisplayFixTarget(
        dc_rva=0x9467,
        dc_size=17,
        dc_orig_hex="6a006a006a006844c28c6fff1574b08c6f",
        dc_push_zero=b"\x6a\x00",
        bmp_rva=0x94A2,
        bmp_size=22,
        bmp_orig_hex="6a006a086a016a108bf86a08897c2438ff1578b08c6f",
        bmp_save_mov=b"\x8b\xf8",
        bmp_store_insn=b"\x89\x7c\x24\x28",
        bmp_push_reg=0x57,
        color_patch=None,
    ),
    "d2direct3d.dll": DisplayFixTarget(
        dc_rva=0x10002,
        dc_size=14,
        dc_orig_hex="53535368d042896fff157030896f",
        dc_push_zero=b"\x53",
        bmp_rva=0x10030,
        bmp_size=21,
        bmp_orig_hex="536a086a016a108bf06a088974243cff157430896f",
        bmp_save_mov=b"\x8b\xf0",
        bmp_store_insn=b"\x89\x74\x24\x2c",
        bmp_push_reg=0x56,
        color_patch=BytePatch(0xBA2E, "10", "20", "Color depth 16→32 bit"),
    ),
    "d2glide.dll": DisplayFixTarget(
        dc_rva=0x7A29,
        dc_size=14,
        dc_orig_hex="555555683824866fff156810866f",
        dc_push_zero=b"\x55",
        bmp_rva=0x7A57,
        bmp_size=21,
        bmp_orig_hex="556a086a016a108bf86a08897c2434ff157c10866f",
        bmp_save_mov=b"\x8b\xf8",
        bmp_store_insn=b"\x89\x7c\x24\x24",
        bmp_push_reg=0x57,
        color_patch=None,
    ),
}

# ── Renderer resolution patches ──────────────────────────────────────────

RENDERER_PATCHES: dict[str, list[BytePatch]] = {
    "d2ddraw.dll": [
        BytePatch(0x69FF, "80020000", "2c040000", "Width default: 640→1068"),
        BytePatch(0x6A0B, "20030000", "2c040000", "Width mode 2: 800→1068"),
        BytePatch(0x84CC, "80020000", "2c040000", "Surface W mode 0: 640→1068"),
        BytePatch(0x84D1, "e0010000", "58020000", "Surface H mode 0: 480→600"),
        BytePatch(0x85C7, "80020000", "2c040000", "ResInit W mode 0: 640→1068"),
        BytePatch(0x85D1, "e0010000", "58020000", "ResInit H mode 0: 480→600"),
        BytePatch(0x85D8, "20030000", "2c040000", "ResInit W mode 2: 800→1068"),
        BytePatch(0x9345, "80020000", "2c040000", "Width validation: 640→1068"),
        BytePatch(0xEB70, "80020000", "2c040000", "BitBlock W tbl 0: 640→1068"),
        BytePatch(0xEB74, "20030000", "2c040000", "BitBlock W tbl 1: 800→1068"),
        BytePatch(0xEB78, "20030000", "2c040000", "BitBlock W tbl 2: 800→1068"),
        BytePatch(0xEB80, "e0010000", "58020000", "BitBlock H tbl 0: 480→600"),
    ],
    "d2direct3d.dll": [
        BytePatch(0xAEF9, "80020000", "2c040000", "Surface W mode 0 (1): 640→1068"),
        BytePatch(0xAF03, "e0010000", "58020000", "Surface H mode 0 (1): 480→600"),
        BytePatch(0xAF31, "80020000", "2c040000", "CreateSurface W: 640→1068"),
        BytePatch(0xAF2C, "e0010000", "58020000", "CreateSurface H: 480→600"),
        BytePatch(0xB9AC, "80020000", "2c040000", "Surface W mode 0 (2): 640→1068"),
        BytePatch(0xB9B6, "e0010000", "58020000", "Surface H mode 0 (2): 480→600"),
        BytePatch(0xB9C2, "20030000", "2c040000", "Surface W mode 2: 800→1068"),
        BytePatch(0xFD59, "80020000", "2c040000", "Width validation: 640→1068"),
        BytePatch(0x17E68, "80020000", "2c040000", "BitBlock W tbl 0: 640→1068"),
        BytePatch(0x17E6C, "20030000", "2c040000", "BitBlock W tbl 1: 800→1068"),
        BytePatch(0x17E70, "20030000", "2c040000", "BitBlock W tbl 2: 800→1068"),
        BytePatch(0x17E78, "e0010000", "58020000", "BitBlock H tbl 0: 480→600"),
    ],
    "d2glide.dll": [
        BytePatch(0xDCDB, "80020000", "2c040000", "Surface W mode 0: 640→1068"),
        BytePatch(0xDCE5, "e0010000", "58020000", "Surface H mode 0: 480→600"),
        BytePatch(0xDAFB, "20030000", "2c040000", "Width comparison: 800→1068"),
        BytePatch(0xDCFC, "20030000", "2c040000", "Surface W mode 2: 800→1068"),
        BytePatch(0x7919, "80020000", "2c040000", "Width validation: 640→1068"),
    ],
    "d2gdi.dll": [
        BytePatch(0x62B7, "20030000", "2c040000", "Setter1 default W: 800→1068"),
        BytePatch(0x62CD, "80020000", "2c040000", "Setter1 mode 0 W: 640→1068"),
        BytePatch(0x6D3E, "20030000", "2c040000", "BitBlock default W: 800→1068"),
        BytePatch(0x6D56, "80020000", "2c040000", "BitBlock mode 0 W: 640→1068"),
        BytePatch(0x6D5B, "e0010000", "58020000", "BitBlock mode 0 H: 480→600"),
        BytePatch(0x7057, "20030000", "2c040000", "CelDisplay default W: 800→1068"),
        BytePatch(0x7071, "80020000", "2c040000", "CelDisplay mode 0 W: 640→1068"),
        BytePatch(0x7153, "20030000", "2c040000", "Setter3 default W: 800→1068"),
        BytePatch(0x7174, "80020000", "2c040000", "Setter3 mode 0 W: 640→1068"),
        BytePatch(0xBB60, "80020000", "2c040000", "Table W mode 0: 640→1068"),
        BytePatch(0xBB64, "20030000", "2c040000", "Table W mode 1: 800→1068"),
        BytePatch(0xBB70, "e0010000", "58020000", "Table H mode 0: 480→600"),
    ],
}

# ── Screen shift ─────────────────────────────────────────────────────────

SCREEN_SHIFT_BAILOUT = BytePatch(
    0xC39EB,
    "0f85c4030000",
    "909090909090",
    "Screen shift bail-out: force function to run",
)

SCREEN_SHIFT_BODY = BytePatch(
    0xC39F6,
    "83f8027516c705a0b9bc6f50000000c705a4b9bc6fc4ffffffeb0c891da0b9bc6f891da4b9bc6f",
    "891da4b9bc6f83f8029090b8d6000000a3a0b9bc6f6ac458a3a4b9bc6feb088d436ca3a0b9bc6f",
    "Screen shift: centered 1068x600 offsets",
)

SCREEN_SHIFT_RELOC_PAGE = 0xC3000
SCREEN_SHIFT_RELOC_CHANGES = [(0x9FD, 0x9F8), (0xA13, 0xA0F)]

# ── Click-through disablement ────────────────────────────────────────────

CLICK_THROUGH_PATCHES = [
    BytePatch(
        0xBCB30,
        "e87905f5ff83f802754e",
        "90909090909090909090",
        "Disable left-side click-through",
    ),
    BytePatch(
        0x8F880,
        "e829d8f7ff83f802757e",
        "90909090909090909090",
        "Disable right-side click-through",
    ),
]

# ── Menu background ──────────────────────────────────────────────────────

D2CLIENT_RIGHT_BG_RVA = 0x270F1
D2CLIENT_LEFT_BG_RVA = 0x271ED
D2CLIENT_RIGHT_BG_ORIG = "5733c0506a"
D2CLIENT_LEFT_BG_ORIG = "576a056aff"
D2CLIENT_DRAW_PANEL_RVA = 0xD096

MENU_BG_RIGHT_X0 = 0x216
MENU_BG_RIGHT_X1 = 0x2A6
MENU_BG_RIGHT_X2 = 0x34F
MENU_BG_LEFT_X0 = 0x86
MENU_BG_LEFT_X1 = 0x186


# ═══════════════════════════════════════════════════════════════════════════
# Layer 3: Patch Engines
# ═══════════════════════════════════════════════════════════════════════════


def apply_patches(ed: PEEditor, patches: list[BytePatch]) -> None:
    """Apply a list of simple byte patches."""
    for p in patches:
        ed.expect_hex(p.rva, p.orig_hex, p.desc)
        ed.write_at(p.rva, bytes.fromhex(p.new_hex))
        print(f"    OK   {p.desc}")


def apply_display_fix(ed: PEEditor, target: DisplayFixTarget) -> None:
    """Add GDI32 imports and patch DC/Bitmap creation sites."""
    image_base = ed.image_base

    # Add imports
    iat_rvas = ed.add_imports(
        [
            ("GDI32.dll", "CreateCompatibleDC"),
            ("GDI32.dll", "CreateCompatibleBitmap"),
        ]
    )
    dc_iat_rva = iat_rvas["CreateCompatibleDC"]
    bmp_iat_rva = iat_rvas["CreateCompatibleBitmap"]
    print(
        f"    OK   Added GDI32 imports (DC IAT=0x{dc_iat_rva:X}, BMP IAT=0x{bmp_iat_rva:X})"
    )

    # ── DC fix ────────────────────────────────────────────────────────
    ed.expect_hex(target.dc_rva, target.dc_orig_hex, "DC fix site")
    repl = bytearray()
    repl += target.dc_push_zero
    repl += b"\xff\x15" + struct.pack("<I", image_base + dc_iat_rva)
    repl += b"\x90" * (target.dc_size - len(repl))
    ed.write_at(target.dc_rva, bytes(repl))
    # RVA of the absolute address in the FF 15 instruction
    dc_addr_rva = target.dc_rva + len(target.dc_push_zero) + 2
    print(f"    OK   DC fix at RVA 0x{target.dc_rva:X}")

    # ── Bitmap fix ────────────────────────────────────────────────────
    ed.expect_hex(target.bmp_rva, target.bmp_orig_hex, "Bitmap fix site")
    repl = bytearray()
    repl += target.bmp_save_mov  # mov reg, eax   (2)
    repl += target.bmp_store_insn  # mov [esp+X],reg (4)
    repl += b"\x6a\x10"  # push 16         (2)
    repl += b"\x6a\x08"  # push 8          (2)
    repl += bytes([target.bmp_push_reg])  # push reg     (1)
    repl += b"\xff\x15" + struct.pack("<I", image_base + bmp_iat_rva)
    repl += b"\x90" * (target.bmp_size - len(repl))
    ed.write_at(target.bmp_rva, bytes(repl))
    # 2+4+2+2+1+2 = 13 bytes to the addr
    bmp_addr_rva = target.bmp_rva + 13
    print(f"    OK   Bitmap fix at RVA 0x{target.bmp_rva:X}")

    # ── Color depth ───────────────────────────────────────────────────
    if target.color_patch is not None:
        p = target.color_patch
        ed.expect_hex(p.rva, p.orig_hex, p.desc)
        ed.write_at(p.rva, bytes.fromhex(p.new_hex))
        print(f"    OK   {p.desc}")

    # ── Reloc entries for the two FF 15 abs addrs ─────────────────────
    ed.add_reloc_entries([dc_addr_rva, bmp_addr_rva])
    print(f"    OK   Added reloc entries for display fix")


def apply_screen_shift(ed: PEEditor) -> None:
    """Apply the screen shift patch and update relocations."""
    # Bail-out NOP
    ed.expect_hex(
        SCREEN_SHIFT_BAILOUT.rva,
        SCREEN_SHIFT_BAILOUT.orig_hex,
        SCREEN_SHIFT_BAILOUT.desc,
    )
    ed.write_at(SCREEN_SHIFT_BAILOUT.rva, bytes.fromhex(SCREEN_SHIFT_BAILOUT.new_hex))
    print(f"    OK   {SCREEN_SHIFT_BAILOUT.desc}")

    # Body rewrite
    ed.expect_hex(
        SCREEN_SHIFT_BODY.rva, SCREEN_SHIFT_BODY.orig_hex, SCREEN_SHIFT_BODY.desc
    )
    ed.write_at(SCREEN_SHIFT_BODY.rva, bytes.fromhex(SCREEN_SHIFT_BODY.new_hex))
    print(f"    OK   {SCREEN_SHIFT_BODY.desc}")

    # Update reloc entries — the two absolute address references moved
    for old_off, new_off in SCREEN_SHIFT_RELOC_CHANGES:
        ed.modify_reloc_entry(SCREEN_SHIFT_RELOC_PAGE, old_off, new_off)
    print(f"    OK   Reloc entries updated (X={SHIFT_X}, Y={SHIFT_Y})")


def _build_right_bg_stub(stub_rva: int) -> bytearray:
    """Build the right menu background helper code."""
    code = bytearray()
    code += bytes.fromhex("5733c0506a056affb9120000008d7c2410f3ab6a3f89442454")
    code += b"\x68" + struct.pack("<I", MENU_BG_RIGHT_X0)
    code += bytes.fromhex("8d4424185089542450c744241c05000000")
    _append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_RVA)
    code += bytes.fromhex("6a006a056aff68fd000000")
    code += b"\x68" + struct.pack("<I", MENU_BG_RIGHT_X1)
    code += bytes.fromhex("8d4c241851c744241c06000000")
    _append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_RVA)
    code += bytes.fromhex("6a006a056aff68e4010000")
    code += b"\x68" + struct.pack("<I", MENU_BG_RIGHT_X2)
    code += bytes.fromhex("8d54241852c744241c07000000")
    _append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_RVA)
    code += bytes.fromhex("6a006a056aff6829020000")
    code += b"\x68" + struct.pack("<I", MENU_BG_RIGHT_X1)
    code += bytes.fromhex("8d44241850c744241c08000000")
    _append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_RVA)
    code += bytes.fromhex("6a006a056aff6829020000")
    code += b"\x68" + struct.pack("<I", MENU_BG_RIGHT_X0)
    code += bytes.fromhex("8d4c241851c744241c09000000")
    _append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_RVA)
    code += bytes.fromhex("5f83c448c3")
    return code


def _build_left_bg_stub(stub_rva: int) -> bytearray:
    """Build the left menu background helper code."""
    code = bytearray()
    code += bytes.fromhex("576a056aff68fd00000089442448")
    code += b"\x68" + struct.pack("<I", MENU_BG_LEFT_X0)
    code += bytes.fromhex("8d44241850897c245c897c241c")
    _append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_RVA)
    code += bytes.fromhex("576a056aff6a3f")
    code += b"\x68" + struct.pack("<I", MENU_BG_LEFT_X1)
    code += bytes.fromhex("8d4c241851c744241c01000000")
    _append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_RVA)
    code += bytes.fromhex("576a056aff68e4010000")
    code += b"\x68" + struct.pack("<I", MENU_BG_LEFT_X0)
    code += bytes.fromhex("8d54241852c744241c02000000")
    _append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_RVA)
    code += bytes.fromhex("576a056aff6829020000")
    code += b"\x68" + struct.pack("<I", MENU_BG_LEFT_X0)
    code += bytes.fromhex("8d44241850c744241c03000000")
    _append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_RVA)
    code += bytes.fromhex("576a056aff6829020000")
    code += b"\x68" + struct.pack("<I", MENU_BG_LEFT_X1)
    code += bytes.fromhex("8d4c241851c744241c04000000")
    _append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_RVA)
    code += bytes.fromhex("5f83c448c3")
    return code


def _append_rel_call(code: bytearray, stub_rva: int, target_rva: int) -> None:
    call_rva = stub_rva + len(code)
    rel32 = target_rva - (call_rva + 5)
    code += b"\xe8" + struct.pack("<i", rel32)


def _write_rel_jmp(ed: PEEditor, src_rva: int, dst_rva: int) -> None:
    rel32 = dst_rva - (src_rva + 5)
    ed.write_at(src_rva, b"\xe9" + struct.pack("<i", rel32))


def apply_menu_backgrounds(ed: PEEditor) -> None:
    """Install centered menu background stubs via .bgfix section + JMP hooks."""
    # Verify hook entry points
    ed.expect_hex(D2CLIENT_RIGHT_BG_RVA, D2CLIENT_RIGHT_BG_ORIG, "Right BG entry")
    ed.expect_hex(D2CLIENT_LEFT_BG_RVA, D2CLIENT_LEFT_BG_ORIG, "Left BG entry")

    # Build stubs — we need the section RVA first, but add_section needs content.
    # Calculate placement, build stubs, then add section.
    sec_rva, _ = ed._next_section_placement()
    right_stub = _build_right_bg_stub(sec_rva)
    left_stub_rva = sec_rva + len(right_stub)
    left_stub = _build_left_bg_stub(left_stub_rva)

    actual_rva = ed.add_section(
        b".bgfix\x00\x00", bytes(right_stub + left_stub), 0x60000020
    )
    assert (
        actual_rva == sec_rva
    ), f"Section RVA mismatch: 0x{actual_rva:X} != 0x{sec_rva:X}"
    ed.reparse()

    # Install JMP hooks
    _write_rel_jmp(ed, D2CLIENT_RIGHT_BG_RVA, sec_rva)
    _write_rel_jmp(ed, D2CLIENT_LEFT_BG_RVA, left_stub_rva)
    print("    OK   Menu background hooks installed")


def apply_click_through(ed: PEEditor, patches: list[BytePatch]) -> None:
    apply_patches(ed, patches)


# ═══════════════════════════════════════════════════════════════════════════
# Layer 4: Orchestration
# ═══════════════════════════════════════════════════════════════════════════


def _resolve_dll(game_dir: str, dll_name: str) -> str | None:
    direct = os.path.join(game_dir, dll_name)
    if os.path.exists(direct):
        return direct
    for entry in os.listdir(game_dir):
        if entry.lower() == dll_name.lower():
            return os.path.join(game_dir, entry)
    return None


def _restore_pristine(dll_path: str) -> None:
    backup = dll_path + BACKUP_SUFFIX
    if not os.path.exists(backup):
        shutil.copy2(dll_path, backup)
        print(f"  Backed up pristine → {backup}")
    else:
        shutil.copy2(backup, dll_path)
        print(f"  Restored pristine ← {backup}")


def patch_d2client(ed: PEEditor) -> None:
    apply_patches(ed, D2CLIENT_PATCHES)
    apply_screen_shift(ed)
    apply_menu_backgrounds(ed)
    apply_click_through(ed, CLICK_THROUGH_PATCHES)


def patch_d2gfx(ed: PEEditor) -> None:
    apply_patches(ed, D2GFX_PATCHES)


def patch_renderer(ed: PEEditor, name_lower: str) -> None:
    """Apply display fix + resolution patches for a renderer DLL."""
    if name_lower in DISPLAY_FIX_TARGETS:
        apply_display_fix(ed, DISPLAY_FIX_TARGETS[name_lower])
    if name_lower in RENDERER_PATCHES:
        # Reparse after display fix added a section
        if name_lower in DISPLAY_FIX_TARGETS:
            ed.reparse()
        apply_patches(ed, RENDERER_PATCHES[name_lower])


def patch_d2gdi(ed: PEEditor) -> None:
    apply_patches(ed, RENDERER_PATCHES["d2gdi.dll"])


def patch_dll(dll_path: str, dll_name: str) -> bool:
    print(f"\n{'=' * 60}")
    print(f"  Patching {dll_name}")
    print(f"{'=' * 60}")

    _restore_pristine(dll_path)
    ed = PEEditor(dll_path)
    name_lower = dll_name.lower()

    try:
        if name_lower == "d2client.dll":
            patch_d2client(ed)
        elif name_lower == "d2gfx.dll":
            patch_d2gfx(ed)
        elif name_lower == "d2gdi.dll":
            patch_d2gdi(ed)
        elif name_lower in DISPLAY_FIX_TARGETS or name_lower in RENDERER_PATCHES:
            patch_renderer(ed, name_lower)
        else:
            raise PatchError(f"No patch config for {dll_name}")

        ed.save()
        print(f"  SUCCESS: {dll_name} patched for {TARGET_W}x{TARGET_H}")
        return True
    except PatchError as exc:
        print(f"  FAIL: {exc}")
        return False
    finally:
        ed.close()


def verify_dll(dll_path: str, dll_name: str) -> bool:
    print(f"\n{'=' * 60}")
    print(f"  Verifying {dll_name}")
    print(f"{'=' * 60}")

    ed = PEEditor(dll_path)
    ok = True
    name_lower = dll_name.lower()

    try:
        # Display fix imports
        if name_lower in DISPLAY_FIX_TARGETS:
            has_dc = ed.has_import("CreateCompatibleDC")
            has_bmp = ed.has_import("CreateCompatibleBitmap")
            print(f"  [{'OK' if has_dc else 'FAIL'}] Import CreateCompatibleDC")
            print(f"  [{'OK' if has_bmp else 'FAIL'}] Import CreateCompatibleBitmap")
            ok = ok and has_dc and has_bmp
            cp = DISPLAY_FIX_TARGETS[name_lower].color_patch
            if cp is not None:
                s = ed.verify_hex(cp.rva, cp.new_hex)
                print(f"  [{'OK' if s else 'FAIL'}] {cp.desc} (0x{cp.rva:X})")
                ok = ok and s

        # Byte patches
        patches_to_check: list[BytePatch] = []
        if name_lower == "d2client.dll":
            patches_to_check = (
                D2CLIENT_PATCHES
                + [SCREEN_SHIFT_BAILOUT, SCREEN_SHIFT_BODY]
                + CLICK_THROUGH_PATCHES
            )
        elif name_lower == "d2gfx.dll":
            patches_to_check = D2GFX_PATCHES
        elif name_lower in RENDERER_PATCHES:
            patches_to_check = RENDERER_PATCHES[name_lower]

        for p in patches_to_check:
            s = ed.verify_hex(p.rva, p.new_hex)
            print(f"  [{'OK' if s else 'FAIL'}] {p.desc} (0x{p.rva:X})")
            ok = ok and s

        # Menu background hooks
        if name_lower == "d2client.dll":
            rh = ed.read_at(D2CLIENT_RIGHT_BG_RVA, 1).hex() == "e9"
            lh = ed.read_at(D2CLIENT_LEFT_BG_RVA, 1).hex() == "e9"
            print(f"  [{'OK' if rh else 'FAIL'}] Right menu background hook")
            print(f"  [{'OK' if lh else 'FAIL'}] Left menu background hook")
            ok = ok and rh and lh

        # Section table
        for sec in ed.pe.sections:
            name = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace")
            print(
                f"    section {name:8s} VA=0x{sec.VirtualAddress:06X} "
                f"VS=0x{sec.Misc_VirtualSize:X} RS=0x{sec.SizeOfRawData:X}"
            )
        return ok
    finally:
        ed.close()


DISABLE_DLLS = [
    "SGD2FreeRes.dll",
    "SGD2FreeDisplayFix.dll",
]


def _disable_sgd2_dlls(game_dir: str) -> None:
    """Disable SGD2FreeRes and SGD2FreeDisplayFix DLLs by renaming to .disabled."""
    print(f"\n{'=' * 60}")
    print(f"  Disabling SGD2 DLLs (replaced by binary patches)")
    print(f"{'=' * 60}")
    for dll_name in DISABLE_DLLS:
        dll_path = _resolve_dll(game_dir, dll_name)
        if dll_path is None:
            # Already disabled?
            for entry in os.listdir(game_dir):
                if entry.lower() == dll_name.lower() + ".disabled":
                    print(f"    SKIP {dll_name} (already disabled)")
                    break
            else:
                print(f"    SKIP {dll_name} (not found)")
            continue
        disabled_path = dll_path + ".disabled"
        if os.path.exists(disabled_path):
            os.remove(disabled_path)
        os.rename(dll_path, disabled_path)
        print(f"    OK   {dll_name} -> {os.path.basename(disabled_path)}")


def _patch_d2gl_json(game_dir: str) -> None:
    """Update d2gl.json to remove SGD2FreeRes dependency and set resolution."""
    json_path = os.path.join(game_dir, "d2gl.json")
    if not os.path.exists(json_path):
        print(f"    SKIP d2gl.json (not found — D2GL not installed)")
        return

    import json
    with open(json_path, "r") as f:
        cfg = json.load(f)

    changed = False

    # Remove SGD2FreeRes.dll from load_dlls_late
    other = cfg.get("other", {})
    load_late = other.get("load_dlls_late", "")
    if "SGD2FreeRes" in load_late:
        # Remove SGD2FreeRes.dll, keep other DLLs if any
        dlls = [d.strip() for d in load_late.split(",") if d.strip()]
        dlls = [d for d in dlls if "sgd2freeres" not in d.lower()]
        other["load_dlls_late"] = ", ".join(dlls)
        changed = True
        print(f"    OK   Removed SGD2FreeRes.dll from load_dlls_late")

    # Set window size to match our resolution
    screen = cfg.get("screen", {})
    if screen.get("window_size_width") != TARGET_W or screen.get("window_size_height") != TARGET_H:
        screen["window_size_width"] = TARGET_W
        screen["window_size_height"] = TARGET_H
        changed = True
        print(f"    OK   Set D2GL window size to {TARGET_W}x{TARGET_H}")

    if changed:
        with open(json_path, "w") as f:
            json.dump(cfg, f, indent=4)
    else:
        print(f"    SKIP d2gl.json (already configured)")


def _patch_ddraw_ini(game_dir: str) -> None:
    """Ensure cnc-ddraw is configured for our resolution."""
    ini_path = os.path.join(game_dir, "ddraw.ini")
    if not os.path.exists(ini_path):
        print(f"    SKIP ddraw.ini (not found — cnc-ddraw not installed)")
        return

    with open(ini_path, "r") as f:
        content = f.read()

    import re
    changed = False

    # Update width= and height= values
    for key, val in [("width", TARGET_W), ("height", TARGET_H)]:
        pattern = rf"^{key}=\d+$"
        replacement = f"{key}={val}"
        new_content, n = re.subn(pattern, replacement, content, flags=re.MULTILINE)
        if n > 0 and new_content != content:
            content = new_content
            changed = True

    if changed:
        with open(ini_path, "w") as f:
            f.write(content)
        print(f"    OK   Set cnc-ddraw to {TARGET_W}x{TARGET_H}")
    else:
        print(f"    SKIP ddraw.ini (already configured)")


def _patch_sgd2_json(game_dir: str) -> None:
    """Update SGD2FreeResolution.json to match our resolution (for reference/fallback)."""
    json_path = os.path.join(game_dir, "SGD2FreeResolution.json")
    if not os.path.exists(json_path):
        return

    import json
    with open(json_path, "r") as f:
        cfg = json.load(f)

    res_key = "SlashGaming Diablo II Free Resolution"
    if res_key in cfg:
        res = cfg[res_key]
        res_str = f"{TARGET_W}x{TARGET_H}"
        changed = False
        if res.get("Ingame Resolutions") != [res_str]:
            res["Ingame Resolutions"] = [res_str]
            changed = True
        if res.get("Main Menu Resolution") != res_str:
            res["Main Menu Resolution"] = res_str
            changed = True
        if changed:
            with open(json_path, "w") as f:
                json.dump(cfg, f, indent=4)
            print(f"    OK   Set SGD2FreeResolution.json to {res_str}")


def _patch_configs(game_dir: str) -> None:
    """Patch all config files for the target resolution."""
    print(f"\n{'=' * 60}")
    print(f"  Patching config files")
    print(f"{'=' * 60}")
    _patch_d2gl_json(game_dir)
    _patch_ddraw_ini(game_dir)
    _patch_sgd2_json(game_dir)


def _restore_sgd2_dlls(game_dir: str) -> None:
    """Re-enable SGD2 DLLs (for --restore mode)."""
    for dll_name in DISABLE_DLLS:
        disabled = None
        for entry in os.listdir(game_dir):
            if entry.lower() == dll_name.lower() + ".disabled":
                disabled = os.path.join(game_dir, entry)
                break
        if disabled is None:
            continue
        target = os.path.join(game_dir, dll_name)
        if os.path.exists(target):
            os.remove(target)
        os.rename(disabled, target)
        print(f"    OK   Restored {dll_name}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="1.13c 1068x600 widescreen patcher with integrated display-fix"
    )
    parser.add_argument("game_dir", help="Path to Diablo II 1.13c directory")
    parser.add_argument("--verify", action="store_true", help="Verify instead of patch")
    parser.add_argument("--dll", help="Patch/verify single DLL")
    parser.add_argument("--restore", action="store_true",
                        help="Restore vanilla DLLs and re-enable SGD2 DLLs")
    args = parser.parse_args()

    if not os.path.isdir(args.game_dir):
        print(f"ERROR: {args.game_dir} is not a directory")
        return 1

    if args.restore:
        print(f"\n{'=' * 60}")
        print(f"  Restoring vanilla state")
        print(f"{'=' * 60}")
        for dll_name in TARGET_DLLS:
            dll_path = _resolve_dll(args.game_dir, dll_name)
            if dll_path and os.path.exists(dll_path + BACKUP_SUFFIX):
                shutil.copy2(dll_path + BACKUP_SUFFIX, dll_path)
                print(f"    OK   Restored {dll_name}")
        _restore_sgd2_dlls(args.game_dir)
        print("  Vanilla state restored.")
        return 0

    target_dlls = [args.dll] if args.dll else TARGET_DLLS
    success = True

    # Step 1: Disable SGD2 DLLs (they're replaced by our patches)
    if not args.verify and not args.dll:
        _disable_sgd2_dlls(args.game_dir)

    # Step 2: Patch game DLLs
    for dll_name in target_dlls:
        dll_path = _resolve_dll(args.game_dir, dll_name)
        if dll_path is None:
            print(f"SKIP: {dll_name} not found in {args.game_dir}")
            continue
        if args.verify:
            if not verify_dll(dll_path, os.path.basename(dll_path)):
                success = False
        else:
            if not patch_dll(dll_path, os.path.basename(dll_path)):
                success = False

    # Step 3: Patch config files
    if not args.verify and not args.dll:
        _patch_configs(args.game_dir)

    if not args.verify:
        print(f"\n{'=' * 60}")
        if success:
            print(f"  All patches applied - fixed {TARGET_W}x{TARGET_H}")
            print(f"  SGD2FreeRes.dll + SGD2FreeDisplayFix.dll disabled")
            print(f"  d2gl.json + ddraw.ini updated")
        else:
            print("  Some DLLs failed. Check output above.")
        print(f"{'=' * 60}")

    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
