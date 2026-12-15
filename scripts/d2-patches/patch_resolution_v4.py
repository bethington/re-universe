"""Permanently patch Diablo II 1.13c for fixed 1068x600 widescreen.

Complete replacement for SGD2FreeRes.dll and SGD2FreeDisplayFix.dll:
  1. Patches DLL binaries (D2Client, D2gfx, all renderer DLLs)
  2. Merges D2MultiRes.mpq assets into patch_d2.mpq (UI panels, borders)
  3. Updates config files (d2gl.json, ddraw.ini, SGD2FreeResolution.json)
  4. Disables SGD2FreeRes.dll and SGD2FreeDisplayFix.dll

Requires: StormLib.dll (32-bit) and 32-bit PowerShell for MPQ merging.

Usage:
    python patch_resolution_v3.py C:\\Diablo2\\ProjectD2_dlls_removed
    python patch_resolution_v3.py --verify C:\\Diablo2\\ProjectD2_dlls_removed
    python patch_resolution_v3.py --restore C:\\Diablo2\\ProjectD2_dlls_removed
"""

from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pefile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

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
    "glide3x.dll",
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
    BytePatch(0x10E09, "b820030000", "b82c040000", "Res mode 2 width: 800->1068"),
    BytePatch(0x10E29, "b880020000", "b82c040000", "Res mode 0 width: 640->1068"),
    BytePatch(0x10E39, "e0010000", "58020000", "Res mode 0 height: 480->600"),
    BytePatch(0x10E43, "00000000", "01000000", "Res mode 0 ArrangeMode: 0->1"),
    BytePatch(0x10DF5, "3bf00f8489000000", "9090909090909090", "NOP early-exit check"),
    BytePatch(0x10E02, "7425", "7405", "Force mode 0 into 600-height path"),
    BytePatch(0x45219, "b880020000", "b82c040000", "Fallback width: 640->1068"),
    BytePatch(0x4522A, "e0010000", "58020000", "Fallback height: 480->600"),
    BytePatch(0x4523F, "b8010000", "30020000", "Fallback sec height: 440->560"),
    BytePatch(0x45332, "b820030000", "b82c040000", "Fallback mode 2 width: 800->1068"),
    BytePatch(0xDBC48, "80020000", "2c040000", ".data ScreenSizeX: 640->1068"),
    BytePatch(0xDBC4C, "e0010000", "58020000", ".data ScreenSizeY: 480->600"),
    # Force 800BorderFrame panel borders to render in any resolution mode
    # RenderGamePanelUI checks GetGameState()==2 before drawing borders
    # NOP the JNZ to always render panel borders (enables 800BorderFrame)
    BytePatch(
        0x2926A, "7528", "9090", "Force panel border rendering (NOP mode 2 check)"
    ),
]

# ── D2gfx patches ────────────────────────────────────────────────────────

D2GFX_PATCHES = [
    BytePatch(0x7FEA, "80020000", "2c040000", "GetDisplaySize mode 0 W: 640->1068"),
    BytePatch(0x7FF0, "e0010000", "58020000", "GetDisplaySize mode 0 H: 480->600"),
    BytePatch(0x8001, "20030000", "2c040000", "GetDisplaySize mode 2 W: 800->1068"),
    BytePatch(0x8142, "20030000", "2c040000", "EnumDisplayModes cap 1: 800->1068"),
    BytePatch(0x83F1, "20030000", "2c040000", "EnumDisplayModes cap 2: 800->1068"),
    BytePatch(0x8748, "20030000", "2c040000", "Screen width check: 800->1068"),
    BytePatch(0x8751, "20030000", "2c040000", "Min width fallback: 800->1068"),
    BytePatch(0x876C, "20030000", "2c040000", "Screen width gate: 800->1068"),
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
        color_patch=BytePatch(0xBA2E, "10", "20", "Color depth 16->32 bit"),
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
        BytePatch(0x69FF, "80020000", "2c040000", "Width default: 640->1068"),
        BytePatch(0x6A0B, "20030000", "2c040000", "Width mode 2: 800->1068"),
        BytePatch(0x84CC, "80020000", "2c040000", "Surface W mode 0: 640->1068"),
        BytePatch(0x84D1, "e0010000", "58020000", "Surface H mode 0: 480->600"),
        BytePatch(0x85C7, "80020000", "2c040000", "ResInit W mode 0: 640->1068"),
        BytePatch(0x85D1, "e0010000", "58020000", "ResInit H mode 0: 480->600"),
        BytePatch(0x85D8, "20030000", "2c040000", "ResInit W mode 2: 800->1068"),
        BytePatch(0x9345, "80020000", "2c040000", "Width validation: 640->1068"),
        BytePatch(0xEB70, "80020000", "2c040000", "BitBlock W tbl 0: 640->1068"),
        BytePatch(0xEB74, "20030000", "2c040000", "BitBlock W tbl 1: 800->1068"),
        BytePatch(0xEB78, "20030000", "2c040000", "BitBlock W tbl 2: 800->1068"),
        BytePatch(0xEB80, "e0010000", "58020000", "BitBlock H tbl 0: 480->600"),
    ],
    "d2direct3d.dll": [
        BytePatch(0xAEF9, "80020000", "2c040000", "Surface W mode 0 (1): 640->1068"),
        BytePatch(0xAF03, "e0010000", "58020000", "Surface H mode 0 (1): 480->600"),
        BytePatch(0xAF31, "80020000", "2c040000", "CreateSurface W: 640->1068"),
        BytePatch(0xAF2C, "e0010000", "58020000", "CreateSurface H: 480->600"),
        BytePatch(0xB9AC, "80020000", "2c040000", "Surface W mode 0 (2): 640->1068"),
        BytePatch(0xB9B6, "e0010000", "58020000", "Surface H mode 0 (2): 480->600"),
        BytePatch(0xB9C2, "20030000", "2c040000", "Surface W mode 2: 800->1068"),
        BytePatch(0xFD59, "80020000", "2c040000", "Width validation: 640->1068"),
        BytePatch(0x17E68, "80020000", "2c040000", "BitBlock W tbl 0: 640->1068"),
        BytePatch(0x17E6C, "20030000", "2c040000", "BitBlock W tbl 1: 800->1068"),
        BytePatch(0x17E70, "20030000", "2c040000", "BitBlock W tbl 2: 800->1068"),
        BytePatch(0x17E78, "e0010000", "58020000", "BitBlock H tbl 0: 480->600"),
    ],
    "d2glide.dll": [
        BytePatch(0xDCDB, "80020000", "2c040000", "Surface W mode 0: 640->1068"),
        BytePatch(0xDCE5, "e0010000", "58020000", "Surface H mode 0: 480->600"),
        BytePatch(0xDAFB, "20030000", "2c040000", "Width comparison: 800->1068"),
        BytePatch(0xDCFC, "20030000", "2c040000", "Surface W mode 2: 800->1068"),
        BytePatch(0x7919, "80020000", "2c040000", "Width validation: 640->1068"),
        # BinkCopyToBuffer dest_height fix for Glide mode:
        # ProcessBinkVideoFrame passes bink->Height (480) as dest_height
        # but the Glide LFB is screen_height (600) tall after D2GL buffer patches.
        # Code cave replaces bink->Height with screen_height global.
        BytePatch(
            0x8BB0,
            "cccccccccccccccccccccccccccccccc",
            "528b542414ff35045b866fe987040000",
            "BinkVideo cave: push screen_height as dest_height",
        ),
        BytePatch(
            0x903E,
            "8b4804528b54241451",
            "e96dfbffff90909090",
            "BinkVideo: JMP to cave for dest_height fix",
        ),
    ],
    "d2gdi.dll": [
        BytePatch(0x62B7, "20030000", "2c040000", "Setter1 default W: 800->1068"),
        BytePatch(0x62CD, "80020000", "2c040000", "Setter1 mode 0 W: 640->1068"),
        BytePatch(0x6D3E, "20030000", "2c040000", "BitBlock default W: 800->1068"),
        BytePatch(0x6D56, "80020000", "2c040000", "BitBlock mode 0 W: 640->1068"),
        BytePatch(0x6D5B, "e0010000", "58020000", "BitBlock mode 0 H: 480->600"),
        BytePatch(0x7057, "20030000", "2c040000", "CelDisplay default W: 800->1068"),
        BytePatch(0x7071, "80020000", "2c040000", "CelDisplay mode 0 W: 640->1068"),
        BytePatch(0x7153, "20030000", "2c040000", "Setter3 default W: 800->1068"),
        BytePatch(0x7174, "80020000", "2c040000", "Setter3 mode 0 W: 640->1068"),
        BytePatch(0xBB60, "80020000", "2c040000", "Table W mode 0: 640->1068"),
        BytePatch(0xBB64, "20030000", "2c040000", "Table W mode 1: 800->1068"),
        BytePatch(0xBB70, "e0010000", "58020000", "Table H mode 0: 480->600"),
    ],
    # glide3x.dll is D2GL repackaged as a Glide wrapper.
    # Its grSstWinOpen maps resolution enums to hardcoded sizes.
    # Patch enum 7 (640x480) and enum 8 (800x600) to output 1068x600
    # so the Glide surface matches D2Glide.dll's patched resolution.
    "glide3x.dll": [
        BytePatch(0xB73B5, "80020000", "2c040000", "grSstWinOpen enum7 W: 640->1068"),
        BytePatch(0xB73BA, "e0010000", "58020000", "grSstWinOpen enum7 H: 480->600"),
        BytePatch(0xB73C6, "20030000", "2c040000", "grSstWinOpen enum8 W: 800->1068"),
        # grLfbLock/grLfbUnlock LFB software buffer sizing.
        # D2GL allocates a fixed 1280x480@16bpp (0x12C000 bytes, stride 0xA00)
        # buffer for CPU rendering (Bink video). Resize to 1068x600@16bpp
        # (0x138F00 bytes, stride 0x858) so centered video doesn't overflow.
        BytePatch(
            0xB3365, "00c01200", "008f1300", "grLfbLock malloc: 0x12C000->0x138F00"
        ),
        BytePatch(0xB3378, "000a0000", "58080000", "grLfbLock stride: 0xA00->0x858"),
        BytePatch(
            0xB338F, "00c01200", "008f1300", "grLfbLock memset: 0x12C000->0x138F00"
        ),
        BytePatch(
            0xB33D7, "00c01200", "008f1300", "grLfbUnlock memcpy: 0x12C000->0x138F00"
        ),
        BytePatch(
            0xB33DE, "8002e001", "2c045802", "grLfbUnlock dims: 640x480->1068x600"
        ),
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
        print(f"  Backed up pristine -> {backup}")
    else:
        shutil.copy2(backup, dll_path)
        print(f"  Restored pristine <- {backup}")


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
    """Disable SGD2FreeRes and SGD2FreeDisplayFix DLLs and MPQ by renaming to .disabled."""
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

    # Also disable SGD2FreeRes.mpq (assets merged into pd2data.mpq)
    mpq_name = "SGD2FreeRes.mpq"
    mpq_path = os.path.join(game_dir, mpq_name)
    if os.path.exists(mpq_path):
        disabled_mpq = mpq_path + ".disabled"
        if os.path.exists(disabled_mpq):
            os.remove(disabled_mpq)
        os.rename(mpq_path, disabled_mpq)
        print(f"    OK   {mpq_name} -> {os.path.basename(disabled_mpq)}")
    else:
        for entry in os.listdir(game_dir):
            if entry.lower() == mpq_name.lower() + ".disabled":
                print(f"    SKIP {mpq_name} (already disabled)")
                break
        else:
            print(f"    SKIP {mpq_name} (not found)")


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
    if (
        screen.get("window_size_width") != TARGET_W
        or screen.get("window_size_height") != TARGET_H
    ):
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


# ═══════════════════════════════════════════════════════════════════════════
# Layer 5: MPQ Data Patching (inventory/belt grid positions)
# ═══════════════════════════════════════════════════════════════════════════

# Offset = (target_width - source_width) / 2  (source is 800x600)
INVENTORY_X_OFFSET = (TARGET_W - 800) // 2  # 134 for 1068

# X-coordinate columns in inventory.txt
INVENTORY_X_COLUMNS = {
    "invLeft",
    "invRight",
    "gridLeft",
    "gridRight",
    "rArmLeft",
    "rArmRight",
    "torsoLeft",
    "torsoRight",
    "lArmLeft",
    "lArmRight",
    "headLeft",
    "headRight",
    "neckLeft",
    "neckRight",
    "rHandLeft",
    "rHandRight",
    "lHandLeft",
    "lHandRight",
    "beltLeft",
    "beltRight",
    "feetLeft",
    "feetRight",
    "glovesLeft",
    "glovesRight",
}

# X-coordinate columns in Belts.txt (box1left..box16left, box1right..box16right)
BELT_X_COLUMNS = set()
for i in range(1, 17):
    BELT_X_COLUMNS.add(f"box{i}left")
    BELT_X_COLUMNS.add(f"box{i}right")
MPQCLI_PATH = os.path.join(os.path.dirname(SCRIPT_DIR), "tools", "mpqcli.exe")
MPQCLI_FALLBACK = r"C:\tmp\mpqcli.exe"
MPQ_TARGET = "pd2data.mpq"

# Data files to patch: (archive_path, x_columns_set, bin_patch_func_or_None)
MPQ_DATA_FILES = [
    ("data\\global\\excel\\inventory.txt", INVENTORY_X_COLUMNS),
    ("data\\global\\excel\\Belts.txt", BELT_X_COLUMNS),
]
MPQ_MERGE_SCRIPT = os.path.join(SCRIPT_DIR, "mpq_merge.ps1")
PS32_PATH = r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe"
STORMLIB_SEARCH_PATHS = [
    r"C:\pd2\ProjectD2\StormLib.dll",
    r"C:\Diablo2\ProjectD2\StormLib.dll",
]


def _find_mpqcli() -> str | None:
    """Find mpqcli.exe for MPQ operations."""
    for p in [MPQCLI_PATH, MPQCLI_FALLBACK]:
        if os.path.isfile(p):
            return p
    return None


def _mpqcli_run(mpqcli: str, *args) -> tuple[bool, str]:
    """Run mpqcli command, return (success, output)."""
    cmd = [mpqcli] + list(args)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        output = r.stdout.strip()
        ok = r.returncode == 0 and "Failed" not in output
        return ok, output
    except Exception as e:
        return False, str(e)


def _patch_txt_x_coords(src_path: str, dst_path: str, x_columns: set) -> int:
    """Read a D2 tab-separated txt, shift X columns by INVENTORY_X_OFFSET, write result."""
    with open(src_path, "rb") as f:
        raw = f.read()
    text = raw.decode("ascii", errors="replace")
    sep = "\r\n" if "\r\n" in text else "\n"
    lines = text.split(sep)
    headers = lines[0].split("\t")
    x_idx = [i for i, h in enumerate(headers) if h in x_columns]

    patched = [lines[0]]
    count = 0
    for line in lines[1:]:
        if not line.strip():
            patched.append(line)
            continue
        fields = line.split("\t")
        for i in x_idx:
            if i < len(fields) and fields[i].strip():
                try:
                    val = int(fields[i])
                    if val != 0:
                        fields[i] = str(val + INVENTORY_X_OFFSET)
                        count += 1
                except ValueError:
                    pass
        patched.append("\t".join(fields))
    os.makedirs(os.path.dirname(dst_path), exist_ok=True)
    with open(dst_path, "wb") as f:
        f.write(sep.join(patched).encode("ascii"))
    return count


def _patch_bin_x_coords(
    src_path: str,
    dst_path: str,
    record_size: int,
    header_bytes: int,
    x_offsets: list[int],
) -> int:
    """Patch X-coordinate DWORDs in a D2 compiled .bin data file."""
    with open(src_path, "rb") as f:
        data = bytearray(f.read())
    num_records = (len(data) - header_bytes) // record_size
    count = 0
    for rec in range(num_records):
        base = header_bytes + rec * record_size
        for off in x_offsets:
            pos = base + off
            if pos + 4 > len(data):
                break
            val = struct.unpack_from("<i", data, pos)[0]
            if val != 0:
                struct.pack_into("<i", data, pos, val + INVENTORY_X_OFFSET)
                count += 1
    os.makedirs(os.path.dirname(dst_path), exist_ok=True)
    with open(dst_path, "wb") as f:
        f.write(data)
    return count


def _merge_sgd2_mpq(game_dir: str) -> bool:
    """Merge SGD2FreeRes.mpq assets into pd2data.mpq using mpqcli."""
    print(f"\n{'=' * 60}")
    print(f"  Merging SGD2FreeRes.mpq into {MPQ_TARGET}")
    print(f"{'=' * 60}")

    mpqcli = _find_mpqcli()
    if mpqcli is None:
        print(f"    FAIL: mpqcli.exe not found")
        return False

    source_mpq = os.path.join(game_dir, "SGD2FreeRes.mpq")
    target_mpq = os.path.join(game_dir, MPQ_TARGET)
    if not os.path.isfile(source_mpq):
        print(f"    SKIP: SGD2FreeRes.mpq not found")
        return True
    if not os.path.isfile(target_mpq):
        print(f"    SKIP: {MPQ_TARGET} not found")
        return True

    import tempfile

    tmp_dir = tempfile.mkdtemp(prefix="d2merge_")

    try:
        # Extract all files from SGD2FreeRes.mpq
        ok, out = _mpqcli_run(
            mpqcli, "extract", source_mpq, "--output", tmp_dir, "--keep"
        )
        if not ok:
            print(f"    FAIL: Could not extract SGD2FreeRes.mpq")
            return False

        # Get list of extracted files
        extracted = []
        for root, dirs, files in os.walk(tmp_dir):
            for fname in files:
                full = os.path.join(root, fname)
                rel = os.path.relpath(full, tmp_dir).replace("/", "\\")
                extracted.append((full, rel))

        print(f"    Extracted {len(extracted)} files from SGD2FreeRes.mpq")

        # Add each file to target MPQ
        added = 0
        for disk_path, archive_path in extracted:
            # Get the directory part for --path
            parts = archive_path.rsplit("\\", 1)
            mpq_dir = parts[0] if len(parts) > 1 else ""

            # Remove existing file (ignore failure if not present)
            _mpqcli_run(mpqcli, "remove", archive_path, target_mpq)

            # Add file
            ok2, _ = _mpqcli_run(
                mpqcli,
                "add",
                disk_path,
                target_mpq,
                "--path",
                mpq_dir,
                "--game",
                "diablo2",
            )
            if ok2:
                added += 1
            else:
                print(f"    WARN: Could not add {archive_path}")

        print(f"    Merged {added}/{len(extracted)} files into {MPQ_TARGET}")
        return True

    except Exception as e:
        print(f"    FAIL: {e}")
        return False
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _patch_mpq_data(game_dir: str) -> bool:
    """Patch inventory and belt grid positions in pd2data.mpq using mpqcli."""
    print(f"\n{'=' * 60}")
    print(f"  Patching MPQ data files (+{INVENTORY_X_OFFSET}px X offset)")
    print(f"{'=' * 60}")

    mpqcli = _find_mpqcli()
    if mpqcli is None:
        print(f"    FAIL: mpqcli.exe not found at {MPQCLI_PATH} or {MPQCLI_FALLBACK}")
        print(f"    Download from: https://github.com/TheGrayDot/mpqcli/releases")
        return False

    mpq_path = os.path.join(game_dir, MPQ_TARGET)
    if not os.path.isfile(mpq_path):
        print(f"    SKIP: {MPQ_TARGET} not found")
        return True

    # Backup MPQ
    backup = mpq_path + BACKUP_SUFFIX
    if not os.path.exists(backup):
        shutil.copy2(mpq_path, backup)
        print(f"    Backed up {MPQ_TARGET}")

    import tempfile

    tmp_dir = tempfile.mkdtemp(prefix="d2mpq_")
    all_ok = True

    try:
        # --- inventory.txt + inventory.bin ---
        print(f"  inventory.txt/bin:")
        inv_txt_src = os.path.join(tmp_dir, "inv_orig.txt")
        inv_bin_src = os.path.join(tmp_dir, "inv_orig.bin")
        inv_txt_dst = os.path.join(tmp_dir, "inventory.txt")
        inv_bin_dst = os.path.join(tmp_dir, "inventory.bin")

        # Extract originals (--keep preserves directory structure)
        _mpqcli_run(
            mpqcli,
            "extract",
            mpq_path,
            "--file",
            "data\\global\\excel\\inventory.txt",
            "--output",
            tmp_dir,
            "--keep",
        )
        _mpqcli_run(
            mpqcli,
            "extract",
            mpq_path,
            "--file",
            "data\\global\\excel\\inventory.bin",
            "--output",
            tmp_dir,
            "--keep",
        )
        # Move extracted files from subdir to flat paths
        extracted_txt = os.path.join(
            tmp_dir, "data", "global", "excel", "inventory.txt"
        )
        extracted_bin = os.path.join(
            tmp_dir, "data", "global", "excel", "inventory.bin"
        )
        if os.path.isfile(extracted_txt):
            shutil.move(extracted_txt, inv_txt_src)
        if os.path.isfile(extracted_bin):
            shutil.move(extracted_bin, inv_bin_src)

        # Patch .txt
        if os.path.isfile(inv_txt_src):
            n = _patch_txt_x_coords(inv_txt_src, inv_txt_dst, INVENTORY_X_COLUMNS)
            print(f"    Shifted {n} X values in inventory.txt")
            _mpqcli_run(
                mpqcli, "remove", "data\\global\\excel\\inventory.txt", mpq_path
            )
            ok, out = _mpqcli_run(
                mpqcli,
                "add",
                inv_txt_dst,
                mpq_path,
                "--path",
                "data\\global\\excel",
                "--game",
                "diablo2",
            )
            print(f"    inventory.txt: {'OK' if ok else 'FAIL'}")
            if not ok:
                all_ok = False

        # Patch .bin (240-byte records, no header, X offsets every 5 DWORDs for left/right)
        if os.path.isfile(inv_bin_src):
            # inventory.bin: 240-byte records, X coords at specific DWORD offsets
            inv_x_offsets = [
                0x04,
                0x08,
                0x18,
                0x1C,
                0x2C,
                0x30,
                0x40,
                0x44,
                0x54,
                0x58,
                0x68,
                0x6C,
                0x7C,
                0x80,
                0x90,
                0x94,
                0xA4,
                0xA8,
                0xB8,
                0xBC,
                0xCC,
                0xD0,
                0xE0,
                0xE4,
            ]
            n = _patch_bin_x_coords(inv_bin_src, inv_bin_dst, 240, 0, inv_x_offsets)
            print(f"    Shifted {n} X values in inventory.bin")
            _mpqcli_run(
                mpqcli, "remove", "data\\global\\excel\\inventory.bin", mpq_path
            )
            ok, out = _mpqcli_run(
                mpqcli,
                "add",
                inv_bin_dst,
                mpq_path,
                "--path",
                "data\\global\\excel",
                "--game",
                "diablo2",
            )
            print(f"    inventory.bin: {'OK' if ok else 'FAIL'}")
            if not ok:
                all_ok = False

        # --- Belts.txt + belts.bin ---
        print(f"  Belts.txt/bin:")
        belt_txt_src = os.path.join(tmp_dir, "belt_orig.txt")
        belt_bin_src = os.path.join(tmp_dir, "belt_orig.bin")
        belt_txt_dst = os.path.join(tmp_dir, "Belts.txt")
        belt_bin_dst = os.path.join(tmp_dir, "belts.bin")

        # Clean extract subdir
        shutil.rmtree(os.path.join(tmp_dir, "data"), ignore_errors=True)

        _mpqcli_run(
            mpqcli,
            "extract",
            mpq_path,
            "--file",
            "data\\global\\excel\\Belts.txt",
            "--output",
            tmp_dir,
            "--keep",
        )
        _mpqcli_run(
            mpqcli,
            "extract",
            mpq_path,
            "--file",
            "data\\global\\excel\\belts.bin",
            "--output",
            tmp_dir,
            "--keep",
        )
        extracted_txt = os.path.join(tmp_dir, "data", "global", "excel", "Belts.txt")
        extracted_bin = os.path.join(tmp_dir, "data", "global", "excel", "belts.bin")
        if os.path.isfile(extracted_txt):
            shutil.move(extracted_txt, belt_txt_src)
        if os.path.isfile(extracted_bin):
            shutil.move(extracted_bin, belt_bin_src)

        # Patch .txt
        if os.path.isfile(belt_txt_src):
            n = _patch_txt_x_coords(belt_txt_src, belt_txt_dst, BELT_X_COLUMNS)
            print(f"    Shifted {n} X values in Belts.txt")
            _mpqcli_run(mpqcli, "remove", "data\\global\\excel\\Belts.txt", mpq_path)
            ok, out = _mpqcli_run(
                mpqcli,
                "add",
                belt_txt_dst,
                mpq_path,
                "--path",
                "data\\global\\excel",
                "--game",
                "diablo2",
            )
            print(f"    Belts.txt: {'OK' if ok else 'FAIL'}")
            if not ok:
                all_ok = False

        # Patch .bin (4-byte header, 264-byte records, box data starts at record+8)
        if os.path.isfile(belt_bin_src):
            # belts.bin: 4-byte header, 264-byte records
            # Each record: 4(pad) + 4(numboxes) + 16 boxes * 16 bytes
            # Each box: left(4) + right(4) + top(4) + bottom(4)
            # X offsets within each box: 0 (left) and 4 (right)
            belt_x_offsets = []
            for box in range(16):
                box_base = 8 + box * 16  # boxes start at record offset 8
                belt_x_offsets.append(box_base + 0)  # left
                belt_x_offsets.append(box_base + 4)  # right
            n = _patch_bin_x_coords(belt_bin_src, belt_bin_dst, 264, 4, belt_x_offsets)
            print(f"    Shifted {n} X values in belts.bin")
            _mpqcli_run(mpqcli, "remove", "data\\global\\excel\\belts.bin", mpq_path)
            ok, out = _mpqcli_run(
                mpqcli,
                "add",
                belt_bin_dst,
                mpq_path,
                "--path",
                "data\\global\\excel",
                "--game",
                "diablo2",
            )
            print(f"    belts.bin: {'OK' if ok else 'FAIL'}")
            if not ok:
                all_ok = False

        if all_ok:
            print(f"    SUCCESS: All MPQ data files patched")
        return all_ok

    except Exception as e:
        print(f"    FAIL: {e}")
        return False
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _OLD_find_stormlib() -> str | None:
    """Find a 32-bit StormLib.dll for MPQ operations."""
    for p in STORMLIB_SEARCH_PATHS:
        if os.path.isfile(p):
            return p
    return None


def _patch_inventory_data(game_dir: str) -> bool:
    """Extract inventory.txt from MPQs, shift X coords, re-inject into all copies."""
    print(f"\n{'=' * 60}")
    print(f"  Patching inventory grid positions (+{INVENTORY_X_OFFSET}px X offset)")
    print(f"{'=' * 60}")

    # Patch all MPQs that contain inventory.txt
    all_ok = True
    for mpq_name in INVENTORY_MPQS:
        target_mpq = os.path.join(game_dir, mpq_name)
        if not os.path.isfile(target_mpq):
            continue
        print(f"  Targeting: {mpq_name}")
        if not _patch_inventory_in_mpq(game_dir, mpq_name):
            all_ok = False
    return all_ok


def _patch_inventory_in_mpq(game_dir: str, mpq_name: str) -> bool:
    """Patch inventory.txt in a single MPQ file."""
    target_mpq = os.path.join(game_dir, mpq_name)
    if not os.path.isfile(target_mpq):
        print(f"    SKIP: {mpq_name} not found")
        return True

    # Backup the MPQ before modifying
    backup = target_mpq + BACKUP_SUFFIX
    if not os.path.exists(backup):
        shutil.copy2(target_mpq, backup)
        print(f"    Backed up {mpq_name} -> {os.path.basename(backup)}")

    stormlib = _find_stormlib()
    if stormlib is None or not os.path.isfile(PS32_PATH):
        print(f"    FAIL: StormLib or 32-bit PowerShell not available")
        return False

    import tempfile

    tmp_dir = tempfile.mkdtemp(prefix="d2inv_")
    inv_archive = r"data\global\excel\inventory.txt"
    inv_extracted = os.path.join(tmp_dir, "inventory.txt")
    inv_patched = os.path.join(tmp_dir, "inventory_patched.txt")

    # Build PowerShell script to extract, patch, and re-inject
    ps_script = os.path.join(tmp_dir, "patch_inv.ps1")
    with open(ps_script, "w") as f:
        f.write(
            f"""$env:PATH = "{os.path.dirname(stormlib)};" + $env:PATH
Copy-Item "{stormlib}" "$env:TEMP\\StormLib.dll" -Force
$env:PATH = "$env:TEMP;" + $env:PATH

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class SLib {{
    [DllImport("StormLib.dll", CharSet=CharSet.Ansi, SetLastError=true)]
    public static extern bool SFileOpenArchive(string n, uint p, uint f, out IntPtr h);
    [DllImport("StormLib.dll")] public static extern bool SFileCloseArchive(IntPtr h);
    [DllImport("StormLib.dll", CharSet=CharSet.Ansi)]
    public static extern bool SFileExtractFile(IntPtr h, string s, string d, uint scope);
    [DllImport("StormLib.dll", CharSet=CharSet.Ansi)]
    public static extern bool SFileAddFileEx(IntPtr h, string fn, string an, uint fl, uint c1, uint c2);
    [DllImport("StormLib.dll", CharSet=CharSet.Ansi)]
    public static extern bool SFileRemoveFile(IntPtr h, string fn, uint scope);
    [DllImport("StormLib.dll")]
    public static extern bool SFileSetMaxFileCount(IntPtr h, uint max);
    [DllImport("StormLib.dll")]
    public static extern bool SFileFlushArchive(IntPtr h);
    [DllImport("StormLib.dll")]
    public static extern uint SFileGetMaxFileCount(IntPtr h);
}}
'@

# Extract
$h = [IntPtr]::Zero
$ok = [SLib]::SFileOpenArchive("{target_mpq}", 0, 256, [ref]$h)
if (-not $ok) {{ Write-Host "EXTRACT_FAILED"; exit 1 }}
[SLib]::SFileExtractFile($h, "{inv_archive}", "{inv_extracted}", 0) | Out-Null
[SLib]::SFileCloseArchive($h) | Out-Null

if (-not (Test-Path "{inv_extracted}")) {{ Write-Host "EXTRACT_FAILED"; exit 1 }}
Write-Host "EXTRACTED"

# Re-inject patched file
$ok = [SLib]::SFileOpenArchive("{target_mpq}", 0, 0, [ref]$h)
if (-not $ok) {{ Write-Host "OPEN_WRITE_FAILED"; exit 1 }}

$max = [SLib]::SFileGetMaxFileCount($h)
[SLib]::SFileSetMaxFileCount($h, $max + 5) | Out-Null
[SLib]::SFileRemoveFile($h, "{inv_archive}", 0) | Out-Null
$ok = [SLib]::SFileAddFileEx($h, "{inv_patched}", "{inv_archive}", 512, 2, 2)
if ($ok) {{ Write-Host "INJECTED" }} else {{ Write-Host "INJECT_FAILED" }}
[SLib]::SFileFlushArchive($h) | Out-Null
[SLib]::SFileCloseArchive($h) | Out-Null
"""
        )

    try:
        # Step 1: Extract inventory.txt
        result = subprocess.run(
            [PS32_PATH, "-ExecutionPolicy", "Bypass", "-File", ps_script],
            capture_output=True,
            text=True,
            timeout=30,
        )

        if "EXTRACT_FAILED" in result.stdout:
            print(f"    FAIL: Could not extract inventory.txt from MPQ")
            return False

        if not os.path.isfile(inv_extracted):
            print(f"    FAIL: inventory.txt not extracted")
            return False

        # Step 2: Patch the X coordinates
        with open(inv_extracted, "r") as f:
            lines = f.readlines()

        headers = lines[0].rstrip("\r\n").split("\t")
        x_col_indices = [i for i, h in enumerate(headers) if h in INVENTORY_X_COLUMNS]

        patched_lines = [lines[0]]  # header unchanged
        patched_count = 0
        for line in lines[1:]:
            if not line.strip():
                patched_lines.append(line)
                continue
            fields = line.rstrip("\r\n").split("\t")
            for idx in x_col_indices:
                if idx < len(fields) and fields[idx].strip():
                    try:
                        val = int(fields[idx])
                        fields[idx] = str(val + INVENTORY_X_OFFSET)
                        patched_count += 1
                    except ValueError:
                        pass
            patched_lines.append("\t".join(fields) + "\r\n")

        with open(inv_patched, "w", newline="") as f:
            f.writelines(patched_lines)

        rows = len(lines) - 1
        print(
            f"    Shifted {patched_count} X values across {rows} rows by +{INVENTORY_X_OFFSET}px"
        )

        # Step 3: Re-inject into MPQ (re-run the PS script which now does inject)
        result2 = subprocess.run(
            [PS32_PATH, "-ExecutionPolicy", "Bypass", "-File", ps_script],
            capture_output=True,
            text=True,
            timeout=30,
        )

        if "INJECTED" in result2.stdout:
            print(
                f"    SUCCESS: inventory.txt patched and re-injected into {MPQ_MERGE_TARGET}"
            )
            return True
        else:
            print(f"    FAIL: Could not inject patched inventory.txt")
            for line in result2.stdout.strip().split("\n"):
                print(f"    PS: {line}")
            return False

    except Exception as e:
        print(f"    FAIL: {e}")
        return False
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _merge_mpq(game_dir: str) -> bool:
    """Merge D2MultiRes.mpq assets into patch_d2.mpq using 32-bit PowerShell + StormLib."""
    print(f"\n{'=' * 60}")
    print(f"  Merging {MPQ_MERGE_SOURCE} into {MPQ_MERGE_TARGET}")
    print(f"{'=' * 60}")

    source_mpq = os.path.join(game_dir, MPQ_MERGE_SOURCE)
    target_mpq = os.path.join(game_dir, MPQ_MERGE_TARGET)

    if not os.path.isfile(source_mpq):
        print(f"    SKIP: {MPQ_MERGE_SOURCE} not found")
        return True
    if not os.path.isfile(target_mpq):
        print(f"    SKIP: {MPQ_MERGE_TARGET} not found")
        return True

    # Backup target MPQ
    backup = target_mpq + BACKUP_SUFFIX
    if not os.path.exists(backup):
        shutil.copy2(target_mpq, backup)
        print(f"    Backed up {MPQ_MERGE_TARGET} -> {os.path.basename(backup)}")
    else:
        # Restore from backup first (clean merge)
        shutil.copy2(backup, target_mpq)
        print(f"    Restored {MPQ_MERGE_TARGET} from backup")

    # Check prerequisites
    if not os.path.isfile(PS32_PATH):
        print(f"    FAIL: 32-bit PowerShell not found at {PS32_PATH}")
        return False

    stormlib = _find_stormlib()
    if stormlib is None:
        print(f"    FAIL: StormLib.dll not found")
        return False

    if not os.path.isfile(MPQ_MERGE_SCRIPT):
        print(f"    FAIL: mpq_merge.ps1 not found at {MPQ_MERGE_SCRIPT}")
        return False

    # Run the merge via 32-bit PowerShell
    cmd = [
        PS32_PATH,
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        MPQ_MERGE_SCRIPT,
        "-SourceMpq",
        source_mpq,
        "-TargetMpq",
        target_mpq,
        "-StormLibPath",
        stormlib,
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        for line in result.stdout.strip().split("\n"):
            if line.strip():
                print(f"    {line.strip()}")
        if result.returncode != 0:
            print(f"    FAIL: MPQ merge returned {result.returncode}")
            if result.stderr:
                for line in result.stderr.strip().split("\n")[:5]:
                    print(f"    ERR: {line.strip()}")
            return False
        print(f"    SUCCESS: MPQ merge complete")
        return True
    except subprocess.TimeoutExpired:
        print(f"    FAIL: MPQ merge timed out")
        return False
    except Exception as e:
        print(f"    FAIL: {e}")
        return False


def _restore_sgd2_dlls(game_dir: str) -> None:
    """Re-enable SGD2 DLLs and MPQ (for --restore mode)."""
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

    # Also restore SGD2FreeRes.mpq
    mpq_name = "SGD2FreeRes.mpq"
    for entry in os.listdir(game_dir):
        if entry.lower() == mpq_name.lower() + ".disabled":
            disabled = os.path.join(game_dir, entry)
            target = os.path.join(game_dir, mpq_name)
            if os.path.exists(target):
                os.remove(target)
            os.rename(disabled, target)
            print(f"    OK   Restored {mpq_name}")
            break


def main() -> int:
    parser = argparse.ArgumentParser(
        description="1.13c 1068x600 widescreen patcher with integrated display-fix"
    )
    parser.add_argument("game_dir", help="Path to Diablo II 1.13c directory")
    parser.add_argument("--verify", action="store_true", help="Verify instead of patch")
    parser.add_argument("--dll", help="Patch/verify single DLL")
    parser.add_argument(
        "--restore",
        action="store_true",
        help="Restore vanilla DLLs and re-enable SGD2 DLLs",
    )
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
        # Restore all modified MPQs from backups
        for mpq_name in [MPQ_TARGET, "patch_d2.mpq"]:
            mpq_path = os.path.join(args.game_dir, mpq_name)
            mpq_backup = mpq_path + BACKUP_SUFFIX
            if os.path.exists(mpq_backup):
                shutil.copy2(mpq_backup, mpq_path)
                print(f"    OK   Restored {mpq_name}")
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

    # Step 4: Merge SGD2FreeRes.mpq into pd2data.mpq (UI panel assets)
    if not args.verify and not args.dll:
        if not _merge_sgd2_mpq(args.game_dir):
            success = False

    # Step 5: Patch MPQ data files (inventory + belt grid positions)
    if not args.verify and not args.dll:
        if not _patch_mpq_data(args.game_dir):
            success = False

    if not args.verify:
        print(f"\n{'=' * 60}")
        if success:
            print(f"  All patches applied - fixed {TARGET_W}x{TARGET_H}")
            print(f"  SGD2FreeRes.dll + SGD2FreeDisplayFix.dll disabled")
            print(f"  D2MultiRes.mpq merged into patch_d2.mpq")
            print(f"  d2gl.json + ddraw.ini updated")
        else:
            print("  Some steps failed. Check output above.")
        print(f"{'=' * 60}")

    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
