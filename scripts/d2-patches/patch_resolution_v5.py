"""Permanently patch Diablo II 1.13c for fixed 1280x720 widescreen.

Glide-only renderer — forces 3Dfx/Glide mode (D2Glide + D2GL).
Complete replacement for SGD2FreeRes.dll and SGD2FreeDisplayFix.dll:
  1. Patches DLL binaries (D2Client, D2gfx, D2Glide, glide3x)
  2. Disables unused renderers (D2DDraw, D2Direct3D, D2Gdi)
  3. Forces Glide/3Dfx renderer via registry
  4. Merges SGD2FreeRes.mpq assets into pd2data.mpq
  5. Updates config files (d2gl.json, ddraw.ini)
  6. Patches inventory/belt grid positions in pd2data.mpq

Requires: pefile, mpqcli.exe (for MPQ operations)

Usage:
    python patch_resolution_v5.py C:\\Diablo2\\ProjectD2_dlls_removed
    python patch_resolution_v5.py --verify C:\\Diablo2\\ProjectD2_dlls_removed
    python patch_resolution_v5.py --restore C:\\Diablo2\\ProjectD2_dlls_removed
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

# Dual-resolution constants
# Mode 0: widescreen from 640x480 baseline
MODE0_W = 1068
MODE0_H = 600
MODE0_SHIFT_X = (MODE0_W - 640) // 2  # 214
MODE0_SHIFT_Y = -((MODE0_H - 480) // 2)  # -60

# Mode 2: widescreen from 800x600 baseline
MODE2_W = 1280
MODE2_H = 720
MODE2_SHIFT_X = (MODE2_W - 640) // 2  # 320
MODE2_SHIFT_Y = -((MODE2_H - 480) // 2)  # -120

# Legacy aliases (max resolution for buffer sizing, .data defaults, etc.)
TARGET_W = MODE2_W
TARGET_H = MODE2_H
SHIFT_X = MODE2_SHIFT_X
SHIFT_Y = MODE2_SHIFT_Y

TARGET_DLLS = [
    "D2Client.dll",
    "D2gfx.dll",
    "D2Glide.dll",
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
    # Dual-resolution: mode 2 = 1280x720, mode 0 = 1068x600
    BytePatch(0x10E09, "b820030000", "b800050000", "Res mode 2 width: 800->1280"),
    BytePatch(0x10E19, "58020000", "d0020000", "Res mode 2 height: 600->720"),
    BytePatch(0x10E29, "b880020000", "b82c040000", "Res mode 0 width: 640->1068"),
    BytePatch(0x10E39, "e0010000", "58020000", "Res mode 0 height: 480->600"),
    BytePatch(0x10E43, "00000000", "01000000", "Res mode 0 ArrangeMode: 0->1"),
    BytePatch(0x10DF5, "3bf00f8489000000", "9090909090909090", "NOP early-exit check"),
    # NOTE: Removed "Force mode 0 into mode 2 code path" (0x10E02) — each mode
    # now takes its own branch for dual-resolution support.
    BytePatch(0x45219, "b880020000", "b82c040000", "Fallback width: 640->1068"),
    BytePatch(0x4522A, "e0010000", "58020000", "Fallback height: 480->600"),
    BytePatch(0x4523F, "b8010000", "30020000", "Fallback sec height: 440->560"),
    BytePatch(0x45332, "b820030000", "b800050000", "Fallback mode 2 width: 800->1280"),
    BytePatch(0x45344, "58020000", "d0020000", "Fallback mode 2 height: 600->720"),
    BytePatch(0x4535D, "30020000", "a8020000", "Fallback mode 2 sec height: 560->680"),
    BytePatch(0xDBC48, "80020000", "00050000", ".data ScreenSizeX: 640->1280 (safe max)"),
    BytePatch(0xDBC4C, "e0010000", "d0020000", ".data ScreenSizeY: 480->720 (safe max)"),
    # Force 800BorderFrame panel borders to render in any resolution mode
    # RenderGamePanelUI checks GetGameState()==2 before drawing borders
    # NOP the JNZ to always render panel borders (enables 800BorderFrame)
    BytePatch(
        0x2926A, "7528", "9090", "Force panel border rendering (NOP mode 2 check)"
    ),
    # ── Flush-to-edge panel positioning ──────────────────────────────────
    # Panels flush to screen edges: left panel at x=0, right at screenWidth-320.
    # Camera shift when panel opens: fixed ±160 (half panel width) instead
    # of ±screenWidth/4. Viewport rect: left=0/320, right=screenWidth-320/screenWidth.
    #
    # Camera centering fix — TWO patches:
    # 1. RenderGameFrame: always use full screenWidth for camera X computation
    #    (applied by apply_camera_fix with reloc entry)
    # 2. ConfigureViewportClippingRectangle: force rect+4.left = 0 always.
    #    ProcessUIStateChange and 80+ callers set narrower rect bounds when
    #    panels open. By zeroing the left param inside the function, all
    #    callers get left=0 regardless of what they pass.
    # Force rect+4 to full width in ConfigureViewportClippingRectangle.
    # Replace the SetRect param setup (14 bytes) to always use:
    # bottom=original, right=1068 (MODE0_W), top=0, left=0
    # Original: PUSH EAX; MOV EAX,[ESP+14]; PUSH ECX; PUSH EDX; PUSH EAX; LEA; PUSH; CALL
    # New:      PUSH EAX; PUSH 1068; PUSH EDX; PUSH EDX; LEA ECX,[ESI+4]; PUSH ECX; CALL EBX
    BytePatch(0x8A4DD, "508b4424145152508d4e0451ffd3",
              "50682c04000052528d4e0451ffd3",
              "Force rect+4 to full width (left=0, right=1068)"),
    # Isometric viewport offset: skip mode 2/3 overwrites of _DAT_6fbc9958.
    # Also zero DAT_6fbcc418 (sprite/unit camera shift) which is set by 80+
    # writers. This is the only place that runs every frame where we can
    # force it to 0 before rendering.
    BytePatch(0x3F872,
              "7516a148bcb86f992bc2d1f82da0000000a35899bc6feb0f83f803750ac7055899bc6f00000000",
              # MOV [DAT_6fbcc418], 0 (10 bytes) — zero sprite camera shift
              # JMP continue (2 bytes, EB 1B)
              # NOP padding (27 bytes)
              "c70518c4bc6f00000000eb1b" + "90" * 27,
              "Zero sprite camera shift + skip isometric offset overrides"),
    # Disable the shift value being sent to D2Gfx: SetPaletteValue is a thunk
    # to D2Gfx Ordinal_10006 which stores the shift amount. The rendering
    # pipeline reads it back to offset the isometric camera. Replace with RET.
    BytePatch(0xD1B0, "ff2514ecb76f", "c39090909090",
              "Disable SetPaletteValue (camera shift to D2Gfx)"),
    # Second switch — viewport rect computation:
    # Replace screenWidth/4 computation with fixed 320 (panel width)
    BytePatch(
        0x3FFEF,
        "8bc19983e20303c2c1f802",
        "b840010000909090909090",
        "Viewport rect: screenW/4 -> 320 (panel width)",
    ),
    # Mode 1 (right panel): NOP the SUB so right bound stays at full screenW.
    # XOR EAX,EAX so left = 0 (already patched from NEG EAX).
    BytePatch(0x40009, "2bc8", "9090", "Viewport mode 1 right: keep full screenW"),
    BytePatch(0x4000B, "f7d8", "33c0", "Viewport mode 1 left: -screenW/4 -> 0"),
    # Mode 2 (left panel): XOR EAX,EAX so left = 0 (render under left panel too).
    # ECX stays at screenW (ADD was already NOPed).
    BytePatch(0x4000F, "03c8", "33c0", "Viewport mode 2 left: 320 -> 0 (full width)"),
]

# ── D2gfx patches ────────────────────────────────────────────────────────

D2GFX_PATCHES = [
    # Screen_InitializeViewportCoords: skip mode 1/2 width adjustments.
    # In vanilla, mode 1 halves the rendering width and mode 2 shifts the
    # left bound to center. With flush-to-edge panels, we want full-width
    # rendering for all modes — panels are drawn ON TOP.
    BytePatch(0x8983, "750b", "eb19",
              "Skip mode 1/2 viewport width adjustment (full width always)"),
    # Dual-resolution: mode 0 = 1068x600, mode 2 = 1280x720
    BytePatch(0x7FEA, "80020000", "2c040000", "GetDisplaySize mode 0 W: 640->1068"),
    BytePatch(0x7FF0, "e0010000", "58020000", "GetDisplaySize mode 0 H: 480->600"),
    BytePatch(0x8001, "20030000", "00050000", "GetDisplaySize mode 2 W: 800->1280"),
    BytePatch(0x8007, "58020000", "d0020000", "GetDisplaySize mode 2 H: 600->720"),
    # Width validation — all >= comparisons, set to min mode width (1068)
    BytePatch(0x8142, "20030000", "2c040000", "EnumDisplayModes cap 1: 800->1068"),
    BytePatch(0x83F1, "20030000", "2c040000", "EnumDisplayModes cap 2: 800->1068"),
    BytePatch(0x8748, "20030000", "2c040000", "Screen width check: 800->1068"),
    BytePatch(0x8751, "20030000", "2c040000", "Min width fallback: 800->1068"),
    BytePatch(0x876C, "20030000", "2c040000", "Screen width gate: 800->1068"),
]

# ── Display fix targets (renderer DLLs) ──────────────────────────────────

DISPLAY_FIX_TARGETS = {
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
    "d2glide.dll": [
        # Dual-resolution: keep original enum values (7 for mode 0, 8 for mode 2).
        # D2GL's grSstWinOpen enum cases are patched directly to the target
        # dimensions (enum 7→1068x600, enum 8→1280x720). No 0xFF hack needed.
        #
        # D2Glide tile rendering: skip mode 1/2 viewport width adjustments.
        # RenderIsometricTile and RenderFloorTileIsometric both reduce the
        # visible width by width/4 for modes 1/2. With flush-to-edge panels,
        # we render full width and draw panels ON TOP.
        BytePatch(0x62C5, "750a", "eb1b",
                  "RenderIsometricTile: skip mode 1/2 width clip (full width)"),
        BytePatch(0x6AD6, "750a", "eb1b",
                  "RenderFloorTileIsometric: skip mode 1/2 width clip (full width)"),
        # D2Glide internal viewport dimensions (DAT_6f865a68 / DAT_6f865b04).
        # Set in OpenGlideWindow before grSstWinOpen. Used by every D2Glide
        # rendering function for tile/sprite clipping (RenderIsometricTile,
        # ClipSpriteToViewport, RenderSpriteWithAlpha, etc.). Must match the
        # actual D2GL render target size or tiles/sprites are culled.
        BytePatch(0xDCDB, "80020000", "2c040000", "Viewport width mode 0: 640->1068"),
        BytePatch(0xDCE5, "e0010000", "58020000", "Viewport height mode 0: 480->600"),
        BytePatch(0xDCFC, "20030000", "00050000", "Viewport width mode 2: 800->1280"),
        BytePatch(0xDD06, "58020000", "d0020000", "Viewport height mode 2: 600->720"),
        # InitializeTextureCaches fallback path: NOP the width/height check
        # by patching the comparison values to match our mode 2 resolution.
        # The fallback (DAT_6f867b44==0) checks width==800 && height==600;
        # if it fails, ALL cache init is skipped causing a crash.
        BytePatch(0xDAFB, "20030000", "00050000", "TexCache width check: 800->1280"),
        BytePatch(0xDB0B, "58020000", "d0020000", "TexCache height check: 600->720"),
        # BinkCopyToBuffer dest_height fix for Glide mode:
        # ProcessBinkVideoFrame passes bink->Height (480) as dest_height
        # but the Glide LFB is screen_height (720) tall after D2GL buffer patches.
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
    # glide3x.dll is D2GL — an OpenGL wrapper intercepting Glide API calls.
    # Strategy C: Instead of patching grSstWinOpen's enum case values (which
    # misses downstream hardcoded sizes like textures and shaders), we use
    # D2GL's built-in custom-size mechanism:
    #   1. Pre-set DAT_102b04ec/DAT_102b04f0 to 1280x720 in the global init
    #      function (FUN_10031c60), so when grSstWinOpen's else-branch checks
    #      DAT_102b04ec != 0, it reads our dimensions and logs
    #      "Applying custom size."
    #   2. D2Glide passes enum 0xFF (patched above), which doesn't match any
    #      known enum (7/8/0xC), forcing grSstWinOpen into the else-branch.
    #   3. grSstWinOpen then sets DAT_102b04e4=1280, DAT_102b04e8=720 (game
    #      size globals), and FUN_10057790 dynamically creates GL render
    #      targets at the correct 1280x720 dimensions.
    "glide3x.dll": [
        # Dual-resolution: patch grSstWinOpen's enum 7 and enum 8 cases directly.
        # Enum 7 (mode 0): 640x480 -> 1068x600
        # Enum 8 (mode 2): 800x600 -> 1280x720
        # No custom-size hack needed — D2GL's native per-enum handling does the work.
        BytePatch(0xB73B5, "80020000", "2c040000", "grSstWinOpen enum 7 W: 640->1068"),
        BytePatch(0xB73BA, "e0010000", "58020000", "grSstWinOpen enum 7 H: 480->600"),
        BytePatch(0xB73C6, "20030000", "00050000", "grSstWinOpen enum 8 W: 800->1280"),
        BytePatch(0xB73CB, "58020000", "d0020000", "grSstWinOpen enum 8 H: 600->720"),
        # grLfbLock/grLfbUnlock LFB software buffer sizing.
        # D2GL allocates a fixed buffer for CPU rendering (Bink video).
        # Size for max resolution (1280x720@16bpp = 0x1C2000 bytes).
        # Stride stays at 0xA00 (1280*2) — works for both modes since
        # 1068 < 1280 stride. Mode 0's 1068x600 fits within the buffer.
        BytePatch(
            0xB3365, "00c01200", "00201c00", "grLfbLock malloc: 0x12C000->0x1C2000"
        ),
        BytePatch(
            0xB338F, "00c01200", "00201c00", "grLfbLock memset: 0x12C000->0x1C2000"
        ),
        BytePatch(
            0xB33D7, "00c01200", "00201c00", "grLfbUnlock memcpy: 0x12C000->0x1C2000"
        ),
        BytePatch(
            0xB33DE, "8002e001", "0005d002", "grLfbUnlock dims: 640x480->1280x720"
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
    # Flush-to-edge screen shift: X=0 for both modes (panels at edges).
    # Y is mode-dependent: mode 2 = -140, mode 0 = -80.
    # Positions panel backgrounds ~10px from top (matching MPQ item Y shift).
    # -140 exceeds signed byte range, so mode 2 uses PUSH imm32 (5 bytes).
    #   MOV [shift_x], EBX       ; 89 1D A0 B9 BC 6F (6) shift_x = 0
    #   CMP EAX, 2               ; 83 F8 02           (3) check mode
    #   JNZ mode0                ; 75 07              (2) -> offset 18
    #   PUSH -140                ; 68 74 FF FF FF     (5) mode 2 shift_y
    #   JMP common               ; EB 02              (2) -> offset 20
    # mode0:                     ;                    offset 18
    #   PUSH -80                 ; 6A B0              (2) mode 0 shift_y
    # common:                    ;                    offset 20
    #   POP EAX                  ; 58                 (1)
    #   MOV [shift_y], EAX       ; A3 A4 B9 BC 6F    (5) addr at offset 22
    #   NOP * 13                 ; 90 * 13            (13) pad to 39 bytes
    # XOR EAX,EAX; MOV [shift_x], EAX; MOV [shift_y], EAX; NOP*27
    # Explicitly zeros both shifts (EBX may not be 0 at this point)
    "31c0a3a0b9bc6fa3a4b9bc6f" + "90" * 27,
    "Screen shift: all zero (test - no shift at all)",
)

SCREEN_SHIFT_RELOC_PAGE = 0xC3000
# XOR EAX,EAX (2 bytes) + MOV [shift_x], EAX (5 bytes, addr at offset 3)
# + MOV [shift_y], EAX (5 bytes, addr at offset 8)
# shift_x addr at RVA 0xC39F9, page offset 0x9F9
# shift_y addr at RVA 0xC39FE, page offset 0x9FE
SCREEN_SHIFT_RELOC_CHANGES = [
    (0x9FD, 0x9F9),  # shift_x (offset 3)
    (0xA07, 0x9FE),  # shift_y (offset 8)
    (0xA13, 0x9F9),  # duplicate of shift_x
    (0xA19, 0x9FE),  # duplicate of shift_y
]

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

# ── Dual-panel viewport (rendering only) ────────────────────────────────
# When both panels are open (mode 3), keep the game world rendering in
# the viewport gap between panels. NOP the 5 rendering skip JEs.
# Click interaction in the gap is deferred — requires D2Win investigation.
DUAL_PANEL_SKIP_NOPS = [
    BytePatch(0x44368, "740a", "9090", "Mode 3 skip: RenderGameFrame (world)"),
    BytePatch(0x8B0F8, "740c", "9090", "Mode 3 skip: render orchestrator"),
    BytePatch(0xC01E7, "743c", "9090", "Mode 3 skip: entity rendering"),
    BytePatch(0xC3A9A, "7405", "9090", "Mode 3 skip: UI pipeline (automap)"),
    BytePatch(0xC3D5D, "740a", "9090", "Mode 3 skip: UI pipeline (ground items)"),
]

# Patch SetViewportModeAndFadeState's mode 3 case to set up viewport rect
# (same as mode 0) instead of zeroing interaction globals.
DUAL_PANEL_PATCH = BytePatch(
    0x40027,
    "a1189eba6f8b35c4c3bc6f5733d2e896a40400893ddcc3bc6f893de0c3bc6f893df8c3bc6f893dfcc3bc6f",
    "c70514c4bc6f00000000a1189eba6f8b35c4c3bc6f5733d2e88ca40400" + "90" * 14,
    "Dual-panel viewport: mode 3->0 (keep viewport rendering)",
)
DUAL_PANEL_RELOC_PAGE = 0x40000
DUAL_PANEL_RELOC_CHANGES = [
    (0x028, 0x029), (0x02E, 0x032), (0x03C, 0x038),
    (0x042, 0x029), (0x048, 0x032), (0x04E, 0x038),
]

# ── Menu background ──────────────────────────────────────────────────────

D2CLIENT_RIGHT_BG_RVA = 0x270F1
D2CLIENT_LEFT_BG_RVA = 0x271ED
D2CLIENT_RIGHT_BG_ORIG = "5733c0506a"
D2CLIENT_LEFT_BG_ORIG = "576a056aff"
D2CLIENT_DRAW_PANEL_RVA = 0xD096

# Border frame segment X positions for flush-to-edge at 1068x600.
# Right panel at x=748 (1068-320), left panel at x=0.
# Offsets from panel start: right = +0/+144/+313, left = +0/+256.
MENU_BG_RIGHT_X0 = 0x2EC  # 748 (right panel start)
MENU_BG_RIGHT_X1 = 0x37C  # 892 (748 + 144)
MENU_BG_RIGHT_X2 = 0x425  # 1061 (748 + 313)
MENU_BG_LEFT_X0 = -80     # Left border shifted left 80px, right edge at panel edge (~320)
MENU_BG_LEFT_X1 = 176     # -80 + 256 = 176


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
    print(
        "    OK   Reloc entries updated (flush-to-edge: shift 0/0)"
    )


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
    code += b"\x68" + struct.pack("<i", MENU_BG_LEFT_X0)
    code += bytes.fromhex("8d44241850897c245c897c241c")
    _append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_RVA)
    code += bytes.fromhex("576a056aff6a3f")
    code += b"\x68" + struct.pack("<i", MENU_BG_LEFT_X1)
    code += bytes.fromhex("8d4c241851c744241c01000000")
    _append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_RVA)
    code += bytes.fromhex("576a056aff68e4010000")
    code += b"\x68" + struct.pack("<i", MENU_BG_LEFT_X0)
    code += bytes.fromhex("8d54241852c744241c02000000")
    _append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_RVA)
    code += bytes.fromhex("576a056aff6829020000")
    code += b"\x68" + struct.pack("<i", MENU_BG_LEFT_X0)
    code += bytes.fromhex("8d44241850c744241c03000000")
    _append_rel_call(code, stub_rva, D2CLIENT_DRAW_PANEL_RVA)
    code += bytes.fromhex("576a056aff6829020000")
    code += b"\x68" + struct.pack("<i", MENU_BG_LEFT_X1)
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


def apply_dual_panel_viewport(ed: PEEditor) -> None:
    """Patch mode 3 (both panels open) to keep viewport rendering active."""
    apply_patches(ed, DUAL_PANEL_SKIP_NOPS)
    p = DUAL_PANEL_PATCH
    ed.expect_hex(p.rva, p.orig_hex, p.desc)
    ed.write_at(p.rva, bytes.fromhex(p.new_hex))
    print(f"    OK   {p.desc}")
    for old_off, new_off in DUAL_PANEL_RELOC_CHANGES:
        ed.modify_reloc_entry(DUAL_PANEL_RELOC_PAGE, old_off, new_off)
    print("    OK   Dual-panel reloc entries updated")


def apply_camera_fix(ed: PEEditor) -> None:
    """Fix camera centering: always use full screen width instead of rect+4 bounds."""
    rva = 0x44270
    orig = "8bc52bc7992bc2d1f82bc8"
    new = "a1149eba6fd1f82bc89090"
    ed.expect_hex(rva, orig, "Camera X width computation")
    ed.write_at(rva, bytes.fromhex(new))
    # Add reloc entry for g_dwScreenWidthAlt address at RVA 0x44271
    ed.add_reloc_entries([rva + 1])
    print("    OK   Camera centering: always use full screen width")


def patch_d2client(ed: PEEditor) -> None:
    apply_patches(ed, D2CLIENT_PATCHES)
    apply_screen_shift(ed)
    apply_camera_fix(ed)
    apply_menu_backgrounds(ed)
    apply_click_through(ed, CLICK_THROUGH_PATCHES)
    apply_dual_panel_viewport(ed)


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
                + [SCREEN_SHIFT_BAILOUT, SCREEN_SHIFT_BODY, DUAL_PANEL_PATCH]
                + CLICK_THROUGH_PATCHES
                + DUAL_PANEL_SKIP_NOPS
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
    "D2DDraw.dll",
    "D2Direct3D.dll",
    "D2Gdi.dll",
]


def _disable_sgd2_dlls(game_dir: str) -> None:
    """Disable SGD2 DLLs and unused renderers by renaming to .disabled."""
    print(f"\n{'=' * 60}")
    print(f"  Disabling SGD2 DLLs and unused renderers")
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


def _force_glide_renderer(game_dir: str) -> None:
    """Force Diablo II to use Glide/3Dfx renderer via registry."""
    print(f"\n{'=' * 60}")
    print(f"  Forcing Glide/3Dfx renderer")
    print(f"{'=' * 60}")

    if sys.platform == "win32":
        import winreg

        key_path = r"Software\Blizzard Entertainment\Diablo II\VideoConfig"
        try:
            key = winreg.CreateKeyEx(
                winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE
            )
            winreg.SetValueEx(key, "Render", 0, winreg.REG_DWORD, 3)
            winreg.CloseKey(key)
            print(f"    OK   Registry: VideoConfig\\Render = 3 (Glide/3Dfx)")
        except OSError as e:
            print(f"    WARN Registry write failed: {e}")
            print(f"         Use -3dfx command-line flag as fallback")
    else:
        print(f"    SKIP Registry (not Windows — use -3dfx flag)")

    glide_path = os.path.join(game_dir, "glide3x.dll")
    if os.path.isfile(glide_path):
        print(f"    OK   glide3x.dll (D2GL) present")
    else:
        print(f"    WARN glide3x.dll not found — D2GL required for Glide rendering")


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

# MPQ coordinates shifted to mode 0 flush-to-edge baseline (1068x600).
# Inventory panel: flush right at x = screenWidth - 320.
# Belt: centered at screenWidth / 2.
# Mode 0 needs no runtime shift. Mode 2 needs +212px X and +120px Y at runtime.
PANEL_WIDTH = 320
# Inventory: right panel moves from x=400 (vanilla) to x=748 (1068-320)
INVENTORY_X_OFFSET = (MODE0_W - PANEL_WIDTH) - (800 // 2)  # 748 - 400 = 348
# Belt: stays centered, shifts by (screenWidth - 800) / 2
BELT_X_OFFSET = (MODE0_W - 800) // 2  # 134
# Y shift: move panels up 30px from vanilla baseline to position ~10px from top.
# Screen shift Y moves panel backgrounds; MPQ Y shift moves items to match.
INVENTORY_Y_OFFSET = -20
BELT_Y_OFFSET = 0  # Belt Y stays at original position (bottom HUD centered)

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

# Y-coordinate columns in inventory.txt
INVENTORY_Y_COLUMNS = {
    "invTop",
    "invBottom",
    "gridTop",
    "gridBottom",
    "rArmTop",
    "rArmBottom",
    "torsoTop",
    "torsoBottom",
    "lArmTop",
    "lArmBottom",
    "headTop",
    "headBottom",
    "neckTop",
    "neckBottom",
    "rHandTop",
    "rHandBottom",
    "lHandTop",
    "lHandBottom",
    "beltTop",
    "beltBottom",
    "feetTop",
    "feetBottom",
    "glovesTop",
    "glovesBottom",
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


def _patch_txt_x_coords(
    src_path: str, dst_path: str, x_columns: set, x_offset: int,
    per_record_panel_detect: bool = True,
) -> int:
    """Read a D2 tab-separated txt, shift columns by x_offset, write result.

    If per_record_panel_detect=True (default): uses flush-to-edge positioning
    based on invLeft value per record. Right panel records (invLeft >= 300)
    shifted to screenWidth-320. Left panel records shifted to x=0.
    If per_record_panel_detect=False: applies uniform x_offset to all records.
    """
    with open(src_path, "rb") as f:
        raw = f.read()
    text = raw.decode("ascii", errors="replace")
    sep = "\r\n" if "\r\n" in text else "\n"
    lines = text.split(sep)
    headers = lines[0].split("\t")
    x_idx = [i for i, h in enumerate(headers) if h in x_columns]

    # Find invLeft column index for per-record panel detection
    inv_left_idx = None
    if per_record_panel_detect:
        for i, h in enumerate(headers):
            if h == "invLeft":
                inv_left_idx = i
                break

    patched = [lines[0]]
    count = 0
    for line in lines[1:]:
        if not line.strip():
            patched.append(line)
            continue
        fields = line.split("\t")

        # Determine per-record X offset based on panel side
        record_offset = x_offset  # default
        if inv_left_idx is not None and inv_left_idx < len(fields):
            try:
                inv_left = int(fields[inv_left_idx])
                if inv_left < 0 or inv_left == 1:
                    # Special record (Hireling, LocalStash) — skip shifting
                    record_offset = 0
                elif inv_left >= 300:
                    # Right panel record — shift to flush-right edge
                    # Target: MODE0_W - PANEL_WIDTH = 748
                    record_offset = (MODE0_W - PANEL_WIDTH) - inv_left
                else:
                    # Left panel record — shift to flush-left edge (x=0)
                    record_offset = 0 - inv_left
            except ValueError:
                record_offset = 0

        for i in x_idx:
            if i < len(fields) and fields[i].strip():
                try:
                    val = int(fields[i])
                    if val != 0 and record_offset != 0:
                        fields[i] = str(val + record_offset)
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
    x_offset: int = INVENTORY_X_OFFSET,
    inv_left_offset: int | None = None,
) -> int:
    """Patch X-coordinate DWORDs in a D2 compiled .bin data file.

    If inv_left_offset is provided, it's the byte offset of invLeft within each
    record. This is used for per-record panel detection (right panel vs left
    panel) with flush-to-edge positioning.
    """
    with open(src_path, "rb") as f:
        data = bytearray(f.read())
    num_records = (len(data) - header_bytes) // record_size
    count = 0
    for rec in range(num_records):
        base = header_bytes + rec * record_size

        # Determine per-record offset based on panel side
        record_offset = x_offset
        if inv_left_offset is not None:
            inv_left_pos = base + inv_left_offset
            if inv_left_pos + 4 <= len(data):
                inv_left = struct.unpack_from("<i", data, inv_left_pos)[0]
                if inv_left < 0 or inv_left == 1:
                    record_offset = 0  # special record — skip
                elif inv_left >= 300:
                    record_offset = (MODE0_W - PANEL_WIDTH) - inv_left  # right panel
                else:
                    record_offset = 0 - inv_left  # left panel (shift to x=0)

        for off in x_offsets:
            pos = base + off
            if pos + 4 > len(data):
                break
            val = struct.unpack_from("<i", data, pos)[0]
            if val != 0 and record_offset != 0:
                struct.pack_into("<i", data, pos, val + record_offset)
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
    print(f"  Patching MPQ data files (inv +{INVENTORY_X_OFFSET}px, belt +{BELT_X_OFFSET}px)")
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

        # Patch .txt (X then Y)
        if os.path.isfile(inv_txt_src):
            n = _patch_txt_x_coords(inv_txt_src, inv_txt_dst, INVENTORY_X_COLUMNS, INVENTORY_X_OFFSET)
            print(f"    Shifted {n} X values in inventory.txt")
            if INVENTORY_Y_OFFSET != 0:
                # Apply uniform Y shift (no per-record panel detection for Y)
                ny = _patch_txt_x_coords(inv_txt_dst, inv_txt_dst, INVENTORY_Y_COLUMNS,
                                         INVENTORY_Y_OFFSET, per_record_panel_detect=False)
                print(f"    Shifted {ny} Y values in inventory.txt")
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
            n = _patch_bin_x_coords(inv_bin_src, inv_bin_dst, 240, 0, inv_x_offsets,
                                    inv_left_offset=0x04)
            print(f"    Shifted {n} X values in inventory.bin")
            if INVENTORY_Y_OFFSET != 0:
                # Y offsets: each slot group has (left, right, top, bottom, ...)
                # Y = X_pair_start + 8 and + 12 for each of the 12 slot groups
                inv_y_offsets = [
                    0x0C, 0x10,   # invTop, invBottom
                    0x20, 0x24,   # gridTop, gridBottom
                    0x34, 0x38,   # rArmTop, rArmBottom
                    0x48, 0x4C,   # torsoTop, torsoBottom
                    0x5C, 0x60,   # lArmTop, lArmBottom
                    0x74, 0x78,   # headTop, headBottom
                    0x84, 0x88,   # neckTop, neckBottom
                    0x98, 0x9C,   # rHandTop, rHandBottom
                    0xAC, 0xB0,   # lHandTop, lHandBottom
                    0xC0, 0xC4,   # beltTop, beltBottom
                    0xD4, 0xD8,   # feetTop, feetBottom
                    0xE8, 0xEC,   # glovesTop, glovesBottom
                ]
                ny = _patch_bin_x_coords(inv_bin_dst, inv_bin_dst, 240, 0,
                                         inv_y_offsets, x_offset=INVENTORY_Y_OFFSET)
                print(f"    Shifted {ny} Y values in inventory.bin")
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
            n = _patch_txt_x_coords(belt_txt_src, belt_txt_dst, BELT_X_COLUMNS, BELT_X_OFFSET)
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
            n = _patch_bin_x_coords(belt_bin_src, belt_bin_dst, 264, 4, belt_x_offsets, BELT_X_OFFSET)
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
        description="1.13c 1280x720 Glide-only widescreen patcher"
    )
    parser.add_argument("game_dir", help="Path to Diablo II 1.13c directory")
    parser.add_argument("--verify", action="store_true", help="Verify instead of patch")
    parser.add_argument("--dll", help="Patch/verify single DLL")
    parser.add_argument(
        "--restore",
        action="store_true",
        help="Restore vanilla DLLs and re-enable disabled DLLs",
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

    # Step 1: Disable SGD2 DLLs and unused renderers
    if not args.verify and not args.dll:
        _disable_sgd2_dlls(args.game_dir)

    # Step 2: Patch game DLLs (Glide-only: D2Client, D2gfx, D2Glide, glide3x)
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

    # Step 3: Force Glide/3Dfx renderer
    if not args.verify and not args.dll:
        _force_glide_renderer(args.game_dir)

    # Step 4: Patch config files
    if not args.verify and not args.dll:
        _patch_configs(args.game_dir)

    # Step 5: Merge SGD2FreeRes.mpq into pd2data.mpq (UI panel assets)
    if not args.verify and not args.dll:
        if not _merge_sgd2_mpq(args.game_dir):
            success = False

    # Step 6: Shift MPQ data to mode 0 baseline (1068x600)
    # Mode 0 uses these coordinates as-is. Mode 2 applies +106px X / +120px Y
    # at runtime via code patches.
    if not args.verify and not args.dll:
        if not _patch_mpq_data(args.game_dir):
            success = False

    if not args.verify:
        print(f"\n{'=' * 60}")
        if success:
            print(f"  All patches applied - dual-resolution Glide-only")
            print(f"  Mode 0: {MODE0_W}x{MODE0_H}, Mode 2: {MODE2_W}x{MODE2_H}")
            print(f"  Renderer: Glide/3Dfx forced (D2DDraw/D2Direct3D/D2Gdi disabled)")
            print(f"  Config files updated (d2gl.json, ddraw.ini)")
        else:
            print("  Some steps failed. Check output above.")
        print(f"{'=' * 60}")

    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
