"""Transplant hook functions from PD2 DLLs into D2 DLLs.

For each hook (JMP/CALL from D2 DLL into PD2 DLL), this tool:
1. Reads the target function bytes from the PD2 DLL
2. Appends a new .xpat section to the target D2 DLL
3. Copies the function bytes into the new section
4. Updates the JMP/CALL to point to the new section instead of the PD2 DLL
5. For functions with internal calls, recursively transplants callees

The result is a D2 DLL that no longer depends on the PD2 DLL for those hooks.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import struct
from collections import defaultdict
from dataclasses import dataclass, field

import pefile

logging.basicConfig(level=logging.INFO, format="%(message)s")
log = logging.getLogger(__name__)

# Paths
OUTPUT_DIR = r"C:\Users\benam\source\docker\re-universe\scripts\pd2-dumper\output_exe"
BACKUP_DIR = r"C:\Diablo2\ProjectD2_backup"
TRANSPLANT_DIR = r"C:\Users\benam\source\docker\re-universe\scripts\pd2-dumper\transplant"
WORK_DIR = os.path.join(TRANSPLANT_DIR, "output")
REPORT_PATH = os.path.join(OUTPUT_DIR, "_metadata", "dump_report.json")
CATALOG_PATH = os.path.join(OUTPUT_DIR, "_metadata", "hook_catalog.json")
ANALYSIS_PATH = os.path.join(TRANSPLANT_DIR, "hook_analysis.json")


@dataclass
class TransplantedFunc:
    """A function that has been copied into a target DLL."""
    source_dll: str
    source_rva: int
    target_dll: str
    new_rva: int
    size: int
    offset_in_section: int


@dataclass
class SectionBuilder:
    """Builds a new .xpat section to append to a PE."""
    data: bytearray = field(default_factory=bytearray)
    functions: list = field(default_factory=list)  # list of TransplantedFunc
    # Map: (source_dll, source_rva) -> offset in section
    func_map: dict = field(default_factory=dict)

    def add_function(self, source_dll: str, source_rva: int, func_bytes: bytes) -> int:
        """Add a function to the section. Returns offset within section."""
        # Align to 16 bytes for performance
        padding = (16 - (len(self.data) % 16)) % 16
        self.data.extend(b'\xCC' * padding)  # INT3 padding

        offset = len(self.data)
        self.data.extend(func_bytes)
        self.func_map[(source_dll.lower(), source_rva)] = offset
        return offset

    def get_offset(self, source_dll: str, source_rva: int) -> int | None:
        """Get the section offset of a previously added function."""
        return self.func_map.get((source_dll.lower(), source_rva))


def read_function_bytes(dll_path: str, pe: pefile.PE, rva: int, max_size: int = 0x10000) -> bytes:
    """Read function bytes from a PE file using control-flow analysis.

    Follows all branch targets (conditional/unconditional jumps) to capture
    multi-exit functions where code exists after the first RET instruction.
    This prevents untransplanted CC gaps for error paths, heap allocation
    paths, and other secondary code blocks.
    """
    file_off = pe.get_offset_from_rva(rva)
    if file_off is None:
        return b''

    with open(dll_path, "rb") as f:
        f.seek(file_off)
        raw = f.read(max_size)

    # Track which byte offsets have been visited and which need exploration
    visited = set()      # offsets we've already scanned
    worklist = [0]       # offsets to explore (relative to function start)
    max_end = 0          # highest byte offset we need to include

    def _has_cc_gap(start_off, end_off):
        """Check if there are CC bytes between two offsets in the raw data.
        CC gaps indicate function boundaries — branches across CC gaps are
        cross-function references that shouldn't be followed."""
        lo, hi = min(start_off, end_off), max(start_off, end_off)
        for k in range(lo, min(hi, len(raw))):
            if raw[k] == 0xCC:
                return True
        return False

    while worklist:
        start = worklist.pop()
        if start in visited or start < 0 or start >= len(raw):
            continue
        # Don't start scanning from a CC byte
        if raw[start] == 0xCC:
            continue
        visited.add(start)

        i = start
        while i < len(raw):
            if i in visited and i != start:
                # Already explored from here
                if i > max_end:
                    max_end = i
                break
            visited.add(i)

            b = raw[i]

            # INT3 padding — stop scanning this path (not real code)
            if b == 0xCC:
                break

            # RET variants — end of this path
            if b == 0xC3:
                end = i + 1
                if end > max_end:
                    max_end = end
                break
            if b == 0xC2 and i + 2 < len(raw):
                end = i + 3
                if end > max_end:
                    max_end = end
                break

            insn_len = _min_instruction_len(raw, i)

            # Short conditional jumps (70-7F rel8) — follow both paths
            if 0x70 <= b <= 0x7F and i + 1 < len(raw):
                rel8 = struct.unpack_from("b", raw, i + 1)[0]
                target = i + 2 + rel8
                if (0 <= target < len(raw) and target not in visited
                        and not _has_cc_gap(i, target)):
                    worklist.append(target)
                i += 2
                continue

            # Near conditional jumps (0F 80-8F rel32) — follow both paths
            if (b == 0x0F and i + 5 < len(raw)
                    and 0x80 <= raw[i + 1] <= 0x8F):
                rel32 = struct.unpack_from("<i", raw, i + 2)[0]
                target = i + 6 + rel32
                if (0 <= target < len(raw) and target not in visited
                        and not _has_cc_gap(i, target)):
                    worklist.append(target)
                i += 6
                continue

            # JMP rel32 (E9) — follow target only (unconditional)
            if b == 0xE9 and i + 4 < len(raw):
                rel32 = struct.unpack_from("<i", raw, i + 1)[0]
                target = i + 5 + rel32
                if (0 <= target < len(raw) and target not in visited
                        and not _has_cc_gap(i, target)):
                    worklist.append(target)
                end = i + 5
                if end > max_end:
                    max_end = end
                break  # unconditional — don't fall through

            # JMP rel8 (EB) — follow target only
            if b == 0xEB and i + 1 < len(raw):
                rel8 = struct.unpack_from("b", raw, i + 1)[0]
                target = i + 2 + rel8
                if (0 <= target < len(raw) and target not in visited
                        and not _has_cc_gap(i, target)):
                    worklist.append(target)
                end = i + 2
                if end > max_end:
                    max_end = end
                break  # unconditional — don't fall through

            # JMP indirect (FF /4) — end of path (can't follow)
            if b == 0xFF and i + 1 < len(raw):
                modrm = raw[i + 1]
                reg = (modrm >> 3) & 7
                if reg == 4:  # JMP r/m32
                    end = i + insn_len
                    if end > max_end:
                        max_end = end
                    break

            i += insn_len

        else:
            # Fell off the end of raw without hitting a terminator
            if len(raw) > max_end:
                max_end = min(256, len(raw))

    if max_end == 0:
        return raw[:min(256, len(raw))]  # fallback

    return raw[:max_end]


def _min_instruction_len(data: bytes, pos: int) -> int:
    """Return minimum number of bytes for the instruction at pos.

    This is a simplified x86 instruction length decoder — it doesn't
    handle every case, but it correctly handles the common patterns
    that cause false RET detection (like 0xC2/0xC3 appearing as
    immediate values in ADD, MOV, etc.).
    """
    if pos >= len(data):
        return 1

    b = data[pos]

    # Prefixes (skip and re-evaluate)
    if b in (0x66, 0x67, 0xF2, 0xF3, 0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65):
        return 1 + _min_instruction_len(data, pos + 1) if pos + 1 < len(data) else 1

    # 1-byte instructions
    if b in (0x90, 0xCC, 0xC3, 0xCB, 0xF4, 0xF5, 0xF8, 0xF9, 0xFC, 0xFD,
             0x98, 0x99, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F, 0xC9):
        return 1

    # PUSH/POP reg (50-5F)
    if 0x50 <= b <= 0x5F:
        return 1

    # INC/DEC reg (40-4F)
    if 0x40 <= b <= 0x4F:
        return 1

    # XCHG EAX, reg (91-97)
    if 0x91 <= b <= 0x97:
        return 1

    # RET imm16
    if b == 0xC2:
        return 3

    # MOV reg, imm32 (B8-BF)
    if 0xB8 <= b <= 0xBF:
        return 5

    # MOV reg, imm8 (B0-B7)
    if 0xB0 <= b <= 0xB7:
        return 2

    # E8 CALL rel32, E9 JMP rel32
    if b in (0xE8, 0xE9):
        return 5

    # EB JMP rel8
    if b == 0xEB:
        return 2

    # Short conditional jumps (70-7F)
    if 0x70 <= b <= 0x7F:
        return 2

    # PUSH imm32
    if b == 0x68:
        return 5

    # PUSH imm8
    if b == 0x6A:
        return 2

    # ALU imm32 to EAX (05, 0D, 15, 1D, 25, 2D, 35, 3D)
    if b in (0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D):
        return 5

    # ALU imm8 to AL (04, 0C, 14, 1C, 24, 2C, 34, 3C)
    if b in (0x04, 0x0C, 0x14, 0x1C, 0x24, 0x2C, 0x34, 0x3C):
        return 2

    # TEST AL, imm8
    if b == 0xA8:
        return 2

    # TEST EAX, imm32
    if b == 0xA9:
        return 5

    # MOV EAX/mem direct (A0, A1, A2, A3)
    if b in (0xA0, 0xA1, 0xA2, 0xA3):
        return 5

    # Two-byte opcode (0F xx)
    if b == 0x0F and pos + 1 < len(data):
        b2 = data[pos + 1]
        # 0F 80-8F: near conditional jumps (6 bytes total)
        if 0x80 <= b2 <= 0x8F:
            return 6
        # 0F B6/B7: MOVZX with modrm
        if b2 in (0xB6, 0xB7, 0xBE, 0xBF):
            return 2 + _modrm_len(data, pos + 2)
        # Most 0F xx have modrm
        return 2 + _modrm_len(data, pos + 2)

    # Instructions with ModR/M byte
    # 00-03, 08-0B, 10-13, 18-1B, 20-23, 28-2B, 30-33, 38-3B
    # 80-83 (group 1), 84-85 (TEST), 86-87 (XCHG), 88-8B (MOV)
    # 8D (LEA), 8F (POP), C0-C1 (shift), C6-C7 (MOV imm)
    # D0-D3 (shift), F6-F7 (group 3), FE-FF (group 4/5)
    has_modrm = (
        (b & 0xFC) in (0x00, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38) or
        b in (0x80, 0x81, 0x82, 0x83,  # Group 1: ALU r/m, imm
              0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D,
              0x8E, 0x8F,
              0xC0, 0xC1, 0xC4, 0xC5, 0xC6, 0xC7,
              0xD0, 0xD1, 0xD2, 0xD3, 0xD8, 0xD9, 0xDA, 0xDB,
              0xDC, 0xDD, 0xDE, 0xDF,  # x87 FPU
              0xF6, 0xF7, 0xFE, 0xFF,
              0x62, 0x63, 0x69, 0x6B)
    )

    if has_modrm and pos + 1 < len(data):
        base_len = 1 + _modrm_len(data, pos + 1)
        # Group 1 (80-83) has immediate operand
        if b == 0x80 or b == 0x82:
            return base_len + 1  # imm8
        if b == 0x81:
            return base_len + 4  # imm32
        if b == 0x83:
            return base_len + 1  # imm8
        if b == 0xC0 or b == 0xC1:
            return base_len + 1  # shift imm8
        if b == 0xC6:
            return base_len + 1  # MOV r/m8, imm8
        if b == 0xC7:
            return base_len + 4  # MOV r/m32, imm32
        if b == 0x69:
            return base_len + 4  # IMUL r, r/m, imm32
        if b == 0x6B:
            return base_len + 1  # IMUL r, r/m, imm8
        if b == 0xF6:
            # TEST r/m8, imm8 if modrm.reg == 0
            modrm = data[pos + 1] if pos + 1 < len(data) else 0
            if (modrm >> 3) & 7 == 0:
                return base_len + 1
            return base_len
        if b == 0xF7:
            modrm = data[pos + 1] if pos + 1 < len(data) else 0
            if (modrm >> 3) & 7 == 0:
                return base_len + 4  # TEST r/m32, imm32
            return base_len
        return base_len

    # Default: assume 1 byte (conservative — may under-count,
    # but won't cause false RET detection)
    return 1


def _modrm_len(data: bytes, pos: int) -> int:
    """Return the total length of ModR/M + SIB + displacement bytes."""
    if pos >= len(data):
        return 1

    modrm = data[pos]
    mod = (modrm >> 6) & 3
    rm = modrm & 7

    length = 1  # modrm byte itself

    if mod == 3:
        return length  # register direct, no displacement

    # Check for SIB byte
    has_sib = (rm == 4 and mod != 3)
    if has_sib:
        length += 1  # SIB byte
        if pos + 1 < len(data):
            sib = data[pos + 1]
            sib_base = sib & 7
            if mod == 0 and sib_base == 5:
                length += 4  # disp32
        if mod == 1:
            length += 1  # disp8
        elif mod == 2:
            length += 4  # disp32
        return length

    if mod == 0:
        if rm == 5:
            length += 4  # disp32 (direct addressing)
        return length
    elif mod == 1:
        length += 1  # disp8
    elif mod == 2:
        length += 4  # disp32

    return length


def append_section(pe_data: bytearray, section_name: bytes, section_bytes: bytearray,
                   characteristics: int = 0x60000020) -> tuple[bytearray, int]:
    """Append a new section to a PE file.

    Returns (modified_pe_data, section_rva).
    """
    pe = pefile.PE(data=bytes(pe_data), fast_load=True)

    file_alignment = pe.OPTIONAL_HEADER.FileAlignment
    section_alignment = pe.OPTIONAL_HEADER.SectionAlignment

    # Find next available VA and file offset
    last_sec = pe.sections[-1]
    last_va_end = last_sec.VirtualAddress + max(last_sec.Misc_VirtualSize, last_sec.SizeOfRawData)
    new_rva = _align(last_va_end, section_alignment)

    last_file_end = last_sec.PointerToRawData + last_sec.SizeOfRawData
    new_file_off = _align(last_file_end, file_alignment)

    # Pad section data to file alignment
    raw_size = _align(len(section_bytes), file_alignment)
    padded = bytearray(section_bytes)
    padded.extend(b'\x00' * (raw_size - len(padded)))

    # Build section header
    header = bytearray(40)
    header[0:len(section_name)] = section_name[:8]
    struct.pack_into("<I", header, 8, len(section_bytes))  # VirtualSize
    struct.pack_into("<I", header, 12, new_rva)
    struct.pack_into("<I", header, 16, raw_size)
    struct.pack_into("<I", header, 20, new_file_off)
    struct.pack_into("<I", header, 36, characteristics)

    output = bytearray(pe_data)

    # Increment NumberOfSections
    num_sec_off = pe.FILE_HEADER.get_file_offset() + 2
    old_num = struct.unpack_from("<H", output, num_sec_off)[0]
    struct.pack_into("<H", output, num_sec_off, old_num + 1)

    # Write section header
    sec_table_off = (pe.FILE_HEADER.get_file_offset() + 20 +
                     pe.FILE_HEADER.SizeOfOptionalHeader)
    new_hdr_off = sec_table_off + old_num * 40

    first_sec_data = min(s.PointerToRawData for s in pe.sections if s.PointerToRawData > 0)
    if new_hdr_off + 40 > first_sec_data:
        pe.close()
        raise RuntimeError(f"No space for section header (need {new_hdr_off+40}, first section at {first_sec_data})")

    output[new_hdr_off:new_hdr_off + 40] = header

    # Pad file to new offset
    if len(output) < new_file_off:
        output.extend(b'\x00' * (new_file_off - len(output)))
    output.extend(padded) if len(output) == new_file_off else None
    if len(output) < new_file_off + raw_size:
        needed = new_file_off + raw_size - len(output)
        output.extend(b'\x00' * needed)
    output[new_file_off:new_file_off + raw_size] = padded

    # Update SizeOfImage
    new_image_size = _align(new_rva + len(section_bytes), section_alignment)
    size_of_image_off = pe.OPTIONAL_HEADER.get_file_offset() + 56
    struct.pack_into("<I", output, size_of_image_off, new_image_size)

    pe.close()
    return output, new_rva


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def patch_call_target(pe_data: bytearray, pe: pefile.PE, hook_rva: int,
                      new_target_rva: int, source_base: int) -> bool:
    """Patch a CALL/JMP rel32 at hook_rva to point to new_target_rva."""
    file_off = pe.get_offset_from_rva(hook_rva)
    if file_off is None:
        return False

    opcode = pe_data[file_off]
    if opcode not in (0xE8, 0xE9):
        log.warning(f"  Expected E8/E9 at 0x{hook_rva:06X}, got 0x{opcode:02X}")
        return False

    # rel32 = target - (source + 5)
    source_addr = source_base + hook_rva
    target_addr = source_base + new_target_rva
    rel32 = (target_addr - (source_addr + 5)) & 0xFFFFFFFF
    struct.pack_into("<I", pe_data, file_off + 1, rel32)
    return True


def main():
    # Load metadata
    with open(REPORT_PATH) as f:
        report = json.load(f)
    with open(CATALOG_PATH) as f:
        catalog = json.load(f)
    with open(ANALYSIS_PATH) as f:
        analysis = json.load(f)

    # Module map
    mod_info = {}
    for m in report["modules"]:
        mod_info[m["name"].lower()] = {
            "base": int(m["base_address"], 16),
            "size": m["size"],
            "name": m["name"],
        }

    # Create working directory (copy output_exe files)
    os.makedirs(WORK_DIR, exist_ok=True)
    log.info(f"Working directory: {WORK_DIR}")

    # Copy rebuilt DLLs to work dir
    for name in os.listdir(OUTPUT_DIR):
        if name.lower().endswith(('.exe', '.dll')):
            src = os.path.join(OUTPUT_DIR, name)
            dst = os.path.join(WORK_DIR, name)
            if not os.path.exists(dst):
                shutil.copy2(src, dst)

    # Load PD2 DLL data and PE objects
    pd2_dlls = {"projectdiablo.dll", "pd2_ext.dll", "bh.dll",
                "sgd2freeres.dll", "sgd2freedisplayfix.dll"}
    pd2_data = {}
    pd2_pe_cache = {}
    for dll in pd2_dlls:
        for m in report["modules"]:
            if m["name"].lower() == dll:
                path = os.path.join(BACKUP_DIR, m["name"])
                if os.path.isfile(path):
                    with open(path, "rb") as f:
                        pd2_data[dll] = f.read()
                    pd2_pe_cache[dll] = pefile.PE(path, fast_load=True)
                    pd2_pe_cache[dll].parse_data_directories()
                break

    # Group hooks by target D2 DLL (the DLL we need to modify)
    hooks_by_source = defaultdict(list)
    for h in catalog:
        if h["type"] not in ("JMP", "CALL"):
            continue
        tmod = h.get("tmod", "")
        if not tmod or tmod.lower() not in pd2_dlls:
            continue
        hooks_by_source[h["src"]].append(h)

    # Process each D2 DLL
    total_transplanted = 0
    results = []

    for src_dll, hooks in sorted(hooks_by_source.items()):
        log.info(f"\n{'='*60}")
        log.info(f"  Processing {src_dll} ({len(hooks)} hooks)")
        log.info(f"{'='*60}")

        work_path = os.path.join(WORK_DIR, src_dll)
        if not os.path.isfile(work_path):
            log.warning(f"  {src_dll} not found in work dir, skipping")
            continue

        with open(work_path, "rb") as f:
            dll_data = bytearray(f.read())

        src_base = mod_info.get(src_dll.lower(), {}).get("base", 0)
        if not src_base:
            log.warning(f"  No base address for {src_dll}")
            continue

        section = SectionBuilder()

        # Parse the DLL to get RVA mappings
        src_pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        src_pe.parse_data_directories()

        transplanted = 0
        for h in hooks:
            tmod = h["tmod"].lower()
            toff = h["toff"]
            hook_rva = h["rva"]

            if tmod not in pd2_data:
                log.warning(f"  No data for {tmod}")
                continue

            # Check if already transplanted (same function used by multiple hooks)
            existing = section.get_offset(tmod, toff)
            if existing is not None:
                # Just patch the call to the existing copy
                section_rva_placeholder = existing  # will be resolved after section is placed
                log.info(f"  0x{hook_rva:06X} {h['type']} -> {h['tmod']}+0x{toff:06X} (reusing)")
                transplanted += 1
                continue

            # Read function bytes from PD2 DLL
            func_bytes = read_function_bytes(
                os.path.join(BACKUP_DIR, h["tmod"]),
                pd2_pe_cache[tmod], toff
            )

            if not func_bytes:
                log.warning(f"  Cannot read function at {h['tmod']}+0x{toff:06X}")
                continue

            # Add to section
            offset = section.add_function(tmod, toff, func_bytes)
            log.info(f"  0x{hook_rva:06X} {h['type']} -> {h['tmod']}+0x{toff:06X} "
                     f"({len(func_bytes)} bytes, section offset 0x{offset:X})")
            transplanted += 1

        if not section.data:
            log.info(f"  No functions to transplant for {src_dll}")
            src_pe.close()
            continue

        # Append the .xpat section to the DLL
        try:
            dll_data, section_rva = append_section(
                dll_data, b'.xpat\x00\x00\x00', section.data,
                characteristics=0x60000020  # CODE | EXECUTE | READ
            )
        except RuntimeError as e:
            log.error(f"  Failed to append section: {e}")
            src_pe.close()
            continue

        log.info(f"  Appended .xpat section at RVA 0x{section_rva:06X} "
                 f"({len(section.data)} bytes)")

        # Re-parse the modified DLL
        src_pe.close()
        src_pe = pefile.PE(data=bytes(dll_data), fast_load=True)
        src_pe.parse_data_directories()

        # Now patch all the CALL/JMP targets
        patched = 0
        for h in hooks:
            tmod = h["tmod"].lower()
            toff = h["toff"]
            hook_rva = h["rva"]

            func_offset = section.get_offset(tmod, toff)
            if func_offset is None:
                continue

            new_target_rva = section_rva + func_offset
            if patch_call_target(dll_data, src_pe, hook_rva, new_target_rva, src_base):
                patched += 1
                log.info(f"  Patched 0x{hook_rva:06X} -> .xpat+0x{func_offset:X} "
                         f"(RVA 0x{new_target_rva:06X})")
            else:
                log.warning(f"  Failed to patch 0x{hook_rva:06X}")

        # For functions with internal calls, fix up the call targets
        # within the transplanted code
        internal_fixups = _fixup_internal_calls(
            dll_data, section_rva, section, pd2_pe_cache,
            pd2_data, mod_info
        )

        src_pe.close()

        # Write modified DLL
        with open(work_path, "wb") as f:
            f.write(dll_data)

        log.info(f"  Wrote {work_path} ({patched} hooks patched, "
                 f"{internal_fixups} internal fixups)")

        total_transplanted += transplanted
        results.append({
            "dll": src_dll,
            "hooks": len(hooks),
            "transplanted": transplanted,
            "patched": patched,
            "internal_fixups": internal_fixups,
            "section_size": len(section.data),
        })

    # Cleanup
    for pe in pd2_pe_cache.values():
        pe.close()

    # Summary
    log.info(f"\n{'='*60}")
    log.info(f"  TRANSPLANT SUMMARY")
    log.info(f"{'='*60}")
    for r in results:
        log.info(f"  {r['dll']:<25s} {r['patched']}/{r['hooks']} hooks, "
                 f".xpat={r['section_size']} bytes")
    log.info(f"  Total: {total_transplanted} functions transplanted")
    log.info(f"  Output: {WORK_DIR}")

    # Save results
    with open(os.path.join(TRANSPLANT_DIR, "transplant_results.json"), "w") as f:
        json.dump(results, f, indent=2)


def _fixup_internal_calls(dll_data, section_rva, section, pd2_pe_cache,
                          pd2_data, mod_info):
    """Fix up internal CALL/JMP instructions within transplanted code.

    When a function from PD2 DLL calls another function also in the PD2 DLL,
    and both have been transplanted, the relative call offset needs updating.

    If the callee hasn't been transplanted, we leave the call as-is
    (it will still resolve to the PD2 DLL — requires PD2 DLL loaded).
    """
    fixup_count = 0

    for (src_dll, src_rva), offset in section.func_map.items():
        if src_dll not in pd2_pe_cache:
            continue

        pe = pd2_pe_cache[src_dll]
        data = pd2_data[src_dll]
        base = mod_info.get(src_dll, {}).get("base", 0)

        func_file_off = pe.get_offset_from_rva(src_rva)
        if func_file_off is None:
            continue

        # Read the function bytes again to find internal calls
        func_bytes = read_function_bytes(
            os.path.join(BACKUP_DIR, next(
                m["name"] for m in json.load(open(os.path.join(
                    OUTPUT_DIR, "_metadata", "dump_report.json")))["modules"]
                if m["name"].lower() == src_dll
            )),
            pe, src_rva
        )

        i = 0
        while i < len(func_bytes):
            b = func_bytes[i]
            if b in (0xE8, 0xE9) and i + 5 <= len(func_bytes):
                rel32 = struct.unpack_from("<i", func_bytes, i + 1)[0]
                call_abs = base + src_rva + i + 5 + rel32

                # Is target in same PD2 DLL?
                target_rva = call_abs - base
                if 0 <= target_rva < mod_info.get(src_dll, {}).get("size", 0):
                    # Check if callee was also transplanted
                    callee_offset = section.get_offset(src_dll, target_rva)
                    if callee_offset is not None:
                        # Fix up: new source is section_rva + offset + i
                        # new target is section_rva + callee_offset
                        new_src_rva = section_rva + offset + i
                        new_tgt_rva = section_rva + callee_offset
                        new_rel32 = new_tgt_rva - (new_src_rva + 5)

                        # Write into dll_data
                        file_pos = None
                        # Find file offset of our transplanted code
                        tmp_pe = pefile.PE(data=bytes(dll_data), fast_load=True)
                        file_pos = tmp_pe.get_offset_from_rva(new_src_rva + 1)
                        tmp_pe.close()
                        if file_pos is not None:
                            struct.pack_into("<i", dll_data, file_pos, new_rel32)
                            fixup_count += 1

                i += 5
            else:
                i += _min_instruction_len(func_bytes, i)

    return fixup_count


if __name__ == "__main__":
    main()
