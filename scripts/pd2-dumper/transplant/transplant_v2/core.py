"""Core transplant engine — recursive function copying and fixups."""
from __future__ import annotations

import logging
import os
import struct
from collections import defaultdict

import pefile

from .config import BACKUP_DIR, MAX_RECURSE_DEPTH, MAX_FUNC_SIZE, SAFE_STUB_OFFSET
from .sections import CodeSection, DataSection
from transplant import read_function_bytes, _min_instruction_len

log = logging.getLogger("transplant_v2")


def find_internal_calls(func_bytes: bytes, func_rva: int, pref_base: int,
                        dll_size: int, dll_name_lower: str):
    """Find all CALL/JMP rel32 within a function that target the same DLL.

    Uses preferred base (PE ImageBase) for address computation since we
    read code from on-disk files (unrelocated).
    """
    calls = []
    i = 0
    while i < len(func_bytes):
        b = func_bytes[i]
        if b in (0xE8, 0xE9) and i + 5 <= len(func_bytes):
            rel32 = struct.unpack_from("<i", func_bytes, i + 1)[0]
            target_abs = pref_base + func_rva + i + 5 + rel32
            target_rva = target_abs - pref_base
            if 0 <= target_rva < dll_size:
                calls.append({
                    "offset_in_func": i,
                    "opcode": b,
                    "target_rva": target_rva,
                    "target_abs": target_abs,
                })
            i += 5
        else:
            i += _min_instruction_len(func_bytes, i)
    return calls


def find_reloc_data_refs(func_bytes: bytes, func_rva: int, pref_base: int,
                         reloc_set: set[int], data_sections: list):
    """Find data references using the relocation table for precision.

    For each relocated position within the function's RVA range, reads the
    4-byte value. If it points into a data section (using preferred base),
    records it as a data reference.
    """
    refs = []
    func_end_rva = func_rva + len(func_bytes)

    for rva in range(func_rva, func_end_rva - 3):
        if rva not in reloc_set:
            continue
        off_in_func = rva - func_rva
        if off_in_func + 4 > len(func_bytes):
            continue
        val = struct.unpack_from("<I", func_bytes, off_in_func)[0]
        if val < pref_base:
            continue
        ref_rva = val - pref_base
        for sec_start, sec_end, sec_name in data_sections:
            if sec_start <= ref_rva < sec_end:
                refs.append({
                    "offset_in_func": off_in_func,
                    "abs_addr": val,
                    "rva": ref_rva,
                    "section": sec_name,
                })
                break
    return refs


def find_reloc_code_refs(func_bytes: bytes, func_rva: int, pref_base: int,
                         reloc_set: set[int], code_sections: list,
                         data_sections: list, iat_range: tuple = (0, 0)):
    """Find absolute addresses in code pointing to CODE sections.

    Returns refs that are NOT data refs and NOT IAT refs — i.e., function
    pointers, switch table targets, etc. that point into executable sections.
    """
    refs = []
    func_end_rva = func_rva + len(func_bytes)

    for rva in range(func_rva, func_end_rva - 3):
        if rva not in reloc_set:
            continue
        off_in_func = rva - func_rva
        if off_in_func + 4 > len(func_bytes):
            continue
        val = struct.unpack_from("<I", func_bytes, off_in_func)[0]
        if val < pref_base:
            continue
        ref_rva = val - pref_base

        # Skip if already handled as data ref
        is_data = any(s <= ref_rva < e for s, e, _ in data_sections)
        if is_data:
            continue
        # Skip if IAT
        if iat_range[0] <= ref_rva < iat_range[1]:
            continue
        # Check if it points to a code section
        for sec_start, sec_end, sec_name in code_sections:
            if sec_start <= ref_rva < sec_end:
                refs.append({
                    "offset_in_func": off_in_func,
                    "abs_addr": val,
                    "rva": ref_rva,
                    "section": sec_name,
                })
                break
    return refs


def recursive_transplant(dll_name_lower: str, rva: int,
                         code_sec: CodeSection, data_sec: DataSection,
                         pd2_info: dict,
                         depth: int = 0, stats: dict = None) -> bool:
    """Recursively transplant a function and all its internal callees.

    pd2_info[dll_lower] = {
        "pe": pefile.PE,
        "raw": bytes,
        "pref_base": int,    # PE ImageBase (preferred)
        "size": int,
        "name": str,
        "relocs": set[int],
        "data_secs": list,
    }
    """
    if stats is None:
        stats = {"funcs": 0, "data_refs": 0, "max_depth": 0}

    if depth > MAX_RECURSE_DEPTH:
        log.warning(f"    Max recursion depth at {dll_name_lower}+0x{rva:06X}")
        return False

    if code_sec.has_func(dll_name_lower, rva):
        return True  # already transplanted

    if dll_name_lower not in pd2_info:
        return False

    info = pd2_info[dll_name_lower]
    pe = info["pe"]
    pref_base = info["pref_base"]
    size = info["size"]
    actual_name = info["name"]
    reloc_set = info["relocs"]
    data_secs = info["data_secs"]

    # Read function
    func_bytes = read_function_bytes(
        os.path.join(BACKUP_DIR, actual_name), pe, rva, MAX_FUNC_SIZE
    )
    if not func_bytes:
        log.warning(f"    Cannot read function at {actual_name}+0x{rva:06X}")
        return False

    # Add to section (reserve spot to break circular dependencies)
    offset = code_sec.add_func(dll_name_lower, rva, func_bytes)
    stats["funcs"] += 1
    stats["max_depth"] = max(stats["max_depth"], depth)

    # Find and recursively transplant internal calls
    internal_calls = find_internal_calls(func_bytes, rva, pref_base, size, dll_name_lower)
    for call in internal_calls:
        callee_rva = call["target_rva"]
        if not code_sec.has_func(dll_name_lower, callee_rva):
            recursive_transplant(
                dll_name_lower, callee_rva,
                code_sec, data_sec,
                pd2_info,
                depth + 1, stats
            )

    # Find data references using relocation table
    iat_range = pd2_info[dll_name_lower].get("iat_range", (0, 0))
    data_refs = find_reloc_data_refs(func_bytes, rva, pref_base, reloc_set, data_secs)
    for ref in data_refs:
        ref_rva = ref["rva"]
        # Skip IAT references — these are handled via IAT forwarding in fixup_all
        if iat_range[0] <= ref_rva < iat_range[1]:
            stats["data_refs"] += 1
            continue
        data_sec.request(dll_name_lower, ref_rva, 256)
        stats["data_refs"] += 1

    return True


def fixup_all(dll_data: bytearray, code_rva: int, code_sec: CodeSection,
              data_rva: int | None, data_sec: DataSection,
              pd2_info: dict, target_base: int,
              target_pe: pefile.PE,
              target_iat_lookup: dict = None) -> dict:
    """Fix up all CALL/JMP and data references in transplanted code.

    target_iat_lookup: {(dll_name_lower, func_name_or_ordinal): iat_rva_in_target}
    Returns dict with fixup counts and list of RVAs needing relocation.
    """
    call_fixups = 0
    data_fixups = 0
    data_unresolved_count = 0
    data_unresolved_reasons = {}
    code_ref_fixups = 0
    code_ref_nulled = 0
    iat_fixups = 0
    iat_missing = []
    if target_iat_lookup is None:
        target_iat_lookup = {}
    reloc_rvas = []  # RVAs in target DLL that contain absolute addresses

    for (dll_lower, func_rva), func_offset in code_sec.func_map.items():
        if dll_lower not in pd2_info:
            continue

        info = pd2_info[dll_lower]
        pe = info["pe"]
        pref_base = info["pref_base"]
        size = info["size"]
        actual_name = info["name"]
        reloc_set = info["relocs"]
        data_secs = info["data_secs"]

        func_bytes = read_function_bytes(
            os.path.join(BACKUP_DIR, actual_name), pe, func_rva, MAX_FUNC_SIZE
        )
        if not func_bytes:
            continue

        # Fix internal CALL/JMP (relative — no relocation needed)
        internal_calls = find_internal_calls(func_bytes, func_rva, pref_base, size, dll_lower)
        for call in internal_calls:
            callee_rva = call["target_rva"]
            callee_offset = code_sec.get_offset(dll_lower, callee_rva)

            call_pos_in_section = func_offset + call["offset_in_func"]
            src_rva = code_rva + call_pos_in_section

            if callee_offset is None:
                # Unresolved callee — redirect to safe stub (XOR EAX,EAX; RET)
                # to prevent jumping to garbage addresses
                stub_rva = code_rva + SAFE_STUB_OFFSET
                new_rel32 = stub_rva - (src_rva + 5)
                file_off = target_pe.get_offset_from_rva(src_rva + 1)
                if file_off is not None and file_off + 4 <= len(dll_data):
                    struct.pack_into("<i", dll_data, file_off, new_rel32)
                log.info(f"    UNRESOLVED call: {dll_lower}+0x{func_rva:06X} "
                         f"offset +0x{call['offset_in_func']:X} -> "
                         f"{dll_lower}+0x{callee_rva:06X} "
                         f"(type={call.get('type','?')})")
                continue

            dst_rva = code_rva + callee_offset
            new_rel32 = dst_rva - (src_rva + 5)

            file_off = target_pe.get_offset_from_rva(src_rva + 1)
            if file_off is not None and file_off + 4 <= len(dll_data):
                struct.pack_into("<i", dll_data, file_off, new_rel32)
                call_fixups += 1

        # Fix data references (absolute addresses — need relocation entries)
        iat_map = info.get("iat_map", {})
        iat_range = info.get("iat_range", (0, 0))

        data_refs = find_reloc_data_refs(
            func_bytes, func_rva, pref_base, reloc_set, data_secs
        )
        for ref in data_refs:
            ref_rva = ref["rva"]

            # Check if this reference points to the IAT
            if iat_range[0] <= ref_rva < iat_range[1] and ref_rva in iat_map:
                # IAT reference: redirect to target DLL's IAT for the same import
                imp_dll, imp_func = iat_map[ref_rva]
                if isinstance(imp_func, str):
                    key = (imp_dll.lower(), imp_func)
                else:
                    key = (imp_dll.lower(), imp_func)
                target_iat_rva = target_iat_lookup.get(key)

                ref_pos_in_section = func_offset + ref["offset_in_func"]
                ref_rva_in_target = code_rva + ref_pos_in_section
                file_off = target_pe.get_offset_from_rva(ref_rva_in_target)

                if target_iat_rva is not None and file_off is not None and file_off + 4 <= len(dll_data):
                    new_abs = target_base + target_iat_rva
                    struct.pack_into("<I", dll_data, file_off, new_abs)
                    iat_fixups += 1
                    reloc_rvas.append(ref_rva_in_target)
                else:
                    iat_missing.append((imp_dll, imp_func))
                continue

            # Normal data reference — point to .xdat
            if data_rva is None:
                continue
            xdat_offset = data_sec.translate(dll_lower, ref_rva)
            if xdat_offset is None:
                # Check if this is an IAT-range ref that wasn't requested
                in_iat = iat_range[0] <= ref_rva < iat_range[1]
                in_iat_map = ref_rva in iat_map
                reason = "iat_gap" if (in_iat and not in_iat_map) else \
                         "iat_both" if (in_iat and in_iat_map) else "missing_range"
                data_unresolved_reasons[reason] = data_unresolved_reasons.get(reason, 0) + 1
                data_unresolved_count += 1

                # Unresolved data ref — NULL it out instead of leaving the PD2
                # address.  PD2 base (0x10000000) overlaps smackw32.dll at runtime,
                # so stale PD2 addresses read garbage causing hangs/crashes.
                ref_pos_in_section = func_offset + ref["offset_in_func"]
                ref_rva_in_target = code_rva + ref_pos_in_section
                file_off = target_pe.get_offset_from_rva(ref_rva_in_target)
                if file_off is not None and file_off + 4 <= len(dll_data):
                    struct.pack_into("<I", dll_data, file_off, 0)
                xdat_unresolved += 1
                continue

            # Compute new absolute address in target DLL
            new_abs = target_base + data_rva + xdat_offset

            # Find file offset of this reference in the transplanted code
            ref_pos_in_section = func_offset + ref["offset_in_func"]
            ref_rva_in_target = code_rva + ref_pos_in_section
            file_off = target_pe.get_offset_from_rva(ref_rva_in_target)
            if file_off is not None and file_off + 4 <= len(dll_data):
                struct.pack_into("<I", dll_data, file_off, new_abs)
                data_fixups += 1
                reloc_rvas.append(ref_rva_in_target)

        # Fix absolute code references (function pointers, callbacks)
        code_secs = info.get("code_secs", [])
        iat_range = info.get("iat_range", (0, 0))
        if code_secs:
            code_refs = find_reloc_code_refs(
                func_bytes, func_rva, pref_base, reloc_set,
                code_secs, data_secs, iat_range
            )
            for ref in code_refs:
                target_rva = ref["rva"]
                callee_offset = code_sec.get_offset(dll_lower, target_rva)
                if callee_offset is None:
                    # Code pointer target not transplanted — redirect to safe stub
                    # (xor eax,eax; ret) instead of NULL to prevent SEH recursion
                    stub_abs = target_base + code_rva + SAFE_STUB_OFFSET
                    ref_pos = func_offset + ref["offset_in_func"]
                    ref_rva_in_target = code_rva + ref_pos
                    file_off = target_pe.get_offset_from_rva(ref_rva_in_target)
                    if file_off is not None and file_off + 4 <= len(dll_data):
                        struct.pack_into("<I", dll_data, file_off, stub_abs)
                        code_ref_nulled += 1
                        reloc_rvas.append(ref_rva_in_target)
                    continue
                new_abs = target_base + code_rva + callee_offset
                ref_pos = func_offset + ref["offset_in_func"]
                ref_rva_in_target = code_rva + ref_pos
                file_off = target_pe.get_offset_from_rva(ref_rva_in_target)
                if file_off is not None and file_off + 4 <= len(dll_data):
                    struct.pack_into("<I", dll_data, file_off, new_abs)
                    code_ref_fixups += 1
                    reloc_rvas.append(ref_rva_in_target)

    # Fix pointers WITHIN .xdat that point to PD2 code/data.
    # Only checks the SOURCE DLL (same DLL the data came from), because:
    # - All PD2 DLLs share preferred base 0x10000000 (ambiguous cross-DLL match)
    # - On-disk data pointers target the same DLL; cross-DLL refs go through IAT
    xdat_fixups = 0
    xdat_unresolved = 0
    xdat_reloc_rvas = []
    if data_rva is not None:
        for (dll_lower, range_start), (xdat_offset, range_size) in data_sec.range_map.items():
            if dll_lower not in pd2_info:
                continue
            info = pd2_info[dll_lower]
            pref_base = info["pref_base"]
            reloc_set = info["relocs"]

            for i in range(0, range_size - 3, 1):
                src_rva = range_start + i
                if src_rva not in reloc_set:
                    continue

                xdat_pos = xdat_offset + i
                xdat_rva_in_target = data_rva + xdat_pos
                file_off = target_pe.get_offset_from_rva(xdat_rva_in_target)
                if file_off is None or file_off + 4 > len(dll_data):
                    continue

                val = struct.unpack_from("<I", dll_data, file_off)[0]
                if val < pref_base:
                    continue
                ptr_rva = val - pref_base

                # Does it point to transplanted code in the same DLL?
                code_offset = code_sec.get_offset(dll_lower, ptr_rva)
                if code_offset is not None:
                    new_val = target_base + code_rva + code_offset
                    struct.pack_into("<I", dll_data, file_off, new_val)
                    xdat_fixups += 1
                    xdat_reloc_rvas.append(xdat_rva_in_target)
                    continue

                # Does it point to data we copied from the same DLL?
                data_offset = data_sec.translate(dll_lower, ptr_rva)
                if data_offset is not None:
                    new_val = target_base + data_rva + data_offset
                    struct.pack_into("<I", dll_data, file_off, new_val)
                    xdat_fixups += 1
                    xdat_reloc_rvas.append(xdat_rva_in_target)
                    continue

                # Does it point to the IAT of the source PD2 DLL?
                iat_map_pd2 = pd2_info[dll_lower].get("iat_map", {})
                iat_range_pd2 = pd2_info[dll_lower].get("iat_range", (0, 0))
                if (iat_range_pd2[0] <= ptr_rva < iat_range_pd2[1]
                        and ptr_rva in iat_map_pd2 and target_iat_lookup):
                    imp_dll, imp_func = iat_map_pd2[ptr_rva]
                    key = (imp_dll.lower(), imp_func)
                    target_iat_rva_val = target_iat_lookup.get(key)
                    if target_iat_rva_val is not None:
                        new_val = target_base + target_iat_rva_val
                        struct.pack_into("<I", dll_data, file_off, new_val)
                        xdat_fixups += 1
                        xdat_reloc_rvas.append(xdat_rva_in_target)
                        continue

                # Pointer targets PD2 code/data NOT in the transplant set.
                # Point to safe stub (XOR EAX,EAX; RET) instead of NULL
                # to avoid recursive SEH crash from NULL handler dispatch.
                stub_abs = target_base + code_rva + SAFE_STUB_OFFSET
                struct.pack_into("<I", dll_data, file_off, stub_abs)
                xdat_unresolved += 1
                xdat_reloc_rvas.append(xdat_rva_in_target)
                log.debug(f"    UNRESOLVED .xdat ptr: dll={dll_lower} src_rva=0x{src_rva:06X} "
                          f"val=0x{val:08X} ptr_rva=0x{ptr_rva:06X} xdat_off=0x{xdat_pos:06X}")

    reloc_rvas.extend(xdat_reloc_rvas)

    if data_unresolved_count:
        log.info(f"    {data_unresolved_count} unresolved data refs: "
                 + ", ".join(f"{k}={v}" for k, v in sorted(data_unresolved_reasons.items())))

    return {"call_fixups": call_fixups, "data_fixups": data_fixups,
            "data_unresolved": data_unresolved_count,
            "data_unresolved_reasons": data_unresolved_reasons,
            "code_ref_fixups": code_ref_fixups, "code_ref_nulled": code_ref_nulled,
            "xdat_fixups": xdat_fixups, "xdat_unresolved": xdat_unresolved,
            "iat_fixups": iat_fixups, "iat_missing": iat_missing,
            "reloc_rvas": reloc_rvas}


def resolve_data_pointers_deep(code_sec: CodeSection, data_sec: DataSection,
                                pd2_info: dict,
                                max_iterations: int = 20,
                                max_total_size: int = 0,
                                runtime_dumps: dict = None) -> dict:
    """Iteratively resolve PD2 pointers found within copied .xdat data.

    After initial data_sec.build(), .xdat may contain absolute pointers back
    to PD2 DLL addresses that weren't included in the initial copy.  This
    function scans for such pointers and:
    - Code targets: recursively transplants the function
    - Data targets: requests the range and rebuilds .xdat
    Repeats until no new references are found or max_iterations reached.

    max_total_size: if nonzero, stop when code+data exceeds this byte budget
                    (prevents overflowing the DLL's address gap).
    """
    pd2_pe = {k: v["pe"] for k, v in pd2_info.items()}
    pd2_data_raw = {k: v["raw"] for k, v in pd2_info.items()}
    pd2_data_secs = {k: v["data_secs"] for k, v in pd2_info.items()}

    stats = {"iterations": 0, "new_code": 0, "new_data": 0}

    for iteration in range(max_iterations):
        # Check size budget before each pass
        if max_total_size:
            current = len(code_sec.data) + len(data_sec.data)
            if current >= max_total_size:
                log.info(f"    Deep resolve: stopping at budget "
                         f"({current} >= {max_total_size})")
                break
        new_code = 0
        new_data = 0

        for (dll_lower, range_start), (xdat_offset, range_size) in list(
            data_sec.range_map.items()
        ):
            if dll_lower not in pd2_info:
                continue
            info = pd2_info[dll_lower]
            pref_base = info["pref_base"]
            reloc_set = info["relocs"]
            dll_size = info["size"]
            iat_range = info.get("iat_range", (0, 0))

            for i in range(0, range_size - 3):
                src_rva = range_start + i
                if src_rva not in reloc_set:
                    continue

                if xdat_offset + i + 4 > len(data_sec.data):
                    continue
                val = struct.unpack_from("<I", data_sec.data, xdat_offset + i)[0]
                if val < pref_base:
                    continue
                ptr_rva = val - pref_base
                if ptr_rva == 0 or ptr_rva >= dll_size:
                    continue

                # Skip IAT pointers — handled separately in fixup_all
                if iat_range[0] <= ptr_rva < iat_range[1]:
                    continue

                # Already resolved?
                if code_sec.get_offset(dll_lower, ptr_rva) is not None:
                    continue
                if data_sec.translate(dll_lower, ptr_rva) is not None:
                    continue

                # Classify target as code or data
                is_code = any(
                    sec.VirtualAddress <= ptr_rva
                    < sec.VirtualAddress
                    + (sec.Misc_VirtualSize or sec.SizeOfRawData)
                    for sec in info["pe"].sections
                    if sec.Characteristics & 0x20000000  # EXECUTE
                )

                if is_code:
                    # Check budget before transplanting (can add many funcs)
                    if max_total_size:
                        current = len(code_sec.data) + len(data_sec.data)
                        if current >= max_total_size:
                            continue
                    ok = recursive_transplant(
                        dll_lower, ptr_rva, code_sec, data_sec, pd2_info
                    )
                    if ok:
                        new_code += 1
                else:
                    in_data = any(
                        s <= ptr_rva < e for s, e, _ in info["data_secs"]
                    )
                    if in_data:
                        data_sec.request(dll_lower, ptr_rva, 256)
                        new_data += 1

        stats["iterations"] = iteration + 1

        if new_code == 0 and new_data == 0:
            log.info(
                f"    Deep resolve converged after {iteration + 1} iteration(s)"
            )
            break

        stats["new_code"] += new_code
        stats["new_data"] += new_data
        log.info(
            f"    Deep resolve pass {iteration + 1}: "
            f"+{new_code} code, +{new_data} data"
        )

        # Rebuild data section with all pending (old + new)
        data_sec.data = bytearray()
        data_sec.range_map = {}
        data_sec.build(pd2_pe, pd2_data_raw, pd2_data_secs, runtime_dumps)

    return stats


def generate_init_stub(inits: list[tuple[int, int]], target_base: int) -> tuple[bytes, list[int]]:
    """Generate x86 initialization stub that sets global variables at DLL load.

    Args:
        inits: list of (rva, value) — globals to initialize
        target_base: ImageBase of the target DLL (for absolute addresses)

    Returns:
        (stub_bytes, reloc_rvas) — the stub code and list of RVAs within
        the stub that need relocation entries (the address operands of
        each MOV [addr], imm32 instruction).
    """
    code = bytearray()
    reloc_offsets = []  # offsets within stub that need relocs

    for rva, value in inits:
        addr = target_base + rva
        # MOV DWORD PTR [imm32], imm32  (C7 05 addr value)
        code += b'\xC7\x05'
        reloc_offsets.append(len(code))  # the address operand needs a reloc
        code += struct.pack('<I', addr)
        code += struct.pack('<I', value)

    code += b'\xC3'  # RET
    return bytes(code), reloc_offsets


def build_xdat_init_stub(code_sec: CodeSection, data_sec: DataSection,
                         code_rva: int, data_rva: int,
                         pd2_info: dict, target_base: int) -> tuple[bytes, list[int]]:
    """Build an initialization stub for .xdat globals that need non-zero values.

    Scans .xdat for zero DWORDs at relocatable positions where the PD2
    runtime dump has non-zero values. Generates MOV instructions to
    initialize them at DLL load time.

    Returns:
        (stub_bytes, reloc_rvas_within_stub) or (b'', []) if nothing to init.
    """
    if data_rva is None or not data_sec.data:
        return b'', []

    inits = []

    for (dll_lower, range_start), (xdat_offset, range_size) in data_sec.range_map.items():
        if dll_lower not in pd2_info:
            continue
        info = pd2_info[dll_lower]
        reloc_set = info["relocs"]
        pref_base = info["pref_base"]

        for i in range(0, range_size - 3, 4):
            src_rva = range_start + i
            if src_rva not in reloc_set:
                continue

            xdat_off = xdat_offset + i
            if xdat_off + 4 > len(data_sec.data):
                continue

            val = struct.unpack_from("<I", data_sec.data, xdat_off)[0]
            if val != 0:
                continue

            # This is a zero value at a relocatable position.
            # Check if the PE on-disk has a non-zero value that should be there.
            pe = info["pe"]
            try:
                file_off = pe.get_offset_from_rva(src_rva)
                if file_off is not None and file_off + 4 <= len(info["raw"]):
                    disk_val = struct.unpack_from("<I", info["raw"], file_off)[0]
                    if disk_val != 0:
                        # This pointer was on-disk but zeroed during sanitization
                        # or not copied. Initialize it in .xdat at load time.
                        xdat_rva = data_rva + xdat_off
                        # The value needs to be rebased: disk_val is relative to
                        # pref_base, but the pointer now lives in .xdat in the
                        # target DLL. The fixup_all pass should handle rebasing.
                        # We just restore the on-disk value here.
                        inits.append((xdat_rva, disk_val))
            except Exception:
                continue

    if not inits:
        return b'', []

    log.info(f"    Init stub: {len(inits)} zero-initialized globals to restore")
    return generate_init_stub(inits, target_base)
