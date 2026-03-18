"""Live memory differ between two game instances.

Compares .data sections of target DLLs between two running D2 processes.
Uses pymem for attachment by PID.

Usage:
    python mem_diff.py --pid1 1234 --pid2 5678 --dll D2COMMON.dll
    python mem_diff.py --pid1 1234 --pid2 5678 --all-dlls --filter nonzero
    python mem_diff.py --pid1 1234 --pid2 5678 --dll D2COMMON.dll --rebase --output diff.json
    python mem_diff.py --pid1 1234 --pid2 5678 --all-dlls --kb
"""
import sys
sys.stdout.reconfigure(line_buffering=True)

import argparse
import json
import os
import struct
import time

import pymem

from dbg_common import (
    TARGET_DLLS, kb_available, kb_store_note,
)


def get_module_bases(pm):
    """Get base addresses of target DLLs in a process via pymem."""
    bases = {}
    for mod in pm.list_modules():
        name = mod.name
        for target in TARGET_DLLS:
            if name.lower() == target.lower():
                bases[name] = mod.lpBaseOfDll
                break
    return bases


def get_data_sections_pymem(pm, module_base):
    """Read PE headers from process and return data sections."""
    from dbg_common import Section

    try:
        dos = pm.read_bytes(module_base, 0x40)
    except Exception:
        return []
    e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]

    try:
        pe_hdr = pm.read_bytes(module_base + e_lfanew, 0x18)
    except Exception:
        return []
    num_sections = struct.unpack_from("<H", pe_hdr, 6)[0]
    opt_hdr_size = struct.unpack_from("<H", pe_hdr, 20)[0]

    sec_offset = e_lfanew + 0x18 + opt_hdr_size
    try:
        sec_data = pm.read_bytes(module_base + sec_offset, num_sections * 40)
    except Exception:
        return []

    sections = []
    for i in range(num_sections):
        off = i * 40
        name = sec_data[off:off + 8].rstrip(b'\x00').decode('ascii', errors='replace')
        vs = struct.unpack_from("<I", sec_data, off + 8)[0]
        rva = struct.unpack_from("<I", sec_data, off + 12)[0]
        raw = struct.unpack_from("<I", sec_data, off + 16)[0]
        chars = struct.unpack_from("<I", sec_data, off + 36)[0]
        is_read = bool(chars & 0x40000000)
        is_exec = bool(chars & 0x20000000)
        if is_read and not is_exec:
            sections.append(Section(name, rva, vs, raw, chars))

    return sections


def classify_value(val, all_bases):
    """Classify a DWORD value as a pointer into a known module or as data."""
    for name, base in all_bases.items():
        # Rough heuristic: module image is typically < 2MB
        if base <= val < base + 0x200000:
            rva = val - base
            return f"ptr to {name}+0x{rva:X}"
    if val == 0:
        return "zero"
    if val < 0x10000:
        return "small integer"
    if 0x10000 <= val <= 0x7FFFFFFF:
        return "possible pointer"
    return "data"


def diff_section(pm1, pm2, dll_name, base1, base2, sec, rebase=False,
                 bases1=None, bases2=None, filter_mode="all"):
    """Diff a single section between two processes.

    Returns list of diff entries.
    """
    size = sec.virtual_size or sec.raw_size
    if size == 0:
        return []

    try:
        data1 = pm1.read_bytes(base1 + sec.rva, size)
        data2 = pm2.read_bytes(base2 + sec.rva, size)
    except Exception as e:
        print(f"  [!] Failed to read {dll_name} {sec.name}: {e}")
        return []

    diffs = []
    for off in range(0, min(len(data1), len(data2)) - 3, 4):
        v1 = struct.unpack_from("<I", data1, off)[0]
        v2 = struct.unpack_from("<I", data2, off)[0]

        if v1 == v2:
            continue

        # Rebase normalization: check if both are base+same_rva for any module
        if rebase and bases1 and bases2:
            is_reloc_same = False
            for name in bases1:
                b1 = bases1.get(name)
                b2 = bases2.get(name)
                if b1 is None or b2 is None:
                    continue
                if b1 <= v1 < b1 + 0x200000 and b2 <= v2 < b2 + 0x200000:
                    rva1 = v1 - b1
                    rva2 = v2 - b2
                    if rva1 == rva2:
                        is_reloc_same = True
                        break
            if is_reloc_same:
                continue

        # Filter
        if filter_mode == "nonzero" and v2 == 0 and v1 == 0:
            continue

        rva = sec.rva + off
        note1 = classify_value(v1, bases1 or {})
        note2 = classify_value(v2, bases2 or {})

        diffs.append({
            "rva": f"0x{rva:08X}",
            "offset_in_section": f"0x{off:08X}",
            "pid1": f"0x{v1:08X}",
            "pid2": f"0x{v2:08X}",
            "note_pid1": note1,
            "note_pid2": note2,
        })

    return diffs


def main():
    parser = argparse.ArgumentParser(description="Memory differ for D2 instances")
    parser.add_argument("--pid1", type=int, required=True, help="PID of first instance (PD2)")
    parser.add_argument("--pid2", type=int, required=True, help="PID of second instance (transplant)")
    parser.add_argument("--dll", default=None, help="Specific DLL to diff")
    parser.add_argument("--all-dlls", action="store_true", help="Diff all target DLLs")
    parser.add_argument("--rebase", action="store_true",
                        help="Normalize relocated pointers (filter same-RVA refs)")
    parser.add_argument("--filter", choices=["all", "nonzero"], default="all",
                        help="Filter mode: 'nonzero' skips zero-vs-zero diffs")
    parser.add_argument("--output", default=None, help="JSON output file")
    parser.add_argument("--summary", action="store_true", help="Print summary only")
    parser.add_argument("--limit", type=int, default=0, help="Max diffs per section (0=unlimited)")
    parser.add_argument("--kb", action="store_true", help="Store results in RE-KB")
    args = parser.parse_args()

    if not args.dll and not args.all_dlls:
        parser.error("Specify --dll or --all-dlls")

    # Attach to both processes
    print(f"Attaching to PID {args.pid1} (instance 1)...")
    pm1 = pymem.Pymem()
    pm1.open_process_from_id(args.pid1)

    print(f"Attaching to PID {args.pid2} (instance 2)...")
    pm2 = pymem.Pymem()
    pm2.open_process_from_id(args.pid2)

    # Get module bases
    bases1 = get_module_bases(pm1)
    bases2 = get_module_bases(pm2)

    print(f"Instance 1 modules: {', '.join(f'{n}@0x{b:08X}' for n, b in bases1.items())}")
    print(f"Instance 2 modules: {', '.join(f'{n}@0x{b:08X}' for n, b in bases2.items())}")

    # Determine which DLLs to diff
    if args.all_dlls:
        dll_list = [n for n in bases1 if n in bases2]
    else:
        dll_list = [args.dll]
        # Validate
        for dll in dll_list:
            if dll not in bases1:
                print(f"ERROR: {dll} not found in instance 1")
                sys.exit(1)
            if dll not in bases2:
                print(f"ERROR: {dll} not found in instance 2")
                sys.exit(1)

    all_diffs = {}
    total_diffs = 0

    for dll_name in sorted(dll_list):
        b1 = bases1[dll_name]
        b2 = bases2[dll_name]

        sections = get_data_sections_pymem(pm1, b1)
        if not sections:
            print(f"  {dll_name}: no data sections found")
            continue

        dll_diffs = []
        for sec in sections:
            diffs = diff_section(pm1, pm2, dll_name, b1, b2, sec,
                                 rebase=args.rebase, bases1=bases1, bases2=bases2,
                                 filter_mode=args.filter)

            if args.limit and len(diffs) > args.limit:
                diffs = diffs[:args.limit]

            dll_diffs.extend(diffs)
            count = len(diffs)
            size = sec.virtual_size or sec.raw_size
            print(f"  {dll_name} {sec.name}: {count} differing DWORDs "
                  f"(section size: 0x{size:X})")

        all_diffs[dll_name] = dll_diffs
        total_diffs += len(dll_diffs)

    print(f"\nTotal: {total_diffs} differing DWORDs across {len(dll_list)} DLLs")

    # Output
    if not args.summary:
        result = {
            "pid1": args.pid1,
            "pid2": args.pid2,
            "rebase": args.rebase,
            "filter": args.filter,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "diffs": all_diffs,
            "total_diffs": total_diffs,
        }

        if args.output:
            with open(args.output, "w") as f:
                json.dump(result, f, indent=2)
            print(f"Written to {args.output}")
        else:
            # Print first few diffs per DLL
            for dll_name, diffs in all_diffs.items():
                if diffs:
                    print(f"\n--- {dll_name} (first 10 of {len(diffs)}) ---")
                    for d in diffs[:10]:
                        print(f"  {d['rva']}: {d['pid1']} vs {d['pid2']}  "
                              f"[{d['note_pid1']}] vs [{d['note_pid2']}]")

    # KB integration
    if args.kb:
        _store_to_kb(all_diffs, total_diffs, args)

    pm1.close_process()
    pm2.close_process()


def _store_to_kb(all_diffs, total_diffs, args):
    """Store diff results in RE-KB."""
    if not kb_available():
        print("[kb] RE-KB not available, skipping")
        return

    lines = [f"Total: {total_diffs} differing DWORDs\n"]
    for dll_name, diffs in all_diffs.items():
        if not diffs:
            continue
        lines.append(f"### {dll_name} ({len(diffs)} diffs)")
        # Show top 20 most interesting (non-zero in pid1, zero in pid2)
        interesting = [d for d in diffs if d["pid2"] == "0x00000000" and d["pid1"] != "0x00000000"]
        for d in interesting[:20]:
            lines.append(f"- `{d['rva']}`: {d['pid1']} ({d['note_pid1']}) vs zero")

    content = "## Memory Diff: PD2 vs Transplant\n\n" + "\n".join(lines)
    kb_store_note(
        title=f"Memory Diff: PD2 vs Transplant ({time.strftime('%Y-%m-%d %H:%M')})",
        content=content,
        folder="transplant/diffs",
        tags=["memdiff", "transplant"],
        source="mem_diff",
    )
    print("[kb] Stored diff summary in RE-KB")


if __name__ == "__main__":
    main()
