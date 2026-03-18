"""Targeted investigation of the D2Common+0x0804EA crash.

Static analysis findings:
  - The crash address (D2Common+0x0804EA) is in .text section (vanilla code)
  - The instruction is: mov [esp+0x268], 0x70 — writes a constant to the stack
  - This instruction CANNOT cause "READ at 0x00000001"
  - The crash likely occurs INSIDE the called function at 0x6FDAEF40 (D2Common+0x05EF40)

Function analysis (D2Common+0x080000):
  - Skills column table builder
  - sub esp, 0x62C — massive stack frame
  - Reads global [0x6FDE9E1C] (.data+0xE1C) at function start
  - Builds ~50-entry descriptor table on the stack (column ID, .rdata string ptr, flags)
  - Calls D2Common+0x05EF40 to process the table
  - Stores result to [0x6FDF1400] (.data+0x8400)

Called function (D2Common+0x05EF40):
  - sub esp, 0x20C
  - Checks [0x6FDF145C] (.data+0x845C) — if zero, skips main logic
  - Uses EBP as allocated buffer pointer (mov ebp, eax after allocation call)
  - If allocation fails or global is uninitialized, EBP could be 1 → "READ at 0x1"

Critical globals to check (PD2 vs transplant):
  - .data+0x0E1C (0x6FDE9E1C): Skills system base pointer
  - .data+0x0E20 (0x6FDE9E20): Secondary check in called function
  - .data+0x8400 (0x6FDF1400): Result storage for column table
  - .data+0x845C (0x6FDF145C): Gate variable — if zero, function takes early exit

Usage:
  1. First run dump_dll_data.py --late-attach to get PD2 in-game ground truth
  2. Then run this script to check the specific globals

    python crash_analysis_0804EA.py --pd2-dumps C:\\tmp\\pd2_data_dumps
                                     --transplant-dir C:\\Diablo2\\ProjectD2
"""
import sys
sys.stdout.reconfigure(line_buffering=True)

import argparse
import os
import struct


# Critical globals in D2Common .data section
# (offset_in_data_section, description)
CRITICAL_GLOBALS = [
    (0x0E1C, "Skills system base pointer (read at func start +0x06)"),
    (0x0E20, "Secondary skills check (read at +0x05EF9D)"),
    (0x8400, "Column table result storage (written at +0x080E70)"),
    (0x845C, "Gate variable: if zero, func takes early exit (checked at +0x05EF46)"),
]

# Additional globals that the called function reads
RELATED_GLOBALS = [
    (0x8400 + i * 4, f"Column table area +0x{i*4:X}")
    for i in range(32)  # check 128 bytes around the result area
]


def read_dword_from_dump(dump_path, offset):
    """Read a DWORD from a binary dump file at the given offset."""
    if not os.path.exists(dump_path):
        return None
    with open(dump_path, "rb") as f:
        f.seek(offset)
        data = f.read(4)
        if len(data) < 4:
            return None
        return struct.unpack("<I", data)[0]


def find_dump(base_dir, dll_name, section_name):
    """Find a dump file in the expected locations."""
    safe = section_name.replace('.', '_')
    for subdir in ["ingame", "menu", ""]:
        path = os.path.join(base_dir, subdir, f"{dll_name}_{safe}.bin")
        if os.path.exists(path):
            return path
    return None


def main():
    parser = argparse.ArgumentParser(description="Crash 0x0804EA investigation")
    parser.add_argument("--pd2-dumps", default=r"C:\tmp\pd2_data_dumps",
                        help="PD2 ground truth dump directory")
    parser.add_argument("--crash-dumps", default=None,
                        help="Crash-time dump directory (from crash_analyze.py)")
    parser.add_argument("--transplant-dir", default=r"C:\Diablo2\ProjectD2",
                        help="Transplanted game directory (for on-disk .data)")
    args = parser.parse_args()

    print("=" * 60)
    print("D2Common+0x0804EA Crash Investigation")
    print("=" * 60)
    print()
    print("Function: Skills Column Table Builder (D2Common+0x080000)")
    print("Crash type: READ at 0x00000001 (EBP=1, all regs zero)")
    print("Root cause hypothesis: uninitialized global in .data section")
    print()

    # Check PD2 ground truth
    pd2_dump = find_dump(args.pd2_dumps, "D2Common.dll", ".data")
    if pd2_dump:
        print(f"PD2 ground truth: {pd2_dump}")
    else:
        pd2_dump = find_dump(args.pd2_dumps, "D2COMMON.dll", ".data")
        if pd2_dump:
            print(f"PD2 ground truth: {pd2_dump}")
        else:
            print(f"[!] No PD2 .data dump found in {args.pd2_dumps}")
            print("    Run: python dump_dll_data.py --late-attach --navigate --char-name Vin")
            print()

    # Check crash dumps
    crash_dump = None
    if args.crash_dumps:
        crash_dump = find_dump(args.crash_dumps, "D2Common.dll", ".data")
        if not crash_dump:
            crash_dump = find_dump(args.crash_dumps, "D2COMMON.dll", ".data")

    # Check on-disk transplanted .data
    tp_dll = os.path.join(args.transplant_dir, "D2Common.dll")
    if not os.path.exists(tp_dll):
        tp_dll = os.path.join(args.transplant_dir, "D2COMMON.dll")

    print()
    print("--- Critical Globals ---")
    print(f"{'Offset':>10s}  {'PD2':>12s}  {'Crash':>12s}  Description")
    print("-" * 75)

    for offset, desc in CRITICAL_GLOBALS:
        pd2_val = read_dword_from_dump(pd2_dump, offset) if pd2_dump else None
        crash_val = read_dword_from_dump(crash_dump, offset) if crash_dump else None

        pd2_str = f"0x{pd2_val:08X}" if pd2_val is not None else "---"
        crash_str = f"0x{crash_val:08X}" if crash_val is not None else "---"

        # Highlight mismatches
        flag = ""
        if pd2_val is not None and crash_val is not None:
            if pd2_val != crash_val:
                flag = " *** MISMATCH"
            elif pd2_val == 0:
                flag = " (both zero)"
        elif crash_val is not None and crash_val == 0:
            flag = " ** ZERO (likely uninitialized)"

        print(f"  +0x{offset:04X}  {pd2_str}  {crash_str}  {desc}{flag}")

    if pd2_dump:
        print()
        print("--- Column Table Area (.data+0x8400..+0x8480) ---")
        print(f"{'Offset':>10s}  {'PD2':>12s}  {'Crash':>12s}")
        print("-" * 40)
        for offset, desc in RELATED_GLOBALS[:16]:
            pd2_val = read_dword_from_dump(pd2_dump, offset)
            crash_val = read_dword_from_dump(crash_dump, offset) if crash_dump else None
            pd2_str = f"0x{pd2_val:08X}" if pd2_val is not None else "---"
            crash_str = f"0x{crash_val:08X}" if crash_val is not None else "---"
            flag = ""
            if pd2_val is not None and crash_val is not None and pd2_val != crash_val:
                flag = " ***"
            print(f"  +0x{offset:04X}  {pd2_str}  {crash_str}{flag}")

    print()
    print("--- Next Steps ---")
    if not pd2_dump:
        print("1. Get PD2 in-game ground truth:")
        print("   python dump_dll_data.py --late-attach --navigate --char-name Vin")
    if not crash_dump:
        print("2. Get crash-time dumps:")
        print("   python crash_analyze.py --late-attach --navigate --char-name Vin \\")
        print("       --good-dumps C:\\tmp\\pd2_data_dumps")
    print("3. Re-run this script with both dumps to identify exact mismatches")
    print("4. Check if .data+0x845C (gate variable) is zero in transplant")
    print("   -> If zero: function takes early exit, returns NULL, caller crashes")
    print("   -> Fix: initialize this global from PD2 ground truth data")


if __name__ == "__main__":
    main()
