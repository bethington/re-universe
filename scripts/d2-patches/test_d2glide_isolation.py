"""D2Glide.dll sub-patch isolation tester.

Tests each group of D2Glide patches independently to find the crash cause.
Groups:
  A) Display fix (GDI32 imports + DC/Bitmap patches)
  B) Surface dimensions (6 patches: widths/heights for modes 0/2)
  C) Enum redirect (2 patches: 7->0xFF, 8->0xFF)
  D) BinkVideo cave (2 patches: dest_height fix)
  E) All renderer patches WITHOUT display fix
  F) Display fix ONLY
"""

import subprocess
import sys
import time
import shutil
import os

GAME_DIR = r"C:\Diablo2\ProjectD2_dlls_removed"
DLL_NAME = "D2Glide.dll"
DLL_PATH = os.path.join(GAME_DIR, DLL_NAME)
BACKUP_PATH = DLL_PATH + ".orig"
PATCHER = os.path.join(os.path.dirname(__file__), "patch_resolution_v5.py")

# RVAs and their original/patched hex for each group
SURFACE_DIM_PATCHES = [
    (0xDCDB, "80020000", "00050000"),  # Surface W mode 0: 640->1280
    (0xDCE5, "e0010000", "d0020000"),  # Surface H mode 0: 480->720
    (0xDAFB, "20030000", "00050000"),  # Width comparison: 800->1280
    (0xDCFC, "20030000", "00050000"),  # Surface W mode 2: 800->1280
    (0xDD06, "58020000", "d0020000"),  # Surface H mode 2: 600->720
    (0x7919, "80020000", "00050000"),  # Width validation: 640->1280
]

ENUM_REDIRECT_PATCHES = [
    (0xDCD1, "07000000", "ff000000"),  # Enum mode 0: 7->0xFF
    (0xDCF2, "08000000", "ff000000"),  # Enum mode 2: 8->0xFF
]

BINK_PATCHES = [
    (0x8BB0, "cccccccccccccccccccccccccccccccc",
             "528b542414ff35045b866fe987040000"),
    (0x903E, "8b4804528b54241451",
             "e96dfbffff90909090"),
]


def restore_vanilla():
    """Restore D2Glide.dll to vanilla."""
    if os.path.exists(BACKUP_PATH):
        shutil.copy2(BACKUP_PATH, DLL_PATH)
    # Also restore all other DLLs
    subprocess.run([sys.executable, PATCHER, GAME_DIR, "--restore"],
                   capture_output=True)


def apply_raw_patches(patches):
    """Apply raw byte patches to D2Glide.dll (no display fix)."""
    with open(DLL_PATH, "r+b") as f:
        # D2Glide.dll: .text VA=0x1000, file offset = RVA (1:1 mapping for .text)
        # Actually need to check - the RVAs are relative to image base
        # For D2Glide.dll sections:
        #   .text VA=0x001000 VS=0xF53D RS=0x10000
        #   .rdata VA=0x011000 VS=0x2278 RS=0x3000
        #   .data VA=0x014000 VS=0x3F58 RS=0x2000
        # File offset = RVA for .text section (VA == file offset when VA=0x1000
        # and PointerToRawData=0x1000)
        for rva, orig_hex, new_hex in patches:
            new_bytes = bytes.fromhex(new_hex)
            # RVA to file offset: for .text section, file_offset = rva
            # (since VirtualAddress=0x1000 and PointerToRawData=0x400 or 0x1000)
            # Need to compute properly. Let's use pefile.
            pass

    # Actually, let's use the patcher's PEEditor to do this properly
    # Import from the patcher
    sys.path.insert(0, os.path.dirname(__file__))
    from patch_resolution_v5 import PEEditor
    ed = PEEditor(DLL_PATH)
    for rva, orig_hex, new_hex in patches:
        ed.expect_hex(rva, orig_hex, f"patch at 0x{rva:X}")
        ed.write_at(rva, bytes.fromhex(new_hex))
    ed.save()
    ed.close()


def apply_full_via_patcher():
    """Apply all D2Glide patches via the patcher."""
    subprocess.run([sys.executable, PATCHER, GAME_DIR, "--dll", "D2Glide.dll"],
                   capture_output=True)


def apply_display_fix_only():
    """Apply only the display fix (GDI32 imports) via patcher, no byte patches."""
    sys.path.insert(0, os.path.dirname(__file__))
    from patch_resolution_v5 import PEEditor, DISPLAY_FIX_TARGETS, apply_display_fix
    # Restore pristine first
    if os.path.exists(BACKUP_PATH):
        shutil.copy2(BACKUP_PATH, DLL_PATH)
    ed = PEEditor(DLL_PATH)
    apply_display_fix(ed, DISPLAY_FIX_TARGETS["d2glide.dll"])
    ed.save()
    ed.close()


def launch_and_check(label, wait_secs=12):
    """Launch game and check if it survives."""
    proc = subprocess.Popen(
        [os.path.join(GAME_DIR, "Game.exe"), "-3dfx", "-ns"],
        cwd=GAME_DIR,
    )
    time.sleep(wait_secs)
    alive = proc.poll() is None
    result = "ALIVE" if alive else f"CRASHED (exit={proc.returncode})"
    print(f"  {label}: {result}")
    if alive:
        proc.kill()
        time.sleep(2)
    return alive


def run_test(label, setup_fn):
    """Run a single isolation test."""
    restore_vanilla()
    time.sleep(1)
    setup_fn()
    time.sleep(1)
    return launch_and_check(label)


def main():
    results = {}

    # Test A: Surface dimensions only (no display fix, no enum, no bink)
    print("\n=== Test A: Surface dimensions only ===")
    results["A_surface"] = run_test("Surface dims", lambda: apply_raw_patches(SURFACE_DIM_PATCHES))

    # Test B: Enum redirect only
    print("\n=== Test B: Enum redirect only ===")
    results["B_enum"] = run_test("Enum redirect", lambda: apply_raw_patches(ENUM_REDIRECT_PATCHES))

    # Test C: BinkVideo only
    print("\n=== Test C: BinkVideo cave only ===")
    results["C_bink"] = run_test("BinkVideo", lambda: apply_raw_patches(BINK_PATCHES))

    # Test D: Display fix only (imports + DC/Bitmap)
    print("\n=== Test D: Display fix only ===")
    results["D_displayfix"] = run_test("Display fix", apply_display_fix_only)

    # Test E: All byte patches WITHOUT display fix
    print("\n=== Test E: All byte patches, NO display fix ===")
    all_byte_patches = SURFACE_DIM_PATCHES + ENUM_REDIRECT_PATCHES + BINK_PATCHES
    results["E_all_no_dispfix"] = run_test("All bytes no dispfix", lambda: apply_raw_patches(all_byte_patches))

    # Test F: Full patcher (display fix + all patches)
    print("\n=== Test F: Full patcher ===")
    results["F_full"] = run_test("Full patcher", apply_full_via_patcher)

    # Summary
    print("\n" + "=" * 50)
    print("  D2Glide Sub-Patch Isolation Results")
    print("=" * 50)
    for k, v in results.items():
        status = "OK" if v else "CRASHED"
        print(f"  {k:25s}: {status}")

    restore_vanilla()
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
