"""Binary-search hook bisection tool.

Isolates which specific hook(s) cause crashes by selectively disabling hooks
in the output DLLs and testing. Works at the post-processing level — restores
original bytes at hook sites without re-running the transplant.

Usage:
    python bisect_hooks.py --dll D2COMMON.dll              # auto-bisect
    python bisect_hooks.py --dll D2COMMON.dll --list        # list hooks
    python bisect_hooks.py --dll D2COMMON.dll --disable 3,5 # disable specific
    python bisect_hooks.py --dll D2COMMON.dll --test        # test current state
    python bisect_hooks.py --all                            # bisect all DLLs
"""

from __future__ import annotations
import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import time
from dataclasses import dataclass

import pefile

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
WORK_DIR = os.path.join(SCRIPT_DIR, "output_v2")
OUTPUT_DIR = os.path.join(os.path.dirname(SCRIPT_DIR), "output_exe")
CATALOG_PATH = os.path.join(OUTPUT_DIR, "_metadata", "hook_catalog.json")
BACKUP_DIR = r"C:\Diablo2\ProjectD2_backup"
GAME_DIR = r"C:\Diablo2\ProjectD2"

TRANSPLANTED_DLLS = {"d2client.dll", "d2common.dll", "d2game.dll",
                     "d2multi.dll", "d2win.dll"}


@dataclass
class Hook:
    index: int
    hook_type: str
    rva: int
    size: int
    orig: bytes
    new_bytes: bytes
    tmod: str
    toff: int
    src: str


def load_hooks(catalog: list[dict], dll_name: str) -> list[Hook]:
    """Extract active CALL/JMP hooks for a specific DLL."""
    hooks = []
    idx = 0
    for h in catalog:
        if h["src"].lower() != dll_name.lower():
            continue
        if h["type"] not in ("CALL", "JMP"):
            continue
        hooks.append(Hook(
            index=idx,
            hook_type=h["type"],
            rva=h["rva"],
            size=h["sz"],
            orig=bytes.fromhex(h["orig"]),
            new_bytes=bytes.fromhex(h["new"]),
            tmod=h.get("tmod") or "",
            toff=h.get("toff", 0),
            src=h["src"],
        ))
        idx += 1
    return hooks


def get_active_hooks(dll_path: str, hooks: list[Hook]) -> list[Hook]:
    """Return hooks that are currently active (not reverted) in the DLL."""
    with open(dll_path, "rb") as f:
        dll_data = f.read()

    pe = pefile.PE(data=dll_data, fast_load=True)
    active = []

    for hook in hooks:
        file_off = pe.get_offset_from_rva(hook.rva)
        if file_off is None:
            continue
        current = dll_data[file_off:file_off + hook.size]
        if current != hook.orig:
            active.append(hook)

    pe.close()
    return active


def disable_hooks(dll_path: str, hooks_to_disable: list[Hook],
                  backup_path: str = None):
    """Disable specific hooks by restoring original bytes."""
    with open(dll_path, "rb") as f:
        dll_data = bytearray(f.read())

    pe = pefile.PE(data=bytes(dll_data), fast_load=True)

    # If orig bytes are truncated (sz > len(orig)), try backup
    backup_data = None
    backup_pe = None
    if backup_path and os.path.exists(backup_path):
        with open(backup_path, "rb") as f:
            backup_data = f.read()
        try:
            backup_pe = pefile.PE(data=backup_data, fast_load=True)
        except pefile.PEFormatError:
            backup_data = None

    disabled = 0
    for hook in hooks_to_disable:
        file_off = pe.get_offset_from_rva(hook.rva)
        if file_off is None:
            continue

        # Get original bytes
        orig = hook.orig
        if len(orig) < hook.size and backup_pe:
            bak_off = backup_pe.get_offset_from_rva(hook.rva)
            if bak_off is not None and bak_off + hook.size <= len(backup_data):
                orig = backup_data[bak_off:bak_off + hook.size]

        if len(orig) < hook.size:
            # Pad with NOPs as last resort
            orig = orig + b'\x90' * (hook.size - len(orig))

        dll_data[file_off:file_off + hook.size] = orig[:hook.size]
        disabled += 1

    pe.close()
    if backup_pe:
        backup_pe.close()

    with open(dll_path, "wb") as f:
        f.write(dll_data)

    return disabled


def enable_hooks(dll_path: str, hooks_to_enable: list[Hook]):
    """Re-enable specific hooks by writing their modified bytes."""
    with open(dll_path, "rb") as f:
        dll_data = bytearray(f.read())

    pe = pefile.PE(data=bytes(dll_data), fast_load=True)

    enabled = 0
    for hook in hooks_to_enable:
        file_off = pe.get_offset_from_rva(hook.rva)
        if file_off is None:
            continue

        new_bytes = hook.new_bytes
        if len(new_bytes) < hook.size:
            new_bytes = new_bytes + b'\x90' * (hook.size - len(new_bytes))

        dll_data[file_off:file_off + hook.size] = new_bytes[:hook.size]
        enabled += 1

    pe.close()

    with open(dll_path, "wb") as f:
        f.write(dll_data)

    return enabled


def deploy_and_test(timeout: int = 60) -> str:
    """Deploy current output_v2 DLLs and test if game crashes.

    Returns: 'pass' (reached menu/game), 'crash', or 'timeout'.
    """
    # Deploy
    deploy_cmd = [sys.executable, os.path.join(SCRIPT_DIR, "snapshot_deploy.py"),
                  "deploy", "--source", WORK_DIR, "--game-dir", GAME_DIR]
    subprocess.run(deploy_cmd, capture_output=True, timeout=30)

    # Kill existing
    kill_cmd = [sys.executable, os.path.join(SCRIPT_DIR, "game_manager.py"), "kill"]
    subprocess.run(kill_cmd, capture_output=True, timeout=10)
    time.sleep(1)

    # Launch test harness
    test_cmd = [sys.executable, os.path.join(SCRIPT_DIR, "test_harness.py"),
                "--no-deploy", "--debugger", "--timeout", str(timeout)]

    try:
        result = subprocess.run(test_cmd, capture_output=True, text=True,
                               timeout=timeout + 30)
        output = result.stdout + result.stderr

        if "in_game" in output or "MENU" in output:
            return "pass"
        elif "crash" in output.lower() or "AV at" in output:
            return "crash"
        elif "exit" in output.lower():
            return "crash"  # treat unexpected exit as crash
        else:
            return "timeout"
    except subprocess.TimeoutExpired:
        return "timeout"
    finally:
        subprocess.run(kill_cmd, capture_output=True, timeout=10)


def bisect_dll(dll_name: str, hooks: list[Hook], auto_test: bool = True,
               timeout: int = 60):
    """Binary search to find the hook(s) causing crashes."""
    dll_path = os.path.join(WORK_DIR, dll_name)
    backup_path = os.path.join(BACKUP_DIR, dll_name)

    active = get_active_hooks(dll_path, hooks)
    if not active:
        print(f"  No active hooks in {dll_name}")
        return []

    print(f"\n{'='*60}")
    print(f"  Bisecting {dll_name}: {len(active)} active hooks")
    print(f"{'='*60}")

    # Save original state
    original_path = dll_path + ".bisect_backup"
    shutil.copy2(dll_path, original_path)

    try:
        culprits = _bisect_recursive(dll_path, backup_path, active,
                                     auto_test, timeout, depth=0)
    finally:
        # Restore original
        shutil.copy2(original_path, dll_path)
        os.remove(original_path)

    return culprits


def _bisect_recursive(dll_path: str, backup_path: str, hooks: list[Hook],
                      auto_test: bool, timeout: int, depth: int) -> list[Hook]:
    """Recursive binary search on hook list."""
    indent = "  " * (depth + 1)

    if len(hooks) == 0:
        return []

    if len(hooks) == 1:
        # Test with this single hook disabled
        print(f"{indent}Testing hook #{hooks[0].index} "
              f"(RVA 0x{hooks[0].rva:X} -> {hooks[0].tmod}+0x{hooks[0].toff:X})...")

        # Restore from bisect backup, then disable this one hook
        orig_backup = dll_path + ".bisect_backup"
        shutil.copy2(orig_backup, dll_path)
        disable_hooks(dll_path, hooks, backup_path)

        if auto_test:
            result = deploy_and_test(timeout)
            print(f"{indent}  Result: {result}")
            if result == "pass":
                print(f"{indent}  >>> CULPRIT FOUND: hook #{hooks[0].index}")
                return hooks
            else:
                return []
        else:
            answer = input(f"{indent}  Did disabling fix the crash? (y/n): ")
            return hooks if answer.lower() == 'y' else []

    # Split in half
    mid = len(hooks) // 2
    first_half = hooks[:mid]
    second_half = hooks[mid:]

    # Disable first half, test
    print(f"{indent}Disabling hooks {first_half[0].index}-{first_half[-1].index} "
          f"({len(first_half)} hooks), keeping {len(second_half)}...")

    orig_backup = dll_path + ".bisect_backup"
    shutil.copy2(orig_backup, dll_path)
    disable_hooks(dll_path, first_half, backup_path)

    if auto_test:
        result = deploy_and_test(timeout)
        print(f"{indent}  Result: {result}")
    else:
        result = input(f"{indent}  Result? (pass/crash): ").strip()

    if result == "pass":
        # Bug is in the disabled first half
        print(f"{indent}  Bug in first half ({len(first_half)} hooks)")
        shutil.copy2(orig_backup, dll_path)
        return _bisect_recursive(dll_path, backup_path, first_half,
                                auto_test, timeout, depth + 1)
    else:
        # Bug is in the kept second half (or in both halves)
        print(f"{indent}  Bug in second half ({len(second_half)} hooks)")
        shutil.copy2(orig_backup, dll_path)
        return _bisect_recursive(dll_path, backup_path, second_half,
                                auto_test, timeout, depth + 1)


def list_hooks(dll_name: str, hooks: list[Hook]):
    """Print all hooks for a DLL."""
    dll_path = os.path.join(WORK_DIR, dll_name)
    active = get_active_hooks(dll_path, hooks)
    active_rvas = {h.rva for h in active}

    print(f"\n{dll_name}: {len(hooks)} CALL/JMP hooks ({len(active)} active)")
    print(f"{'Idx':>4} {'Type':>4} {'RVA':>10} {'Target':>30} {'Status':>8}")
    print(f"{'---':>4} {'----':>4} {'---':>10} {'------':>30} {'------':>8}")

    for hook in hooks:
        status = "ACTIVE" if hook.rva in active_rvas else "reverted"
        target = f"{hook.tmod}+0x{hook.toff:X}" if hook.tmod else "unresolved"
        print(f"{hook.index:4d} {hook.hook_type:>4} 0x{hook.rva:08X} "
              f"{target:>30} {status:>8}")


def main():
    parser = argparse.ArgumentParser(description="Hook bisection tool")
    parser.add_argument("--dll", help="DLL to bisect")
    parser.add_argument("--all", action="store_true",
                        help="Bisect all transplanted DLLs")
    parser.add_argument("--list", action="store_true", help="List hooks")
    parser.add_argument("--disable", help="Comma-separated hook indices to disable")
    parser.add_argument("--enable", help="Comma-separated hook indices to enable")
    parser.add_argument("--test", action="store_true",
                        help="Test current state")
    parser.add_argument("--manual", action="store_true",
                        help="Manual mode (no auto-test)")
    parser.add_argument("--timeout", type=int, default=60,
                        help="Test timeout seconds")
    args = parser.parse_args()

    # Load catalog
    with open(CATALOG_PATH) as f:
        catalog = json.load(f)
    print(f"Loaded {len(catalog)} catalog entries")

    if args.all:
        dlls = sorted(TRANSPLANTED_DLLS)
    elif args.dll:
        dlls = [args.dll]
    else:
        parser.error("Specify --dll or --all")
        return 1

    for dll_name in dlls:
        hooks = load_hooks(catalog, dll_name)
        if not hooks:
            print(f"No CALL/JMP hooks for {dll_name}")
            continue

        if args.list:
            list_hooks(dll_name, hooks)

        elif args.disable:
            indices = [int(x) for x in args.disable.split(",")]
            to_disable = [h for h in hooks if h.index in indices]
            dll_path = os.path.join(WORK_DIR, dll_name)
            backup_path = os.path.join(BACKUP_DIR, dll_name)
            n = disable_hooks(dll_path, to_disable, backup_path)
            print(f"Disabled {n} hooks in {dll_name}")

        elif args.enable:
            indices = [int(x) for x in args.enable.split(",")]
            to_enable = [h for h in hooks if h.index in indices]
            dll_path = os.path.join(WORK_DIR, dll_name)
            n = enable_hooks(dll_path, to_enable)
            print(f"Enabled {n} hooks in {dll_name}")

        elif args.test:
            result = deploy_and_test(args.timeout)
            print(f"Test result: {result}")

        else:
            # Auto-bisect
            culprits = bisect_dll(dll_name, hooks,
                                 auto_test=not args.manual,
                                 timeout=args.timeout)
            if culprits:
                print(f"\n{'='*60}")
                print(f"  CULPRIT HOOKS for {dll_name}:")
                for h in culprits:
                    print(f"    #{h.index}: {h.hook_type} at RVA 0x{h.rva:X} "
                          f"-> {h.tmod}+0x{h.toff:X}")
                print(f"{'='*60}")
            else:
                print(f"\n  No single hook found as culprit in {dll_name}")
                print(f"  (crash may be from hook interaction or non-hook issue)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
