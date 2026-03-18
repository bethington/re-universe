"""Per-DLL .data section dumper — captures ground truth from a running PD2 game.

Launches Game.exe under debugger, waits for DLL loads, optionally navigates
to in-game state, then dumps .data sections of all target DLLs.

Supports --late-attach mode: launches game normally (no debugger), navigates
with SendInput to reach desired state, then attaches debugger to dump.

Usage:
    # Standard mode (menu dumps)
    python dump_dll_data.py [--game-dir C:\\Diablo2\\ProjectD2_backup]
                            [--output-dir C:\\tmp\\pd2_data_dumps]
                            [--idle-wait 8] [--include-rdata]
                            [--navigate] [--char-name Vin]
                            [--kb]

    # Late-attach mode (in-game dumps)
    python dump_dll_data.py --late-attach --navigate --char-name Vin
                            [--game-dir C:\\Diablo2\\ProjectD2_backup]
                            [--output-dir C:\\tmp\\pd2_data_dumps]
"""
import sys
sys.stdout.reconfigure(line_buffering=True)

import argparse
import json
import os
import struct
import subprocess
import time

from dbg_common import (
    k32, launch_under_debugger, resolve_dll_name,
    read_process_memory, get_data_sections_from_process, get_sections_from_process,
    enable_debug_privilege,
    DEBUG_EVENT, EXCEPTION_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT,
    EXIT_PROCESS_DEBUG_EVENT, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED,
    EXCEPTION_BREAKPOINT, EXCEPTION_ACCESS_VIOLATION,
    ALL_TRACKED_DLLS, PROCESS_ALL_ACCESS, kb_available, kb_store_note,
)
import ctypes
import ctypes.wintypes as wt

# DPI awareness (needed for SendInput coordinate mapping)
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass

user32 = ctypes.windll.user32

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
INPUT_HELPER = os.path.join(SCRIPT_DIR, "input_helper.py")
GAME_W, GAME_H = 800, 600

# Battle.net exclusion zone (800x600 coords)
BNET_ZONE = (380, 308, 570, 345)


def dump_sections(hProcess, dll_name, dll_base, output_dir, include_rdata=False):
    """Dump data sections of a DLL from process memory.

    Returns list of dicts with section metadata.
    """
    if include_rdata:
        sections = get_sections_from_process(hProcess, dll_base)
        # Filter to readable, non-executable sections
        sections = [s for s in sections
                    if (s.characteristics & 0x40000000) and not (s.characteristics & 0x20000000)]
    else:
        sections = get_data_sections_from_process(hProcess, dll_base)

    results = []
    for sec in sections:
        size = sec.virtual_size or sec.raw_size
        if size == 0:
            continue

        data = read_process_memory(hProcess, dll_base + sec.rva, size)
        if data is None:
            print(f"  [!] Failed to read {dll_name} {sec.name} (rva=0x{sec.rva:X}, size=0x{size:X})")
            continue

        # Count non-zero DWORDs
        nz = sum(1 for i in range(0, len(data) - 3, 4)
                 if struct.unpack_from("<I", data, i)[0] != 0)
        total = max(len(data) // 4, 1)

        # Write binary dump
        safe_name = sec.name.replace('.', '_').replace('/', '_')
        bin_file = os.path.join(output_dir, f"{dll_name}_{safe_name}.bin")
        with open(bin_file, "wb") as f:
            f.write(data)

        # Write metadata JSON
        meta = {
            "dll": dll_name,
            "section": sec.name,
            "rva": f"0x{sec.rva:08X}",
            "virtual_size": size,
            "dumped_size": len(data),
            "nonzero_dwords": nz,
            "total_dwords": total,
            "nonzero_pct": round(100 * nz / total, 1),
            "base": f"0x{dll_base:08X}",
        }
        json_file = os.path.join(output_dir, f"{dll_name}_{safe_name}.json")
        with open(json_file, "w") as f:
            json.dump(meta, f, indent=2)

        print(f"  {dll_name} {sec.name}: {len(data)} bytes, {nz}/{total} non-zero DWORDs ({meta['nonzero_pct']}%)")
        results.append(meta)

    return results


def click_sendinput(hwnd, gx, gy):
    """Click at game coordinates using SendInput (works when we're NOT a debugger)."""
    # Exclusion zone
    if BNET_ZONE[0] <= gx <= BNET_ZONE[2] and BNET_ZONE[1] <= gy <= BNET_ZONE[3]:
        print(f"  BLOCKED: ({gx},{gy}) in Battle.net zone!")
        return

    client_rect = wt.RECT()
    user32.GetClientRect(hwnd, ctypes.byref(client_rect))
    pt = wt.POINT(0, 0)
    user32.ClientToScreen(hwnd, ctypes.byref(pt))
    scale_x = client_rect.right / GAME_W
    scale_y = client_rect.bottom / GAME_H
    sx = int(pt.x + gx * scale_x)
    sy = int(pt.y + gy * scale_y)

    screen_w = user32.GetSystemMetrics(0)
    screen_h = user32.GetSystemMetrics(1)

    user32.SetForegroundWindow(hwnd)
    time.sleep(0.2)

    class MOUSEINPUT(ctypes.Structure):
        _fields_ = [
            ("dx", ctypes.c_long), ("dy", ctypes.c_long),
            ("mouseData", wt.DWORD), ("dwFlags", wt.DWORD),
            ("time", wt.DWORD), ("dwExtraInfo", ctypes.POINTER(ctypes.c_ulong)),
        ]

    class INPUT(ctypes.Structure):
        _fields_ = [("type", wt.DWORD), ("mi", MOUSEINPUT)]

    inp = INPUT()
    inp.type = 0
    inp.mi.dx = int(sx * 65535 / screen_w)
    inp.mi.dy = int(sy * 65535 / screen_h)
    inp.mi.dwFlags = 0x0001 | 0x8000  # MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE
    user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
    time.sleep(0.15)
    inp.mi.dwFlags = 0x0002  # MOUSEEVENTF_LEFTDOWN
    user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
    time.sleep(0.05)
    inp.mi.dwFlags = 0x0004  # MOUSEEVENTF_LEFTUP
    user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
    print(f"  Click game({gx},{gy}) -> screen({sx},{sy})")


def send_click_helper(hwnd_int, gx, gy, label=""):
    """Send click via separate input_helper.py process (works when we ARE a debugger)."""
    cmd = [sys.executable, INPUT_HELPER, str(hwnd_int), str(gx), str(gy),
           str(GAME_W), str(GAME_H)]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    status = result.stdout.strip() if result.stdout else "no output"
    print(f"  Click '{label}' ({gx},{gy}): {status}")
    return result.returncode == 0


def late_attach_navigate(game_exe, game_dir, char_name, difficulty, settle_time):
    """Launch game normally, navigate with SendInput, return (pid, hwnd).

    Phase 1: Launch game without debugger
    Phase 2: Wait for window and navigate to desired state using SendInput
    Returns (pid, hwnd) for subsequent debugger attach.
    """
    print(f"Launching {game_exe} (no debugger)...")
    proc = subprocess.Popen(
        [game_exe, "-w", "-ns", "-sndbkg"],
        cwd=game_dir,
    )
    pid = proc.pid
    print(f"PID: {pid}")

    # Wait for window
    print("Waiting for window...")
    hwnd = None
    for _ in range(30):
        time.sleep(1)
        hwnd = user32.FindWindowW(None, "Diablo II")
        if hwnd:
            break
    if not hwnd:
        print("ERROR: Window not found after 30s")
        proc.terminate()
        return None, None

    time.sleep(3)  # let menu fully render
    print(f"Window found: HWND={hwnd}")

    # Click SINGLE PLAYER
    print("Clicking SINGLE PLAYER...")
    click_sendinput(hwnd, 490, 294)
    time.sleep(3)

    # Click OK to enter game
    print("Clicking OK (enter game)...")
    click_sendinput(hwnd, 740, 570)
    time.sleep(2)

    # Click difficulty (Normal ~400,350)
    diff_y = {"normal": 350, "nightmare": 400, "hell": 450}.get(difficulty, 350)
    print(f"Clicking {difficulty} difficulty...")
    click_sendinput(hwnd, 400, diff_y)

    # Wait for in-game state to settle
    print(f"Waiting {settle_time}s for game to settle...")
    time.sleep(settle_time)

    return pid, hwnd


def attach_and_collect_dlls(pid, timeout=10):
    """Attach debugger to running process, collect DLL map.

    Returns (hProcess, dll_map, target_bases) or raises on failure.
    """
    print(f"Attaching debugger to PID {pid}...")
    if not enable_debug_privilege():
        print("WARNING: Could not enable SeDebugPrivilege (may need admin)")
    ok = k32.DebugActiveProcess(pid)
    if not ok:
        raise OSError(f"DebugActiveProcess failed: error {ctypes.GetLastError()}")
    print("Debugger attached!")

    hProcess = k32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hProcess:
        k32.DebugActiveProcessStop(pid)
        raise OSError(f"OpenProcess failed: error {ctypes.GetLastError()}")

    dll_map = {}
    target_bases = {}

    # Process initial debug events (attach breakpoint + DLL load notifications)
    print("Processing initial debug events...")
    start = time.time()
    last_event = start
    while time.time() - start < timeout:
        evt = DEBUG_EVENT()
        if not k32.WaitForDebugEvent(ctypes.byref(evt), 500):
            if time.time() - last_event > 3:
                break
            continue

        last_event = time.time()
        code = evt.dwDebugEventCode
        cont = DBG_CONTINUE

        if code == LOAD_DLL_DEBUG_EVENT:
            info = evt.u.LoadDll
            base = info.lpBaseOfDll
            name = resolve_dll_name(hProcess, info)
            if name:
                dll_map[base] = name
                for target in ALL_TRACKED_DLLS:
                    if name.lower() == target.lower():
                        target_bases[name] = base
                        print(f"  LOAD: {name} at 0x{base:08X}")
                        break
            if info.hFile:
                k32.CloseHandle(info.hFile)

        elif code == EXCEPTION_DEBUG_EVENT:
            exc = evt.u.Exception.ExceptionRecord
            if exc.ExceptionCode == EXCEPTION_BREAKPOINT:
                cont = DBG_CONTINUE  # Initial attach breakpoint
            elif exc.ExceptionCode == EXCEPTION_ACCESS_VIOLATION:
                cont = DBG_EXCEPTION_NOT_HANDLED
            else:
                cont = DBG_EXCEPTION_NOT_HANDLED

        k32.ContinueDebugEvent(evt.dwProcessId, evt.dwThreadId, cont)

    print(f"DLLs tracked: {sorted(target_bases.keys())}")
    return hProcess, dll_map, target_bases


def run_late_attach(args):
    """Late-attach mode: launch normally, navigate with SendInput, attach, dump."""
    game_exe = os.path.join(args.game_dir, "Game.exe")
    if not os.path.exists(game_exe):
        print(f"ERROR: {game_exe} not found")
        sys.exit(1)

    ingame_dir = os.path.join(args.output_dir, "ingame")
    os.makedirs(ingame_dir, exist_ok=True)

    # Phase 1: Launch and navigate
    pid, hwnd = late_attach_navigate(
        game_exe, args.game_dir,
        args.char_name, args.difficulty,
        settle_time=args.settle_time,
    )
    if pid is None:
        sys.exit(1)

    # Phase 2: Attach debugger and enumerate DLLs
    try:
        hProcess, dll_map, target_bases = attach_and_collect_dlls(pid)
    except OSError as e:
        print(f"ERROR: {e}")
        sys.exit(1)

    # Phase 3: Dump in-game .data sections
    all_results = {"ingame": []}
    print(f"\nDumping in-game .data sections to {ingame_dir}...")
    for name, base in sorted(target_bases.items()):
        results = dump_sections(hProcess, name, base, ingame_dir, args.include_rdata)
        all_results["ingame"].extend(results)

    # Write manifest
    manifest = {
        "game_dir": args.game_dir,
        "pid": pid,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "mode": "late-attach",
        "dlls": {name: f"0x{base:08X}" for name, base in target_bases.items()},
        "phases": {
            "ingame": {
                "count": len(all_results["ingame"]),
                "dir": ingame_dir,
                "success": len(all_results["ingame"]) > 0,
            },
        },
    }
    manifest_path = os.path.join(args.output_dir, "manifest.json")
    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=2)
    print(f"\nManifest written to {manifest_path}")

    if args.kb:
        _store_to_kb(all_results, args)

    # Detach debugger and terminate
    print("Detaching debugger and terminating game...")
    k32.DebugActiveProcessStop(pid)
    k32.TerminateProcess(hProcess, 0)
    k32.CloseHandle(hProcess)
    print("Done.")


def run_standard(args):
    """Standard mode: launch under debugger, dump menu + optionally navigate."""
    game_exe = os.path.join(args.game_dir, "Game.exe")
    if not os.path.exists(game_exe):
        print(f"ERROR: {game_exe} not found")
        sys.exit(1)

    menu_dir = os.path.join(args.output_dir, "menu")
    ingame_dir = os.path.join(args.output_dir, "ingame")
    os.makedirs(menu_dir, exist_ok=True)
    if args.navigate:
        os.makedirs(ingame_dir, exist_ok=True)

    print(f"Launching {game_exe} under debugger...")
    hProcess, hThread, pid, tid = launch_under_debugger(game_exe, args.game_dir)
    print(f"PID: {pid}")

    dll_map = {}
    target_bases = {}
    last_event_time = time.time()
    start = time.time()
    timeout = 120
    phase_a_done = False
    phase_b_done = False
    all_results = {"menu": [], "ingame": []}

    while time.time() - start < timeout:
        evt = DEBUG_EVENT()
        if not k32.WaitForDebugEvent(ctypes.byref(evt), 1000):
            idle = time.time() - last_event_time
            if idle > args.idle_wait and not phase_a_done:
                print(f"\nAll DLLs loaded (idle {idle:.0f}s). Phase A: menu-state dump...")
                for name, base in sorted(target_bases.items()):
                    results = dump_sections(hProcess, name, base, menu_dir, args.include_rdata)
                    all_results["menu"].extend(results)
                phase_a_done = True

                if args.navigate:
                    print("\nPhase B: navigating to in-game...")
                    from d2_auto import D2StateReader, D2Input, D2Navigator
                    state_reader = D2StateReader(hProcess, target_bases)
                    d2_input = D2Input(hProcess=hProcess, dll_bases=target_bases)
                    navigator = D2Navigator(state_reader, d2_input)

                    if navigator.navigate_to_game(
                        char_name=args.char_name,
                        difficulty=args.difficulty,
                        timeout=60,
                    ):
                        time.sleep(3)
                        print("\nPhase B: in-game dump...")
                        for name, base in sorted(target_bases.items()):
                            results = dump_sections(hProcess, name, base, ingame_dir, args.include_rdata)
                            all_results["ingame"].extend(results)
                        phase_b_done = True
                    else:
                        print("[!] Navigation failed — skipping in-game dump")

                manifest = {
                    "game_dir": args.game_dir,
                    "pid": pid,
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
                    "mode": "standard",
                    "dlls": {name: f"0x{base:08X}" for name, base in target_bases.items()},
                    "phases": {
                        "menu": {"count": len(all_results["menu"]), "dir": menu_dir},
                    },
                }
                if args.navigate:
                    manifest["phases"]["ingame"] = {
                        "count": len(all_results["ingame"]),
                        "dir": ingame_dir,
                        "success": phase_b_done,
                    }
                manifest_path = os.path.join(args.output_dir, "manifest.json")
                with open(manifest_path, "w") as f:
                    json.dump(manifest, f, indent=2)
                print(f"\nManifest written to {manifest_path}")

                if args.kb:
                    _store_to_kb(all_results, args)

                print("Terminating game...")
                k32.TerminateProcess(hProcess, 0)
                break
            continue

        last_event_time = time.time()
        code = evt.dwDebugEventCode
        cont_status = DBG_CONTINUE

        if code == EXCEPTION_DEBUG_EVENT:
            cont_status = DBG_EXCEPTION_NOT_HANDLED

        elif code == LOAD_DLL_DEBUG_EVENT:
            info = evt.u.LoadDll
            base = info.lpBaseOfDll
            name = resolve_dll_name(hProcess, info)
            if name:
                dll_map[base] = name
                for target in ALL_TRACKED_DLLS:
                    if name.lower() == target.lower():
                        target_bases[name] = base
                        print(f"  LOAD: {name} at 0x{base:08X}")
                        break
            if info.hFile:
                k32.CloseHandle(info.hFile)

        elif code == EXIT_PROCESS_DEBUG_EVENT:
            print("Process exited before dump could complete")
            break

        k32.ContinueDebugEvent(evt.dwProcessId, evt.dwThreadId, cont_status)

    k32.CloseHandle(hThread)
    k32.CloseHandle(hProcess)
    print("Done.")


def main():
    parser = argparse.ArgumentParser(description="Dump PD2 DLL .data sections")
    parser.add_argument("--game-dir", default=r"C:\Diablo2\ProjectD2_backup",
                        help="Game directory with PD2 DLLs")
    parser.add_argument("--output-dir", default=r"C:\tmp\pd2_data_dumps",
                        help="Output directory for dumps")
    parser.add_argument("--idle-wait", type=int, default=8,
                        help="Seconds of idle before dumping (DLL load settle)")
    parser.add_argument("--include-rdata", action="store_true",
                        help="Include .rdata sections in dumps")
    parser.add_argument("--navigate", action="store_true",
                        help="Auto-navigate to in-game for Phase B dump")
    parser.add_argument("--char-name", default=None,
                        help="Character name to select")
    parser.add_argument("--difficulty", default="normal",
                        help="Difficulty to select (normal/nightmare/hell)")
    parser.add_argument("--kb", action="store_true",
                        help="Store results in RE-KB")
    parser.add_argument("--late-attach", action="store_true",
                        help="Late-attach mode: launch normally, navigate with SendInput, "
                             "attach debugger after reaching in-game state")
    parser.add_argument("--settle-time", type=int, default=15,
                        help="Seconds to wait for in-game state to settle (late-attach mode)")
    args = parser.parse_args()

    if args.late_attach:
        run_late_attach(args)
    else:
        run_standard(args)


def _store_to_kb(all_results, args):
    """Store dump results in RE-KB."""
    if not kb_available():
        print("[kb] RE-KB not available, skipping")
        return

    phases = []
    for phase_name, results in all_results.items():
        if results:
            summary_lines = [f"- {r['dll']} {r['section']}: {r['nonzero_dwords']}/{r['total_dwords']} "
                             f"non-zero ({r['nonzero_pct']}%)" for r in results]
            phases.append(f"### {phase_name.title()}\n" + "\n".join(summary_lines))

    content = f"## Data Dump Summary\n\nGame dir: `{args.game_dir}`\n\n" + "\n\n".join(phases)
    kb_store_note(
        title=f"Data Dump: PD2 DLLs ({time.strftime('%Y-%m-%d %H:%M')})",
        content=content,
        folder="transplant/dumps",
        tags=["dump", "pd2", "data-sections"],
        source="dump_dll_data",
    )
    print("[kb] Stored dump summary in RE-KB")


if __name__ == "__main__":
    main()
