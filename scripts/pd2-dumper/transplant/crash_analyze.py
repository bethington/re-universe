"""Enhanced crash handler with auto-dump, auto-diff, and auto-navigation.

Launches the transplanted game under debugger, optionally navigates to
in-game to trigger the crash path, then captures full crash diagnostics
including register state, stack trace, .data dumps, and diffs against
PD2 ground truth.

Supports --late-attach mode: launches game normally, navigates to char select
with SendInput (which works without debugger), attaches debugger, then uses
input_helper.py subprocess for post-attach clicks to trigger crash path.

Usage:
    # Standard mode
    python crash_analyze.py [--game-dir C:\\Diablo2\\ProjectD2]
                            [--good-dumps C:\\tmp\\pd2_data_dumps]
                            [--navigate] [--char-name Vin]
                            [--timeout 120] [--output crash_report.json]
                            [--kb]

    # Late-attach mode
    python crash_analyze.py --late-attach --navigate --char-name Vin
                            [--good-dumps C:\\tmp\\pd2_data_dumps]
                            [--game-dir C:\\Diablo2\\ProjectD2]
"""
import sys
sys.stdout.reconfigure(line_buffering=True)

import argparse
import ctypes
import ctypes.wintypes as wt
import json
import os
import struct
import subprocess
import time

from dbg_common import (
    k32, launch_under_debugger, resolve_dll_name,
    read_process_memory, read_dword, write_process_memory,
    get_data_sections_from_process, get_thread_context_32, open_thread,
    resolve_module, enable_debug_privilege,
    DEBUG_EVENT, EXCEPTION_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT,
    EXIT_PROCESS_DEBUG_EVENT, EXCEPTION_ACCESS_VIOLATION,
    EXCEPTION_BREAKPOINT, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED,
    TARGET_DLLS, ALL_TRACKED_DLLS, PROCESS_ALL_ACCESS,
    kb_available, kb_store_note, ki_push_crash_insight,
)

# DPI awareness (needed for SendInput coordinate mapping in late-attach)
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

# Additional DLLs to track for navigation support (not transplanted, but needed for HWND/state)
EXTRA_TRACK_DLLS = ["D2Gfx.dll", "D2gfx.dll", "D2Lang.dll", "D2LAUNCH.dll"]


def find_window_for_pid(pid, timeout=15):
    """Find the 'Diablo II' window belonging to a specific PID."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        hwnd = user32.FindWindowW(None, "Diablo II")
        while hwnd:
            win_pid = wt.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(win_pid))
            if win_pid.value == pid:
                return hwnd
            hwnd = user32.FindWindowExW(None, hwnd, None, "Diablo II")
        time.sleep(0.5)
    return None


def navigate_with_input_helper(pid, difficulty="normal"):
    """Navigate to in-game using input_helper.py subprocess clicks."""
    hwnd = find_window_for_pid(pid)
    if not hwnd:
        print("  Window not found!")
        return False

    hwnd_int = hwnd if isinstance(hwnd, int) else hwnd
    print(f"  Window: HWND={hwnd_int}")

    print("  Clicking SINGLE PLAYER...")
    send_click_helper(hwnd_int, 490, 294, "SP")
    time.sleep(3)

    print("  Clicking OK...")
    send_click_helper(hwnd_int, 740, 570, "OK")
    time.sleep(2)

    diff_y = {"normal": 350, "nightmare": 400, "hell": 450}.get(difficulty, 350)
    print(f"  Clicking {difficulty}...")
    send_click_helper(hwnd_int, 400, diff_y, difficulty)
    time.sleep(3)

    return True


def dump_crash_data(hProcess, target_bases, output_dir):
    """Dump .data sections of all target DLLs at crash time."""
    os.makedirs(output_dir, exist_ok=True)
    results = {}
    for name, base in sorted(target_bases.items()):
        sections = get_data_sections_from_process(hProcess, base)
        dll_results = []
        for sec in sections:
            size = sec.virtual_size or sec.raw_size
            if size == 0:
                continue
            data = read_process_memory(hProcess, base + sec.rva, size)
            if data is None:
                continue
            safe_name = sec.name.replace('.', '_').replace('/', '_')
            bin_file = os.path.join(output_dir, f"{name}_{safe_name}.bin")
            with open(bin_file, "wb") as f:
                f.write(data)
            dll_results.append({
                "section": sec.name,
                "rva": f"0x{sec.rva:08X}",
                "size": len(data),
                "file": bin_file,
            })
        results[name] = dll_results
    return results


def diff_against_good(crash_dir, good_dir, dll_name, section_name):
    """Compare a crashed .data dump against PD2 ground truth.

    Returns list of (offset, good_val, crash_val) for differing DWORDs.
    """
    safe_name = section_name.replace('.', '_').replace('/', '_')
    crash_file = os.path.join(crash_dir, f"{dll_name}_{safe_name}.bin")
    # Try menu/ and ingame/ subdirs
    good_file = None
    for subdir in ["ingame", "menu"]:
        candidate = os.path.join(good_dir, subdir, f"{dll_name}_{safe_name}.bin")
        if os.path.exists(candidate):
            good_file = candidate
            break

    if not good_file or not os.path.exists(crash_file):
        return []

    with open(good_file, "rb") as f:
        good_data = f.read()
    with open(crash_file, "rb") as f:
        crash_data = f.read()

    diffs = []
    min_len = min(len(good_data), len(crash_data))
    for off in range(0, min_len - 3, 4):
        gv = struct.unpack_from("<I", good_data, off)[0]
        cv = struct.unpack_from("<I", crash_data, off)[0]
        if gv != cv:
            diffs.append((off, gv, cv))
    return diffs


def find_nearby_diffs(crash_dir, good_dir, crash_module, crash_offset, target_bases):
    """Find data diffs in the crashing DLL near the crash address.

    Returns list of diff dicts sorted by proximity to crash-related values.
    """
    if not good_dir or not os.path.exists(good_dir):
        return []

    nearby = []
    sections = None

    # Get sections for the crashing module
    for name in target_bases:
        if name.lower() == crash_module.lower():
            # Just diff all data sections
            for sec_name in ["_data", "_xdat", "_rdata"]:
                diffs = diff_against_good(crash_dir, good_dir, name, sec_name.replace('_', '.'))
                if not diffs:
                    # Try without leading dot
                    diffs = diff_against_good(crash_dir, good_dir, name, sec_name[1:])
                for off, gv, cv in diffs:
                    nearby.append({
                        "dll": name,
                        "offset_in_section": f"0x{off:08X}",
                        "good": f"0x{gv:08X}",
                        "crashed": f"0x{cv:08X}",
                    })
            break

    # Also diff the main .data section directly
    for name in target_bases:
        if name.lower() == crash_module.lower():
            for sec_suffix in [".data"]:
                diffs = diff_against_good(crash_dir, good_dir, name, sec_suffix)
                for off, gv, cv in diffs:
                    entry = {
                        "dll": name,
                        "section": sec_suffix,
                        "offset_in_section": f"0x{off:08X}",
                        "good": f"0x{gv:08X}",
                        "crashed": f"0x{cv:08X}",
                    }
                    if entry not in nearby:
                        nearby.append(entry)
            break

    return nearby[:50]  # limit output


def analyze_crash_cause(registers, target_addr, access_type):
    """Heuristic analysis of crash cause."""
    causes = []

    # Check for "small value used as pointer" pattern
    for reg_name in ["Eax", "Ebx", "Ecx", "Edx", "Esi", "Edi"]:
        val = registers.get(reg_name, 0)
        if val == target_addr and 0 < val < 0x10000:
            causes.append(f"register {reg_name}=0x{val:X} used as pointer "
                          f"(likely uninitialized global)")

    # Check for NULL deref
    if target_addr == 0:
        causes.append("NULL pointer dereference")
    elif target_addr < 0x10000:
        causes.append(f"low address 0x{target_addr:X} — likely uninitialized global "
                      f"treated as pointer")

    return causes or ["unknown cause"]


def click_sendinput(hwnd, gx, gy):
    """Click at game coordinates using SendInput (works when NOT a debugger)."""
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
    inp.mi.dwFlags = 0x0001 | 0x8000
    user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
    time.sleep(0.15)
    inp.mi.dwFlags = 0x0002
    user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
    time.sleep(0.05)
    inp.mi.dwFlags = 0x0004
    user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
    print(f"  Click game({gx},{gy}) -> screen({sx},{sy})")


def send_click_helper(hwnd_int, gx, gy, label=""):
    """Send click via input_helper.py subprocess (works when we ARE a debugger)."""
    cmd = [sys.executable, INPUT_HELPER, str(hwnd_int), str(gx), str(gy),
           str(GAME_W), str(GAME_H)]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    status = result.stdout.strip() if result.stdout else "no output"
    print(f"  Click '{label}' ({gx},{gy}): {status}")
    return result.returncode == 0


def pump_debug_events(hProcess, dll_map, target_bases, duration,
                      on_crash=None, seen_av=None):
    """Process debug events for a duration.

    Returns ('CRASH', crash_info), ('EXIT', exit_code), or (None, None).
    on_crash: callback(evt, hProcess, dll_map, target_bases) -> crash_report dict
    """
    if seen_av is None:
        seen_av = {}
    start = time.time()
    while time.time() - start < duration:
        evt = DEBUG_EVENT()
        if not k32.WaitForDebugEvent(ctypes.byref(evt), 500):
            continue

        code = evt.dwDebugEventCode
        cont = DBG_CONTINUE

        if code == LOAD_DLL_DEBUG_EVENT:
            info = evt.u.LoadDll
            base = info.lpBaseOfDll
            name = resolve_dll_name(hProcess, info)
            if name:
                dll_map[base] = name
                for target in ALL_TRACKED_DLLS + EXTRA_TRACK_DLLS:
                    if name.lower() == target.lower():
                        target_bases[name] = base
                        print(f"  LOAD: {name} at 0x{base:08X}")
                        break
            if info.hFile:
                k32.CloseHandle(info.hFile)

        elif code == EXCEPTION_DEBUG_EVENT:
            exc = evt.u.Exception.ExceptionRecord
            first_chance = evt.u.Exception.dwFirstChance
            exc_code = exc.ExceptionCode
            addr = exc.ExceptionAddress or 0

            if exc_code == EXCEPTION_ACCESS_VIOLATION:
                module, mod_offset = resolve_module(addr, dll_map)
                access_type = exc.ExceptionInformation[0] if exc.NumberParameters >= 1 else -1
                target_addr = exc.ExceptionInformation[1] if exc.NumberParameters >= 2 else 0
                type_str = {0: "READ", 1: "WRITE", 8: "EXECUTE"}.get(access_type, f"TYPE_{access_type}")

                if first_chance:
                    seen_av[addr] = seen_av.get(addr, 0) + 1
                    if seen_av[addr] <= 3:
                        print(f"  AV (1st #{seen_av[addr]}): {module}+0x{mod_offset:06X} "
                              f"{type_str} 0x{target_addr:08X}")
                    cont = DBG_EXCEPTION_NOT_HANDLED
                else:
                    # SECOND CHANCE — real crash
                    crash_info = _capture_crash(
                        evt, hProcess, dll_map, target_bases,
                        module, mod_offset, addr, access_type, target_addr, type_str)
                    k32.ContinueDebugEvent(evt.dwProcessId, evt.dwThreadId, DBG_CONTINUE)
                    return ("CRASH", crash_info)

            elif exc_code == EXCEPTION_BREAKPOINT:
                cont = DBG_CONTINUE
            else:
                cont = DBG_EXCEPTION_NOT_HANDLED

        elif code == EXIT_PROCESS_DEBUG_EVENT:
            exit_code = evt.u.ExitProcess.dwExitCode
            print(f"Process exited (code {exit_code})")
            return ("EXIT", exit_code)

        k32.ContinueDebugEvent(evt.dwProcessId, evt.dwThreadId, cont)

    return (None, None)


def _capture_crash(evt, hProcess, dll_map, target_bases,
                   module, mod_offset, addr, access_type, target_addr, type_str):
    """Capture full crash diagnostics. Returns crash info dict."""
    print(f"\n{'='*60}")
    print(f"*** CRASH: {module}+0x{mod_offset:06X} ***")
    print(f"  Type: {type_str} at 0x{target_addr:08X}")
    print(f"{'='*60}")

    th = open_thread(evt.dwThreadId)
    registers = {}
    stack_bytes = b""
    if th:
        ctx = get_thread_context_32(th)
        if ctx:
            registers = {
                "Eax": ctx.Eax, "Ebx": ctx.Ebx, "Ecx": ctx.Ecx,
                "Edx": ctx.Edx, "Esi": ctx.Esi, "Edi": ctx.Edi,
                "Ebp": ctx.Ebp, "Esp": ctx.Esp, "Eip": ctx.Eip,
            }
            print(f"  EIP=0x{ctx.Eip:08X} ESP=0x{ctx.Esp:08X} EBP=0x{ctx.Ebp:08X}")
            print(f"  EAX=0x{ctx.Eax:08X} EBX=0x{ctx.Ebx:08X} ECX=0x{ctx.Ecx:08X} EDX=0x{ctx.Edx:08X}")
            print(f"  ESI=0x{ctx.Esi:08X} EDI=0x{ctx.Edi:08X}")
            stack_bytes = read_process_memory(hProcess, ctx.Esp, 256) or b""
            instr_bytes = read_process_memory(hProcess, addr, 16)
            if instr_bytes:
                print(f"  Instruction: {' '.join(f'{b:02X}' for b in instr_bytes)}")
        k32.CloseHandle(th)

    # Stack walk
    stack_frames = [f"{module}+0x{mod_offset:06X}"]
    if stack_bytes:
        for i in range(0, min(len(stack_bytes), 256) - 3, 4):
            ret_addr = struct.unpack_from("<I", stack_bytes, i)[0]
            if 0x10000 < ret_addr < 0x7FFFFFFF:
                ret_mod, ret_off = resolve_module(ret_addr, dll_map)
                if ret_mod != "unknown":
                    frame = f"{ret_mod}+0x{ret_off:06X}"
                    if frame not in stack_frames:
                        stack_frames.append(frame)
                    if len(stack_frames) >= 20:
                        break

    causes = analyze_crash_cause(registers, target_addr, access_type)
    print(f"\nLikely cause: {'; '.join(causes)}")

    return {
        "module": module,
        "mod_offset": mod_offset,
        "crash_addr": f"{module}+0x{mod_offset:06X}",
        "exception": f"ACCESS_VIOLATION_{type_str}",
        "target_addr": f"0x{target_addr:08X}",
        "target_addr_int": target_addr,
        "likely_cause": "; ".join(causes),
        "registers": {k: f"0x{v:08X}" for k, v in registers.items()},
        "stack_frames": stack_frames,
    }


def run_late_attach(args):
    """Late-attach mode: navigate to char select with SendInput, attach, trigger crash."""
    game_exe = os.path.join(args.game_dir, "Game.exe")
    if not os.path.exists(game_exe):
        print(f"ERROR: {game_exe} not found")
        sys.exit(1)

    # Phase 1: Launch game normally (no debugger) — SendInput works
    print(f"=== PHASE 1: Launch and navigate to char select ===")
    print(f"Launching {game_exe} (no debugger)...")
    proc = subprocess.Popen(
        [game_exe, "-w", "-ns", "-sndbkg"],
        cwd=args.game_dir,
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
        sys.exit(1)

    time.sleep(3)  # let menu render
    hwnd_int = hwnd if isinstance(hwnd, int) else hwnd
    print(f"Window found: HWND={hwnd_int}")

    # Navigate to char select screen using SendInput (works — not a debugger)
    print("Clicking SINGLE PLAYER...")
    click_sendinput(hwnd, 490, 294)
    time.sleep(3)

    # Phase 2: Attach debugger
    print(f"\n=== PHASE 2: Attach debugger ===")
    if not enable_debug_privilege():
        print("WARNING: Could not enable SeDebugPrivilege (may need admin)")
    ok = k32.DebugActiveProcess(pid)
    if not ok:
        err = ctypes.GetLastError()
        print(f"ERROR: DebugActiveProcess failed: {err}")
        proc.terminate()
        sys.exit(1)
    print("Debugger attached!")

    hProcess = k32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hProcess:
        print(f"Cannot open process: {ctypes.GetLastError()}")
        k32.DebugActiveProcessStop(pid)
        proc.terminate()
        sys.exit(1)

    dll_map = {}
    target_bases = {}

    # Process initial debug events
    print("Processing initial debug events...")
    pump_debug_events(hProcess, dll_map, target_bases, duration=5)
    print(f"DLLs tracked: {sorted(target_bases.keys())}")

    # Phase 3: Trigger game entry using input_helper.py (we ARE the debugger now)
    print(f"\n=== PHASE 3: Trigger game entry (via input_helper.py) ===")

    # Click OK to enter game
    print("Clicking OK (enter game)...")
    send_click_helper(hwnd_int, 740, 570, "OK")

    # Monitor for DLL loads + possible crash from char screen -> game transition
    status, info = pump_debug_events(hProcess, dll_map, target_bases, duration=5)
    if status == "CRASH":
        _finalize_crash(info, hProcess, target_bases, dll_map, pid, args)
        k32.TerminateProcess(hProcess, 0)
        k32.CloseHandle(hProcess)
        return
    if status == "EXIT":
        print("Process exited during char select -> game transition")
        k32.CloseHandle(hProcess)
        return

    # Click difficulty
    diff_y = {"normal": 350, "nightmare": 400, "hell": 450}.get(args.difficulty, 350)
    print(f"Clicking {args.difficulty} difficulty...")
    send_click_helper(hwnd_int, 400, diff_y, args.difficulty)

    # Phase 4: Monitor for crashes
    print(f"\n=== PHASE 4: Monitoring for crashes ({args.timeout}s) ===")
    seen_av = {}
    start = time.time()
    while time.time() - start < args.timeout:
        status, info = pump_debug_events(
            hProcess, dll_map, target_bases, duration=5, seen_av=seen_av)
        if status == "CRASH":
            _finalize_crash(info, hProcess, target_bases, dll_map, pid, args)
            k32.TerminateProcess(hProcess, 0)
            k32.CloseHandle(hProcess)
            return
        if status == "EXIT":
            print("Process exited without crashing")
            k32.CloseHandle(hProcess)
            return

    print(f"\nNo crash detected within {args.timeout}s timeout.")
    k32.DebugActiveProcessStop(pid)
    k32.TerminateProcess(hProcess, 0)
    k32.CloseHandle(hProcess)
    print("Done.")


def _finalize_crash(crash_info, hProcess, target_bases, dll_map, pid, args):
    """Dump data, diff against good, write report."""
    dump_dir = args.dump_dir or os.path.join(
        r"C:\tmp\crash_dumps", time.strftime("%Y%m%d_%H%M%S"))
    print(f"\nDumping .data sections to {dump_dir}...")
    dump_results = dump_crash_data(hProcess, target_bases, dump_dir)

    nearby_diffs = []
    if args.good_dumps:
        print(f"Diffing against {args.good_dumps}...")
        nearby_diffs = find_nearby_diffs(
            dump_dir, args.good_dumps,
            crash_info["module"], crash_info["mod_offset"], target_bases)
        if nearby_diffs:
            print(f"  Found {len(nearby_diffs)} data diffs in {crash_info['module']}")
            for d in nearby_diffs[:10]:
                print(f"    {d.get('section', '')} {d['offset_in_section']}: "
                      f"good={d['good']} crashed={d['crashed']}")

    crash_report = {
        **crash_info,
        "nearby_data_diffs": nearby_diffs,
        "dump_dir": dump_dir,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "pid": pid,
        "mode": "late-attach" if args.late_attach else "standard",
    }
    # Remove internal-only keys
    crash_report.pop("target_addr_int", None)
    crash_report.pop("module", None)
    crash_report.pop("mod_offset", None)

    output_path = args.output or os.path.join(dump_dir, "crash_report.json")
    with open(output_path, "w") as f:
        json.dump(crash_report, f, indent=2)
    print(f"\nCrash report written to {output_path}")

    if args.kb:
        _store_to_kb(crash_report)

    print("Terminating game...")


def run_standard(args):
    """Standard mode: launch under debugger with optional d2_auto navigation."""
    game_exe = os.path.join(args.game_dir, "Game.exe")
    if not os.path.exists(game_exe):
        print(f"ERROR: {game_exe} not found")
        sys.exit(1)

    print(f"Launching {game_exe} under debugger...")
    hProcess, hThread, pid, tid = launch_under_debugger(game_exe, args.game_dir)
    print(f"PID: {pid}")

    dll_map = {}
    target_bases = {}
    last_event = time.time()
    start = time.time()
    idle_wait = 8
    navigated = False
    seen_av = {}
    crash_report = None

    while time.time() - start < args.timeout:
        evt = DEBUG_EVENT()
        if not k32.WaitForDebugEvent(ctypes.byref(evt), 1000):
            idle = time.time() - last_event

            if idle > idle_wait and not navigated and target_bases:
                if args.navigate_input:
                    print("\nNavigating to in-game (input_helper.py)...")
                    success = navigate_with_input_helper(
                        pid, difficulty=args.difficulty)
                    if success:
                        print("In-game! Monitoring for crashes...")
                    else:
                        print("Navigation failed. Monitoring anyway...")
                elif args.navigate:
                    print("\nNavigating to in-game...")
                    from d2_auto import D2StateReader, D2Input, D2Navigator
                    reader = D2StateReader(hProcess, target_bases)
                    print(f"  [diag] State: {reader.get_state()}")
                    print(f"  [diag] FirstControl: {reader.get_first_control()}")
                    print(f"  [diag] PlayerUnit: {reader.get_player_unit()}")
                    print(f"  [diag] HWND from D2Gfx: {reader.get_window_handle()}")
                    inp = D2Input(hProcess=hProcess, dll_bases=target_bases,
                                  use_sendinput=args.sendinput)
                    print(f"  [diag] D2Input.hwnd: {inp.hwnd}")
                    print(f"  [diag] use_sendinput: {inp.use_sendinput}")
                    controls = reader.get_menu_controls()
                    if controls:
                        print(f"  [diag] {len(controls)} UI controls found:")
                        for c in controls[:10]:
                            print(f"    type={c.ctrl_type} pos=({c.x},{c.y}) "
                                  f"size=({c.w},{c.h}) text='{c.text}'")
                    else:
                        print("  [diag] No UI controls found")
                    nav = D2Navigator(reader, inp)
                    success = nav.navigate_to_game(
                        char_name=args.char_name,
                        difficulty=args.difficulty,
                        timeout=60,
                    )
                    if success:
                        print("In-game! Monitoring for crashes...")
                    else:
                        print("Navigation failed or timed out. Monitoring anyway...")
                navigated = True
            continue

        last_event = time.time()
        code = evt.dwDebugEventCode
        cont_status = DBG_CONTINUE

        if code == LOAD_DLL_DEBUG_EVENT:
            info = evt.u.LoadDll
            base = info.lpBaseOfDll
            name = resolve_dll_name(hProcess, info)
            if name:
                dll_map[base] = name
                for target in TARGET_DLLS + EXTRA_TRACK_DLLS:
                    if name.lower() == target.lower():
                        target_bases[name] = base
                        print(f"  LOAD: {name} at 0x{base:08X}")
                        break
            if info.hFile:
                k32.CloseHandle(info.hFile)

        elif code == EXCEPTION_DEBUG_EVENT:
            exc = evt.u.Exception.ExceptionRecord
            first_chance = evt.u.Exception.dwFirstChance
            exc_code = exc.ExceptionCode
            addr = exc.ExceptionAddress or 0

            if exc_code == EXCEPTION_ACCESS_VIOLATION:
                module, mod_offset = resolve_module(addr, dll_map)
                access_type = exc.ExceptionInformation[0] if exc.NumberParameters >= 1 else -1
                target_addr = exc.ExceptionInformation[1] if exc.NumberParameters >= 2 else 0
                type_str = {0: "READ", 1: "WRITE", 8: "EXECUTE"}.get(access_type, f"TYPE_{access_type}")

                if first_chance:
                    seen_av[addr] = seen_av.get(addr, 0) + 1
                    if seen_av[addr] <= 3:
                        print(f"\n*** ACCESS VIOLATION (first chance #{seen_av[addr]}) ***")
                        print(f"  {module}+0x{mod_offset:06X}: {type_str} at 0x{target_addr:08X}")
                    cont_status = DBG_EXCEPTION_NOT_HANDLED
                else:
                    crash_info = _capture_crash(
                        evt, hProcess, dll_map, target_bases,
                        module, mod_offset, addr, access_type, target_addr, type_str)
                    _finalize_crash(crash_info, hProcess, target_bases, dll_map, pid, args)
                    k32.TerminateProcess(hProcess, 0)
                    k32.ContinueDebugEvent(evt.dwProcessId, evt.dwThreadId, DBG_CONTINUE)
                    break

            elif exc_code == EXCEPTION_BREAKPOINT:
                cont_status = DBG_CONTINUE
            else:
                cont_status = DBG_EXCEPTION_NOT_HANDLED

        elif code == EXIT_PROCESS_DEBUG_EVENT:
            exit_code = evt.u.ExitProcess.dwExitCode
            print(f"Process exited (code {exit_code}) without crashing")
            break

        k32.ContinueDebugEvent(evt.dwProcessId, evt.dwThreadId, cont_status)

    k32.CloseHandle(hThread)
    k32.CloseHandle(hProcess)
    print("Done.")


def main():
    parser = argparse.ArgumentParser(description="Crash analyzer for transplanted D2")
    parser.add_argument("--game-dir", default=r"C:\Diablo2\ProjectD2",
                        help="Game directory with transplanted DLLs")
    parser.add_argument("--good-dumps", default=None,
                        help="Directory with PD2 ground truth dumps")
    parser.add_argument("--navigate", action="store_true",
                        help="Auto-navigate to in-game")
    parser.add_argument("--char-name", default=None)
    parser.add_argument("--difficulty", default="normal")
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--output", default=None, help="JSON crash report output")
    parser.add_argument("--kb", action="store_true", help="Store report in RE-KB")
    parser.add_argument("--dump-dir", default=None,
                        help="Directory for crash dumps (default: C:\\tmp\\crash_dumps\\<timestamp>)")
    parser.add_argument("--sendinput", action="store_true",
                        help="Use SendInput instead of PostMessage (requires foreground)")
    parser.add_argument("--navigate-input", action="store_true",
                        help="Navigate using input_helper.py subprocess (works with DirectDraw)")
    parser.add_argument("--late-attach", action="store_true",
                        help="Late-attach mode: launch normally, navigate with SendInput, "
                             "attach debugger, use input_helper.py for post-attach clicks")
    args = parser.parse_args()

    if args.late_attach:
        run_late_attach(args)
    else:
        run_standard(args)


def _store_to_kb(report):
    """Store crash report in RE-KB."""
    if not kb_available():
        print("[kb] RE-KB not available, skipping")
        return

    lines = [
        f"- **Address**: `{report['crash_addr']}`",
        f"- **Exception**: `{report['exception']}`",
        f"- **Target**: `{report['target_addr']}`",
        f"- **Cause**: {report['likely_cause']}",
        "",
        "### Registers",
    ]
    for reg, val in report.get("registers", {}).items():
        lines.append(f"- {reg} = `{val}`")

    lines.append("")
    lines.append("### Stack Frames")
    for frame in report.get("stack_frames", [])[:10]:
        lines.append(f"- `{frame}`")

    diffs = report.get("nearby_data_diffs", [])
    if diffs:
        lines.append("")
        lines.append(f"### Data Diffs ({len(diffs)} total)")
        for d in diffs[:20]:
            lines.append(f"- `{d.get('dll', '')} {d['offset_in_section']}`: "
                         f"good=`{d['good']}` crashed=`{d['crashed']}`")

    content = "## Crash Report\n\n" + "\n".join(lines)
    kb_store_note(
        title=f"Crash: {report['crash_addr']} {report['exception']}",
        content=content,
        folder="transplant/crashes",
        tags=["crash", "transplant", report["crash_addr"].split("+")[0].lower()],
        source="crash_analyze",
    )
    print("[kb] Stored crash report in RE-KB")

    # Also push to Knowledge Integration service (links to BSim/Ghidra data)
    crash_module = report["crash_addr"].split("+")[0]
    ki_push_crash_insight(
        function_name=report["crash_addr"],
        binary_name=crash_module,
        crash_data=report,
    )
    print("[kb] Pushed crash insight to Knowledge Integration")


if __name__ == "__main__":
    main()
