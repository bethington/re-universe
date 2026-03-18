"""Two-instance launcher with mutex bypass and auto-navigation.

Launches PD2 (ground truth) and transplanted game side-by-side for
live memory comparison.

Supports two navigation modes:
  --navigate        Use d2_auto (PostMessage-based, may not work with DirectDraw)
  --navigate-input  Use input_helper.py subprocess (SendInput, works with DirectDraw)

Usage:
    python dual_launch.py [--pd2-dir C:\\Diablo2\\ProjectD2_backup]
                          [--transplant-dir C:\\Diablo2\\ProjectD2]
                          [--idle-wait 8] [--navigate-input] [--char-name Vin]
                          [--output dual_state.json]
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
import threading
import time

from dbg_common import (
    k32, launch_under_debugger, resolve_dll_name,
    read_process_memory, write_process_memory, read_dword,
    set_api_breakpoint, restore_breakpoint, Breakpoint,
    get_thread_context_32, set_thread_context_32, open_thread,
    DEBUG_EVENT, EXCEPTION_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT,
    EXIT_PROCESS_DEBUG_EVENT, EXCEPTION_BREAKPOINT, EXCEPTION_SINGLE_STEP,
    DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, TARGET_DLLS,
    PAGE_EXECUTE_READWRITE,
)

user32 = ctypes.windll.user32

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
INPUT_HELPER = os.path.join(SCRIPT_DIR, "input_helper.py")
GAME_W, GAME_H = 800, 600


class GameInstance:
    """Tracks state for one game instance under debug."""

    def __init__(self, label, game_dir):
        self.label = label
        self.game_dir = game_dir
        self.hProcess = None
        self.hThread = None
        self.pid = 0
        self.tid = 0
        self.dll_map = {}       # base -> name
        self.target_bases = {}  # name -> base
        self.alive = True
        self.dlls_loaded = False
        self.last_event = time.time()
        # Mutex bypass state
        self.create_mutex_bp = None  # Breakpoint on CreateMutexA
        self.single_step_restore = {}  # tid -> Breakpoint to re-set after single step


def debug_loop(inst, idle_wait=8, mutex_bypass=True):
    """Run the debug event loop for one game instance.

    Handles DLL tracking, mutex bypass, and exception forwarding.
    Runs until the process exits or inst.alive is set to False.
    """
    start = time.time()
    k32_base = None
    k32_path = r"C:\Windows\SysWOW64\kernel32.dll"

    while inst.alive:
        evt = DEBUG_EVENT()
        if not k32.WaitForDebugEvent(ctypes.byref(evt), 500):
            idle = time.time() - inst.last_event
            if idle > idle_wait and not inst.dlls_loaded and inst.target_bases:
                inst.dlls_loaded = True
                print(f"  [{inst.label}] All DLLs loaded ({len(inst.target_bases)} targets)")
            continue

        inst.last_event = time.time()
        code = evt.dwDebugEventCode
        cont_status = DBG_CONTINUE

        if code == LOAD_DLL_DEBUG_EVENT:
            info = evt.u.LoadDll
            base = info.lpBaseOfDll
            name = resolve_dll_name(inst.hProcess, info)
            if name:
                inst.dll_map[base] = name
                for target in TARGET_DLLS:
                    if name.lower() == target.lower():
                        inst.target_bases[name] = base
                        print(f"  [{inst.label}] LOAD: {name} at 0x{base:08X}")
                        break
                # Set CreateMutexA breakpoint when kernel32 loads
                if mutex_bypass and 'kernel32' in name.lower() and inst.create_mutex_bp is None:
                    k32_base = base
                    bp = set_api_breakpoint(inst.hProcess, base, k32_path, "CreateMutexA")
                    if bp:
                        inst.create_mutex_bp = bp
                        print(f"  [{inst.label}] Set CreateMutexA breakpoint at 0x{bp.address:08X}")
            if info.hFile:
                k32.CloseHandle(info.hFile)

        elif code == EXCEPTION_DEBUG_EVENT:
            exc = evt.u.Exception.ExceptionRecord
            first_chance = evt.u.Exception.dwFirstChance
            exc_code = exc.ExceptionCode
            addr = exc.ExceptionAddress or 0

            if exc_code == EXCEPTION_BREAKPOINT and first_chance:
                handled = False

                # Check if this is our CreateMutexA breakpoint
                if inst.create_mutex_bp and addr == inst.create_mutex_bp.address:
                    th = open_thread(evt.dwThreadId)
                    if th:
                        ctx = get_thread_context_32(th)
                        if ctx:
                            handled = _handle_mutex_bp(inst, th, ctx, evt.dwThreadId)
                        k32.CloseHandle(th)

                if not handled:
                    cont_status = DBG_CONTINUE  # initial breakpoint or unhandled

            elif exc_code == EXCEPTION_SINGLE_STEP and first_chance:
                # Re-set breakpoint after single step
                bp_restore = inst.single_step_restore.pop(evt.dwThreadId, None)
                if bp_restore:
                    old_prot = ctypes.c_ulong()
                    k32.VirtualProtectEx(inst.hProcess, ctypes.c_void_p(bp_restore.address),
                                        1, PAGE_EXECUTE_READWRITE, ctypes.byref(old_prot))
                    write_process_memory(inst.hProcess, bp_restore.address, bytes([0xCC]))
                    k32.VirtualProtectEx(inst.hProcess, ctypes.c_void_p(bp_restore.address),
                                        1, old_prot.value, ctypes.byref(old_prot))
                cont_status = DBG_CONTINUE
            else:
                cont_status = DBG_EXCEPTION_NOT_HANDLED

        elif code == EXIT_PROCESS_DEBUG_EVENT:
            exit_code = evt.u.ExitProcess.dwExitCode
            print(f"  [{inst.label}] Process exited (code {exit_code})")
            inst.alive = False
            k32.ContinueDebugEvent(evt.dwProcessId, evt.dwThreadId, DBG_CONTINUE)
            break

        k32.ContinueDebugEvent(evt.dwProcessId, evt.dwThreadId, cont_status)

    k32.CloseHandle(inst.hThread)
    k32.CloseHandle(inst.hProcess)


def _handle_mutex_bp(inst, th, ctx, tid):
    """Handle a CreateMutexA breakpoint hit. Returns True if mutex was skipped."""
    # Read lpName from [ESP+12] (3rd stdcall arg)
    esp = ctx.Esp
    name_ptr = read_dword(inst.hProcess, esp + 12)
    if name_ptr is None:
        return False

    name_raw = read_process_memory(inst.hProcess, name_ptr, 128)
    if name_raw is None:
        return False

    try:
        name_str = name_raw.split(b'\x00')[0].decode('ascii')
    except Exception:
        name_str = ""

    if "Check For Other Instances" not in name_str:
        # Not our target mutex — restore byte, single-step, re-set
        restore_breakpoint(inst.hProcess, inst.create_mutex_bp)
        ctx.Eip = inst.create_mutex_bp.address  # re-execute original instruction
        ctx.EFlags |= 0x100  # set TRAP flag for single step
        set_thread_context_32(th, ctx)
        inst.single_step_restore[tid] = inst.create_mutex_bp
        return True

    # Skip CreateMutexA — set EAX to fake handle, return to caller
    print(f"  [{inst.label}] Bypassing game instance mutex!")
    ret_addr = read_dword(inst.hProcess, esp)
    if ret_addr is None:
        return False

    ctx.Eip = ret_addr
    ctx.Eax = 0x12345678  # fake non-NULL handle
    ctx.Esp = esp + 16    # pop return addr + 3 args (stdcall: 4 + 3*4 = 16)
    set_thread_context_32(th, ctx)

    # Restore original byte at breakpoint
    restore_breakpoint(inst.hProcess, inst.create_mutex_bp)
    # Don't re-set breakpoint — we only need to bypass once
    inst.create_mutex_bp = None
    return True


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


def send_click_helper(hwnd_int, gx, gy, label=""):
    """Send click via input_helper.py subprocess (works from debugger process)."""
    cmd = [sys.executable, INPUT_HELPER, str(hwnd_int), str(gx), str(gy),
           str(GAME_W), str(GAME_H)]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    status = result.stdout.strip() if result.stdout else "no output"
    print(f"  Click '{label}' ({gx},{gy}): {status}")
    return result.returncode == 0


def navigate_with_input_helper(inst, difficulty="normal"):
    """Navigate a game instance to in-game using input_helper.py subprocess.

    The debug loop must be running in a background thread to pump events.
    """
    hwnd = find_window_for_pid(inst.pid)
    if not hwnd:
        print(f"  [{inst.label}] Window not found!")
        return False

    hwnd_int = hwnd if isinstance(hwnd, int) else hwnd
    print(f"  [{inst.label}] Window: HWND={hwnd_int}")

    # Click SINGLE PLAYER
    print(f"  [{inst.label}] Clicking SINGLE PLAYER...")
    send_click_helper(hwnd_int, 490, 294, f"{inst.label}_SP")
    time.sleep(3)

    # Click OK
    print(f"  [{inst.label}] Clicking OK...")
    send_click_helper(hwnd_int, 740, 570, f"{inst.label}_OK")
    time.sleep(2)

    # Click difficulty
    diff_y = {"normal": 350, "nightmare": 400, "hell": 450}.get(difficulty, 350)
    print(f"  [{inst.label}] Clicking {difficulty}...")
    send_click_helper(hwnd_int, 400, diff_y, f"{inst.label}_{difficulty}")
    time.sleep(3)

    return True


def main():
    parser = argparse.ArgumentParser(description="Dual-instance D2 launcher")
    parser.add_argument("--pd2-dir", default=r"C:\Diablo2\ProjectD2_backup",
                        help="PD2 game directory (ground truth)")
    parser.add_argument("--transplant-dir", default=r"C:\Diablo2\ProjectD2",
                        help="Transplanted game directory")
    parser.add_argument("--idle-wait", type=int, default=8,
                        help="Seconds of idle to consider DLLs loaded")
    parser.add_argument("--navigate", action="store_true",
                        help="Auto-navigate using d2_auto (PostMessage-based)")
    parser.add_argument("--navigate-input", action="store_true",
                        help="Auto-navigate using input_helper.py (SendInput, works with DirectDraw)")
    parser.add_argument("--char-name", default=None, help="Character name to select")
    parser.add_argument("--difficulty", default="normal")
    parser.add_argument("--output", default=None, help="JSON output file")
    parser.add_argument("--timeout", type=int, default=120, help="Overall timeout")
    args = parser.parse_args()

    # Launch Instance A (PD2)
    pd2 = GameInstance("pd2", args.pd2_dir)
    print(f"Launching PD2 instance from {args.pd2_dir}...")
    pd2_exe = os.path.join(args.pd2_dir, "Game.exe")
    pd2.hProcess, pd2.hThread, pd2.pid, pd2.tid = launch_under_debugger(pd2_exe, args.pd2_dir)
    print(f"  PD2 PID: {pd2.pid}")

    # Launch Instance B (transplant)
    tp = GameInstance("transplant", args.transplant_dir)
    print(f"Launching transplant instance from {args.transplant_dir}...")
    tp_exe = os.path.join(args.transplant_dir, "Game.exe")
    tp.hProcess, tp.hThread, tp.pid, tp.tid = launch_under_debugger(tp_exe, args.transplant_dir)
    print(f"  Transplant PID: {tp.pid}")

    # Run debug loops in background threads
    pd2_thread = threading.Thread(target=debug_loop, args=(pd2, args.idle_wait), daemon=True)
    tp_thread = threading.Thread(target=debug_loop, args=(tp, args.idle_wait), daemon=True)
    pd2_thread.start()
    tp_thread.start()

    # Wait for both to finish loading DLLs
    deadline = time.time() + args.timeout
    while time.time() < deadline:
        if pd2.dlls_loaded and tp.dlls_loaded:
            break
        if not pd2.alive or not tp.alive:
            print("ERROR: One instance exited before DLLs loaded")
            break
        time.sleep(0.5)

    if not (pd2.dlls_loaded and tp.dlls_loaded):
        print("ERROR: Timed out waiting for DLL loads")
        _cleanup(pd2, tp)
        sys.exit(1)

    # Determine game state
    pd2_state = "LOADED"
    tp_state = "LOADED"

    if args.navigate_input:
        # Navigate using input_helper.py subprocess (SendInput — works with DirectDraw)
        print("\nNavigating both instances using input_helper.py...")
        for inst, state_ref in [(pd2, "pd2"), (tp, "transplant")]:
            success = navigate_with_input_helper(inst, args.difficulty)
            state = "IN_GAME" if success else "NAV_FAILED"
            if inst is pd2:
                pd2_state = state
            else:
                tp_state = state

    elif args.navigate:
        # Legacy: d2_auto PostMessage-based navigation
        from d2_auto import D2StateReader, D2Input, D2Navigator

        print("\nNavigating both instances to in-game (d2_auto)...")
        for inst in [pd2, tp]:
            reader = D2StateReader(inst.hProcess, inst.target_bases)
            inp = D2Input(hProcess=inst.hProcess, dll_bases=inst.target_bases)
            nav = D2Navigator(reader, inp)
            success = nav.navigate_to_game(
                char_name=args.char_name,
                difficulty=args.difficulty,
                timeout=60,
            )
            if success:
                state = "IN_GAME"
            else:
                state = reader.get_state()
            if inst is pd2:
                pd2_state = state
            else:
                tp_state = state

    # Output result
    result = {
        "pd2": {
            "pid": pd2.pid,
            "state": pd2_state,
            "alive": pd2.alive,
            "dlls": {name: f"0x{base:08X}" for name, base in pd2.target_bases.items()},
        },
        "transplant": {
            "pid": tp.pid,
            "state": tp_state,
            "alive": tp.alive,
            "dlls": {name: f"0x{base:08X}" for name, base in tp.target_bases.items()},
        },
    }

    result_json = json.dumps(result, indent=2)
    print(f"\n{result_json}")

    if args.output:
        with open(args.output, "w") as f:
            f.write(result_json)
        print(f"\nWritten to {args.output}")

    # Keep running — processes stay alive for mem_diff to attach
    if pd2.alive and tp.alive:
        print("\nBoth instances running. Press Ctrl+C to terminate.")
        print(f"  PD2 PID: {pd2.pid}  |  Transplant PID: {tp.pid}")
        print(f"  Use: python mem_diff.py --pid1 {pd2.pid} --pid2 {tp.pid} --all-dlls --rebase")
        try:
            while pd2.alive and tp.alive:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\nTerminating...")
            _cleanup(pd2, tp)
    else:
        _cleanup(pd2, tp)


def _cleanup(pd2, tp):
    """Terminate both game instances."""
    for inst in [pd2, tp]:
        if inst.alive:
            inst.alive = False
            try:
                k32.TerminateProcess(inst.hProcess, 0)
            except Exception:
                pass


if __name__ == "__main__":
    main()
