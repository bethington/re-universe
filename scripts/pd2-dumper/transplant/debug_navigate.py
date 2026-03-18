"""Launch game under debugger, use separate process for input, catch crashes.

Spawns input_helper.py as a child process for SendInput clicks
(the debugger process can't get foreground focus for SendInput).
"""
import sys
sys.stdout.reconfigure(line_buffering=True)

import ctypes
import ctypes.wintypes as wt
import json
import os
import subprocess
import time

from PIL import ImageGrab

try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass

user32 = ctypes.windll.user32

from dbg_common import (
    k32, launch_under_debugger, resolve_dll_name, read_process_memory,
    DEBUG_EVENT, EXCEPTION_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT,
    EXIT_PROCESS_DEBUG_EVENT, EXCEPTION_ACCESS_VIOLATION,
    EXCEPTION_BREAKPOINT, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED,
    TARGET_DLLS, resolve_module, get_thread_context_32, open_thread,
)

SCREENSHOT_DIR = r"C:\tmp\d2_screenshots"
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
INPUT_HELPER = os.path.join(SCRIPT_DIR, "input_helper.py")
GAME_W, GAME_H = 800, 600


def screenshot(label, ox=0, oy=0, cw=0, ch=0):
    os.makedirs(SCREENSHOT_DIR, exist_ok=True)
    try:
        if cw > 0:
            img = ImageGrab.grab(bbox=(ox, oy, ox + cw, oy + ch))
        else:
            img = ImageGrab.grab()
        path = os.path.join(SCREENSHOT_DIR, f"{label}.png")
        img.save(path)
        print(f"  [{label}]")
        return path
    except Exception:
        return None


def send_click(hwnd_int, gx, gy, label=""):
    """Send click via separate helper process."""
    cmd = [sys.executable, INPUT_HELPER, str(hwnd_int), str(gx), str(gy),
           str(GAME_W), str(GAME_H)]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    status = result.stdout.strip() if result.stdout else "no output"
    print(f"  Click '{label}' ({gx},{gy}): {status}")
    return result.returncode == 0


def pump_events(hProcess, target_bases, dll_map, duration):
    """Process debug events. Returns 'CRASH', 'EXIT', or None."""
    start = time.time()
    while time.time() - start < duration:
        evt = DEBUG_EVENT()
        if not k32.WaitForDebugEvent(ctypes.byref(evt), 300):
            continue

        code = evt.dwDebugEventCode
        cont = DBG_CONTINUE

        if code == LOAD_DLL_DEBUG_EVENT:
            info = evt.u.LoadDll
            base = info.lpBaseOfDll
            name = resolve_dll_name(hProcess, info)
            if name:
                dll_map[base] = name
                all_track = TARGET_DLLS + [
                    "D2Gfx.dll", "D2gfx.dll", "D2Lang.dll",
                    "D2LAUNCH.dll", "D2Launch.dll",
                    "D2CLIENT.dll", "D2COMMON.dll", "D2GAME.dll",
                    "D2sound.dll", "D2CMP.dll", "D2Net.dll",
                ]
                for t in all_track:
                    if name.lower() == t.lower():
                        target_bases[name] = base
                        print(f"  LOAD: {name} at 0x{base:08X}")
                        break
            if info.hFile:
                k32.CloseHandle(info.hFile)

        elif code == EXCEPTION_DEBUG_EVENT:
            exc = evt.u.Exception.ExceptionRecord
            first_chance = evt.u.Exception.dwFirstChance
            exc_code = exc.ExceptionCode

            if exc_code == EXCEPTION_ACCESS_VIOLATION:
                addr = exc.ExceptionAddress or 0
                access_type = exc.ExceptionInformation[0] if exc.NumberParameters >= 1 else -1
                target_addr = exc.ExceptionInformation[1] if exc.NumberParameters >= 2 else 0
                module, mod_offset = resolve_module(addr, dll_map)
                type_str = {0: "READ", 1: "WRITE", 8: "EXECUTE"}.get(access_type, "?")

                if first_chance:
                    print(f"  AV (1st): {module}+0x{mod_offset:06X} {type_str} 0x{target_addr:08X}")
                    cont = DBG_EXCEPTION_NOT_HANDLED
                else:
                    print(f"\n{'=' * 60}")
                    print(f"*** CRASH: {module}+0x{mod_offset:06X} ***")
                    print(f"  {type_str} at 0x{target_addr:08X}")

                    th = open_thread(evt.dwThreadId)
                    if th:
                        ctx = get_thread_context_32(th)
                        if ctx:
                            print(f"  EIP=0x{ctx.Eip:08X} ESP=0x{ctx.Esp:08X} EBP=0x{ctx.Ebp:08X}")
                            print(f"  EAX=0x{ctx.Eax:08X} EBX=0x{ctx.Ebx:08X} ECX=0x{ctx.Ecx:08X}")
                            print(f"  EDX=0x{ctx.Edx:08X} ESI=0x{ctx.Esi:08X} EDI=0x{ctx.Edi:08X}")
                            instr = read_process_memory(hProcess, addr, 16)
                            if instr:
                                print(f"  Bytes: {' '.join(f'{b:02X}' for b in instr)}")
                        k32.CloseHandle(th)
                    print(f"{'=' * 60}")

                    report = {
                        "crash_addr": f"{module}+0x{mod_offset:06X}",
                        "type": type_str,
                        "target": f"0x{target_addr:08X}",
                        "dlls": {n: f"0x{b:08X}" for n, b in target_bases.items()},
                    }
                    path = os.path.join(SCREENSHOT_DIR, "crash_report.json")
                    with open(path, "w") as f:
                        json.dump(report, f, indent=2)
                    print(f"\nCrash report: {path}")

                    k32.ContinueDebugEvent(evt.dwProcessId, evt.dwThreadId, DBG_CONTINUE)
                    return "CRASH"

            elif exc_code == EXCEPTION_BREAKPOINT:
                cont = DBG_CONTINUE
            else:
                cont = DBG_EXCEPTION_NOT_HANDLED

        elif code == EXIT_PROCESS_DEBUG_EVENT:
            exit_code = evt.u.ExitProcess.dwExitCode
            print(f"Process exited (code {exit_code})")
            return "EXIT"

        k32.ContinueDebugEvent(evt.dwProcessId, evt.dwThreadId, cont)

    return None


def main():
    os.makedirs(SCREENSHOT_DIR, exist_ok=True)

    # Launch under debugger
    print("Launching under debugger...")
    hProcess, hThread, pid, tid = launch_under_debugger(
        r"C:\Diablo2\ProjectD2\Game.exe",
        r"C:\Diablo2\ProjectD2",
        args="-w -ns -sndbkg")
    print(f"PID: {pid}")

    dll_map = {}
    target_bases = {}

    # Wait for DLLs
    print("\nLoading DLLs...")
    result = pump_events(hProcess, target_bases, dll_map, 12.0)
    if result:
        print(f"Unexpected during load: {result}")
        k32.TerminateProcess(hProcess, 0)
        return

    print(f"\nDLLs: {list(target_bases.keys())}")

    # Find window
    hwnd = user32.FindWindowW(None, "Diablo II")
    if not hwnd:
        print("ERROR: No window")
        k32.TerminateProcess(hProcess, 0)
        return

    hwnd_int = hwnd if isinstance(hwnd, int) else hwnd

    # Calibrate
    client_rect = wt.RECT()
    user32.GetClientRect(hwnd, ctypes.byref(client_rect))
    pt = wt.POINT(0, 0)
    user32.ClientToScreen(hwnd, ctypes.byref(pt))
    ox, oy = pt.x, pt.y
    cw, ch = client_rect.right, client_rect.bottom
    print(f"Client: {cw}x{ch} at ({ox},{oy})")

    screenshot("00_menu", ox, oy, cw, ch)

    # Step 1: Click SINGLE PLAYER via helper process
    print("\n--- SINGLE PLAYER ---")
    send_click(hwnd_int, 490, 294, "SINGLE_PLAYER")
    result = pump_events(hProcess, target_bases, dll_map, 4.0)
    screenshot("01_after_sp", ox, oy, cw, ch)
    if result:
        k32.TerminateProcess(hProcess, 0)
        return

    # Step 2: Click OK to enter game
    print("\n--- OK (enter game) ---")
    send_click(hwnd_int, 740, 570, "OK")
    result = pump_events(hProcess, target_bases, dll_map, 10.0)
    screenshot("02_after_ok", ox, oy, cw, ch)
    if result:
        k32.TerminateProcess(hProcess, 0)
        return

    # Step 3: Handle difficulty select if needed
    print("\n--- NORMAL difficulty ---")
    send_click(hwnd_int, 400, 350, "NORMAL")
    result = pump_events(hProcess, target_bases, dll_map, 10.0)
    screenshot("03_after_difficulty", ox, oy, cw, ch)
    if result:
        k32.TerminateProcess(hProcess, 0)
        return

    # Monitor for 30s
    print("\n--- Monitoring ---")
    for i in range(15):
        result = pump_events(hProcess, target_bases, dll_map, 2.0)
        if result:
            screenshot(f"04_crash_{i}", ox, oy, cw, ch)
            k32.TerminateProcess(hProcess, 0)
            return
        if i % 5 == 0:
            screenshot(f"04_monitor_{i}", ox, oy, cw, ch)

    print("\nNo crash in 30s")
    screenshot("05_survived", ox, oy, cw, ch)
    k32.TerminateProcess(hProcess, 0)
    k32.CloseHandle(hThread)
    k32.CloseHandle(hProcess)
    print("Done.")


if __name__ == "__main__":
    main()
