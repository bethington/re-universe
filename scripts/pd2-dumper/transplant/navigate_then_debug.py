"""Navigate to char select normally, then attach debugger and enter game.

Two-phase approach:
  Phase 1: Launch game normally, navigate to char select with SendInput
  Phase 2: Attach debugger via DebugActiveProcess, then click OK to trigger crash
"""
import sys
sys.stdout.reconfigure(line_buffering=True)

import ctypes
import ctypes.wintypes as wt
import json
import os
import struct
import subprocess
import time

from PIL import ImageGrab

# DPI awareness
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass

user32 = ctypes.windll.user32
k32 = ctypes.windll.kernel32

SCREENSHOT_DIR = r"C:\tmp\d2_screenshots"
GAME_W, GAME_H = 800, 600

# Battle.net exclusion zone (800x600 coords)
BNET_ZONE = (380, 308, 570, 345)


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", ctypes.c_long), ("dy", ctypes.c_long),
        ("mouseData", wt.DWORD), ("dwFlags", wt.DWORD),
        ("time", wt.DWORD), ("dwExtraInfo", ctypes.POINTER(ctypes.c_ulong)),
    ]


class INPUT(ctypes.Structure):
    _fields_ = [("type", wt.DWORD), ("mi", MOUSEINPUT)]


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
    except Exception as e:
        print(f"  Screenshot failed: {e}")
        return None


def click_game(hwnd, gx, gy, ox, oy, scale_x, scale_y, label=""):
    """Click at 800x600 game coordinates."""
    if BNET_ZONE[0] <= gx <= BNET_ZONE[2] and BNET_ZONE[1] <= gy <= BNET_ZONE[3]:
        print(f"  BLOCKED: ({gx},{gy}) in Battle.net zone!")
        return

    sx = int(ox + gx * scale_x)
    sy = int(oy + gy * scale_y)
    screen_w = user32.GetSystemMetrics(0)
    screen_h = user32.GetSystemMetrics(1)

    user32.SetForegroundWindow(hwnd)
    time.sleep(0.2)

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

    print(f"  Click '{label}' game({gx},{gy}) -> screen({sx},{sy})")


def main():
    os.makedirs(SCREENSHOT_DIR, exist_ok=True)

    # ===== PHASE 1: Launch and navigate to char select =====
    print("=== PHASE 1: Launch and navigate ===")
    game_exe = r"C:\Diablo2\ProjectD2\Game.exe"
    game_dir = r"C:\Diablo2\ProjectD2"

    p = subprocess.Popen([game_exe, "-w", "-ns", "-sndbkg"], cwd=game_dir)
    pid = p.pid
    print(f"PID: {pid}")
    time.sleep(10)

    hwnd = user32.FindWindowW(None, "Diablo II")
    if not hwnd:
        print("ERROR: Window not found")
        return

    # Calibrate
    client_rect = wt.RECT()
    user32.GetClientRect(hwnd, ctypes.byref(client_rect))
    pt = wt.POINT(0, 0)
    user32.ClientToScreen(hwnd, ctypes.byref(pt))
    ox, oy = pt.x, pt.y
    cw, ch = client_rect.right, client_rect.bottom
    scale_x = cw / GAME_W
    scale_y = ch / GAME_H
    print(f"Client: {cw}x{ch} at ({ox},{oy}), scale={scale_x:.3f}")

    screenshot("phase1_menu", ox, oy, cw, ch)

    # Click SINGLE PLAYER
    print("\nClicking SINGLE PLAYER...")
    click_game(hwnd, 490, 294, ox, oy, scale_x, scale_y, "SP")
    time.sleep(3.0)
    screenshot("phase1_char_select", ox, oy, cw, ch)

    # ===== PHASE 2: Attach debugger =====
    print("\n=== PHASE 2: Attach debugger ===")
    ok = k32.DebugActiveProcess(pid)
    if not ok:
        err = ctypes.GetLastError()
        print(f"ERROR: DebugActiveProcess failed: {err}")
        # Try to continue without debugger
        print("Continuing without debugger...")
        click_game(hwnd, 740, 570, ox, oy, scale_x, scale_y, "OK_no_debug")
        time.sleep(5)
        screenshot("no_debug_result", ox, oy, cw, ch)
        return

    print("Debugger attached!")

    # We need to handle the initial breakpoint from attaching
    from dbg_common import (
        DEBUG_EVENT, EXCEPTION_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT,
        EXIT_PROCESS_DEBUG_EVENT, EXCEPTION_ACCESS_VIOLATION,
        EXCEPTION_BREAKPOINT, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED,
        TARGET_DLLS, resolve_dll_name, resolve_module,
        read_process_memory, get_thread_context_32, open_thread,
    )

    # Open process handle for memory reading
    PROCESS_ALL_ACCESS = 0x1F0FFF
    hProcess = k32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hProcess:
        print(f"Cannot open process: {ctypes.GetLastError()}")
        k32.DebugActiveProcessStop(pid)
        return

    dll_map = {}
    target_bases = {}

    # Process initial debug events (breakpoint + DLL loads)
    print("Processing initial debug events...")
    start = time.time()
    while time.time() - start < 10:
        evt = DEBUG_EVENT()
        if not k32.WaitForDebugEvent(ctypes.byref(evt), 500):
            idle = time.time() - start
            if idle > 5:
                break
            continue

        code = evt.dwDebugEventCode
        cont = DBG_CONTINUE

        if code == LOAD_DLL_DEBUG_EVENT:
            info = evt.u.LoadDll
            base = info.lpBaseOfDll
            name = resolve_dll_name(hProcess, info)
            if name:
                dll_map[base] = name
                for t in TARGET_DLLS:
                    if name.lower() == t.lower():
                        target_bases[name] = base
                        print(f"  LOAD: {name} at 0x{base:08X}")
                        break
            if info.hFile:
                k32.CloseHandle(info.hFile)

        elif code == EXCEPTION_DEBUG_EVENT:
            exc = evt.u.Exception.ExceptionRecord
            if exc.ExceptionCode == EXCEPTION_BREAKPOINT:
                cont = DBG_CONTINUE  # Initial attach breakpoint
            else:
                cont = DBG_EXCEPTION_NOT_HANDLED

        k32.ContinueDebugEvent(evt.dwProcessId, evt.dwThreadId, cont)

    print(f"DLLs tracked: {list(target_bases.keys())}")

    # ===== PHASE 3: Click OK to enter game (crash expected) =====
    print("\n=== PHASE 3: Trigger game entry ===")

    # Click OK via PostMessage (since we're now the debugger, SendInput won't work)
    WM_LBUTTONDOWN = 0x0201
    WM_LBUTTONUP = 0x0202
    WM_MOUSEMOVE = 0x0200
    MK_LBUTTON = 0x0001

    # OK button at 800x600: approximately (740, 570)
    gx, gy = 740, 570
    lparam = (gy << 16) | (gx & 0xFFFF)
    print(f"Sending PostMessage click to OK at ({gx},{gy})...")
    user32.PostMessageW(hwnd, WM_MOUSEMOVE, 0, lparam)
    time.sleep(0.05)
    user32.PostMessageW(hwnd, WM_LBUTTONDOWN, MK_LBUTTON, lparam)
    time.sleep(0.05)
    user32.PostMessageW(hwnd, WM_LBUTTONUP, 0, lparam)

    # Monitor for crash
    print("Monitoring for crash...")
    crash_found = False
    start = time.time()

    while time.time() - start < 60:
        evt = DEBUG_EVENT()
        if not k32.WaitForDebugEvent(ctypes.byref(evt), 1000):
            continue

        code = evt.dwDebugEventCode
        cont = DBG_CONTINUE

        if code == LOAD_DLL_DEBUG_EVENT:
            info = evt.u.LoadDll
            base = info.lpBaseOfDll
            name = resolve_dll_name(hProcess, info)
            if name:
                dll_map[base] = name
                for t in TARGET_DLLS + ["D2CLIENT.dll", "D2COMMON.dll", "D2GAME.dll",
                                         "D2Gfx.dll", "D2gfx.dll"]:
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
                    print(f"  AV (1st chance): {module}+0x{mod_offset:06X} "
                          f"{type_str} 0x{target_addr:08X}")
                    cont = DBG_EXCEPTION_NOT_HANDLED
                else:
                    # SECOND CHANCE = REAL CRASH
                    print(f"\n{'='*60}")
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
                    print(f"{'='*60}")

                    # Save crash report
                    report = {
                        "crash_addr": f"{module}+0x{mod_offset:06X}",
                        "type": type_str,
                        "target": f"0x{target_addr:08X}",
                        "dlls": {n: f"0x{b:08X}" for n, b in target_bases.items()},
                    }
                    report_path = os.path.join(SCREENSHOT_DIR, "crash_report.json")
                    with open(report_path, "w") as f:
                        json.dump(report, f, indent=2)
                    print(f"\nCrash report: {report_path}")

                    crash_found = True
                    screenshot("crash", ox, oy, cw, ch)
                    k32.ContinueDebugEvent(evt.dwProcessId, evt.dwThreadId, DBG_CONTINUE)
                    break

            elif exc_code == EXCEPTION_BREAKPOINT:
                cont = DBG_CONTINUE
            else:
                cont = DBG_EXCEPTION_NOT_HANDLED

        elif code == EXIT_PROCESS_DEBUG_EVENT:
            print(f"Process exited (code {evt.u.ExitProcess.dwExitCode})")
            break

        k32.ContinueDebugEvent(evt.dwProcessId, evt.dwThreadId, cont)

    if not crash_found:
        print("No crash detected in 60s")
        screenshot("no_crash", ox, oy, cw, ch)

    # Cleanup
    print("\nTerminating...")
    k32.TerminateProcess(hProcess, 0)
    k32.CloseHandle(hProcess)
    print("Done.")


if __name__ == "__main__":
    main()
