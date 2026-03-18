"""Visual navigation debugger - launches game, takes screenshots, clicks buttons.

Uses calibrated game coordinates (640x480) with DPI-aware screen mapping.
Monitors for crashes while navigating to in-game state.
"""
import sys
sys.stdout.reconfigure(line_buffering=True)

import ctypes
import ctypes.wintypes as wt
import os
import time

from dbg_common import (
    k32, launch_under_debugger, resolve_dll_name, read_dword,
    DEBUG_EVENT, EXCEPTION_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT,
    EXIT_PROCESS_DEBUG_EVENT, EXCEPTION_ACCESS_VIOLATION,
    EXCEPTION_BREAKPOINT, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED,
    TARGET_DLLS, D2_OFFSETS, read_process_memory,
    get_thread_context_32, open_thread, resolve_module,
    get_data_sections_from_process,
)
from PIL import ImageGrab

user32 = ctypes.windll.user32

# DPI awareness - MUST be set before any window/coord calls
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    try:
        user32.SetProcessDPIAware()
    except Exception:
        pass

SCREENSHOT_DIR = r"C:\tmp\d2_screenshots"
EXTRA_TRACK = ["D2Gfx.dll", "D2gfx.dll", "D2Lang.dll", "D2LAUNCH.dll", "D2Launch.dll"]

# Calibrated D2 640x480 main menu button positions (from grid overlay measurement)
BUTTONS = {
    "single_player": (395, 225),
    "battle_net":    (395, 250),    # DANGER - avoid!
    "other_multi":   (395, 285),
    "credits":       (340, 370),
    "cinematics":    (460, 370),
    "exit":          (395, 395),
    # Character select screen
    "char_slot_1":   (120, 180),
    "ok_enter":      (560, 435),
    # Difficulty select
    "normal":        (320, 280),
    "nightmare":     (320, 310),
    "hell":          (320, 340),
}


def capture_screen(label):
    """Capture full screen screenshot."""
    os.makedirs(SCREENSHOT_DIR, exist_ok=True)
    ts = time.strftime("%H%M%S")
    path = os.path.join(SCREENSHOT_DIR, f"{label}_{ts}.png")
    img = ImageGrab.grab()
    img.save(path)
    print(f"  Screenshot: {path}")
    return path


def capture_game_area(hwnd, label):
    """Capture just the game client area."""
    os.makedirs(SCREENSHOT_DIR, exist_ok=True)
    pt = wt.POINT(0, 0)
    user32.ClientToScreen(hwnd, ctypes.byref(pt))
    rect = wt.RECT()
    user32.GetClientRect(hwnd, ctypes.byref(rect))
    bbox = (pt.x, pt.y, pt.x + rect.right, pt.y + rect.bottom)
    img = ImageGrab.grab(bbox=bbox)
    ts = time.strftime("%H%M%S")
    path = os.path.join(SCREENSHOT_DIR, f"{label}_{ts}.png")
    img.save(path)
    print(f"  Screenshot: {path} ({img.width}x{img.height})")
    return path


def find_window_by_pid(pid):
    """Find visible window by process ID."""
    result = [None]

    @ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
    def _cb(hwnd, _):
        w_pid = wt.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(w_pid))
        if w_pid.value == pid and user32.IsWindowVisible(hwnd):
            result[0] = hwnd
            return False
        return True

    user32.EnumWindows(_cb, 0)
    return result[0]


class GameController:
    """Manages game process, debug events, screenshots, and click input."""

    def __init__(self, game_dir=r"C:\Diablo2\ProjectD2"):
        self.game_dir = game_dir
        self.game_exe = os.path.join(game_dir, "Game.exe")
        self.hProcess = None
        self.hThread = None
        self.pid = 0
        self.hwnd = None
        self.dll_map = {}
        self.target_bases = {}
        self.scale_x = 1.0
        self.scale_y = 1.0
        self.client_origin_x = 0
        self.client_origin_y = 0

    def launch(self):
        """Launch game under debugger."""
        args = "-w -ns -sndbkg"
        print(f"Launching {self.game_exe} with args: {args}")
        self.hProcess, self.hThread, self.pid, _ = launch_under_debugger(
            self.game_exe, self.game_dir, args=args)
        print(f"PID: {self.pid}")

    def pump_events(self, duration=1.0):
        """Process debug events. Returns crash dict or None."""
        start = time.time()
        while time.time() - start < duration:
            evt = DEBUG_EVENT()
            if not k32.WaitForDebugEvent(ctypes.byref(evt), 200):
                continue
            code = evt.dwDebugEventCode
            cont = DBG_CONTINUE

            if code == LOAD_DLL_DEBUG_EVENT:
                info = evt.u.LoadDll
                base = info.lpBaseOfDll
                name = resolve_dll_name(self.hProcess, info)
                if name:
                    self.dll_map[base] = name
                    for t in TARGET_DLLS + EXTRA_TRACK:
                        if name.lower() == t.lower():
                            self.target_bases[name] = base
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
                    module, mod_offset = resolve_module(addr, self.dll_map)
                    type_str = {0: "READ", 1: "WRITE", 8: "EXECUTE"}.get(access_type, f"TYPE_{access_type}")

                    if first_chance:
                        # First chance - let the game try to handle it
                        cont = DBG_EXCEPTION_NOT_HANDLED
                    else:
                        # Second chance crash
                        print(f"\n{'='*60}")
                        print(f"*** CRASH: {module}+0x{mod_offset:06X} ***")
                        print(f"  {type_str} at 0x{target_addr:08X}")

                        # Get registers
                        th = open_thread(evt.dwThreadId)
                        if th:
                            ctx = get_thread_context_32(th)
                            if ctx:
                                print(f"  EIP=0x{ctx.Eip:08X} ESP=0x{ctx.Esp:08X} EBP=0x{ctx.Ebp:08X}")
                                print(f"  EAX=0x{ctx.Eax:08X} EBX=0x{ctx.Ebx:08X} ECX=0x{ctx.Ecx:08X}")
                                print(f"  EDX=0x{ctx.Edx:08X} ESI=0x{ctx.Esi:08X} EDI=0x{ctx.Edi:08X}")

                                # Read instruction bytes
                                instr = read_process_memory(self.hProcess, addr, 16)
                                if instr:
                                    print(f"  Bytes: {' '.join(f'{b:02X}' for b in instr)}")
                            k32.CloseHandle(th)
                        print(f"{'='*60}")

                        crash = {
                            "addr": f"{module}+0x{mod_offset:06X}",
                            "target": f"0x{target_addr:08X}",
                            "type": type_str,
                        }
                        k32.ContinueDebugEvent(evt.dwProcessId, evt.dwThreadId, DBG_CONTINUE)
                        return crash
                else:
                    cont = DBG_EXCEPTION_NOT_HANDLED

            elif code == EXIT_PROCESS_DEBUG_EVENT:
                exit_code = evt.u.ExitProcess.dwExitCode
                print(f"Process exited (code {exit_code})")
                return {"exited": True, "code": exit_code}

            k32.ContinueDebugEvent(evt.dwProcessId, evt.dwThreadId, cont)
        return None

    def find_window(self):
        """Find and calibrate the game window."""
        # Try by title first
        for title in ["Diablo II"]:
            self.hwnd = user32.FindWindowW(None, title)
            if self.hwnd:
                break
        if not self.hwnd:
            self.hwnd = find_window_by_pid(self.pid)
        if not self.hwnd:
            print("ERROR: Window not found!")
            return False

        self.hwnd = wt.HWND(self.hwnd)

        # Get client area for coordinate mapping
        client_rect = wt.RECT()
        user32.GetClientRect(self.hwnd, ctypes.byref(client_rect))
        pt = wt.POINT(0, 0)
        user32.ClientToScreen(self.hwnd, ctypes.byref(pt))

        self.client_origin_x = pt.x
        self.client_origin_y = pt.y
        self.scale_x = client_rect.right / 640.0
        self.scale_y = client_rect.bottom / 480.0

        screen_w = user32.GetSystemMetrics(0)
        screen_h = user32.GetSystemMetrics(1)

        hwnd_val = self.hwnd if isinstance(self.hwnd, int) else self.hwnd.value or 0
        print(f"Window HWND: 0x{hwnd_val:X}")
        print(f"  Client: {client_rect.right}x{client_rect.bottom} at ({pt.x},{pt.y})")
        print(f"  DPI scale: {self.scale_x:.4f}x{self.scale_y:.4f}")
        print(f"  Screen: {screen_w}x{screen_h}")
        return True

    def click(self, game_x, game_y, label=""):
        """Click at 640x480 game coordinates.

        Strategy: Try PostMessage first (works in background), then
        SendInput with aggressive foreground (works with DirectDraw).
        Both are sent to maximize chance of registering.
        """
        WM_MOUSEMOVE = 0x0200
        WM_LBUTTONDOWN = 0x0201
        WM_LBUTTONUP = 0x0202
        MK_LBUTTON = 0x0001

        lparam = (game_y << 16) | (game_x & 0xFFFF)

        # Method 1: PostMessage (background, game's own coordinate space)
        user32.PostMessageW(self.hwnd, WM_MOUSEMOVE, 0, lparam)
        time.sleep(0.05)
        user32.PostMessageW(self.hwnd, WM_LBUTTONDOWN, MK_LBUTTON, lparam)
        time.sleep(0.05)
        user32.PostMessageW(self.hwnd, WM_LBUTTONUP, 0, lparam)
        time.sleep(0.1)

        # Method 2: SendInput with DPI-scaled coordinates (foreground)
        sx = int(self.client_origin_x + game_x * self.scale_x)
        sy = int(self.client_origin_y + game_y * self.scale_y)
        screen_w = user32.GetSystemMetrics(0)
        screen_h = user32.GetSystemMetrics(1)
        abs_x = int(sx * 65535 / screen_w)
        abs_y = int(sy * 65535 / screen_h)

        class MOUSEINPUT(ctypes.Structure):
            _fields_ = [
                ("dx", ctypes.c_long), ("dy", ctypes.c_long),
                ("mouseData", wt.DWORD), ("dwFlags", wt.DWORD),
                ("time", wt.DWORD), ("dwExtraInfo", ctypes.POINTER(ctypes.c_ulong)),
            ]

        class INPUT(ctypes.Structure):
            _fields_ = [("type", wt.DWORD), ("mi", MOUSEINPUT)]

        # Aggressively bring to foreground
        user32.ShowWindow(self.hwnd, 9)  # SW_RESTORE
        time.sleep(0.05)
        user32.SetForegroundWindow(self.hwnd)
        # Also try attaching thread input for focus stealing
        fg_tid = user32.GetWindowThreadProcessId(
            user32.GetForegroundWindow(), None)
        game_tid = user32.GetWindowThreadProcessId(self.hwnd, None)
        if fg_tid != game_tid:
            user32.AttachThreadInput(fg_tid, game_tid, True)
            user32.SetForegroundWindow(self.hwnd)
            user32.AttachThreadInput(fg_tid, game_tid, False)
        time.sleep(0.2)

        inp = INPUT()
        inp.type = 0
        inp.mi.dx = abs_x
        inp.mi.dy = abs_y
        inp.mi.dwFlags = 0x0001 | 0x8000  # MOVE | ABSOLUTE
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
        time.sleep(0.1)
        inp.mi.dwFlags = 0x0002  # LEFTDOWN
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
        time.sleep(0.05)
        inp.mi.dwFlags = 0x0004  # LEFTUP
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))

        tag = f"[{label}] " if label else ""
        print(f"  {tag}Click game ({game_x},{game_y}) -> "
              f"PostMsg + SendInput screen ({sx},{sy})")

    def click_button(self, button_name):
        """Click a named button from the BUTTONS dict."""
        if button_name not in BUTTONS:
            print(f"  Unknown button: {button_name}")
            return
        gx, gy = BUTTONS[button_name]
        self.click(gx, gy, label=button_name)

    def get_state(self):
        """Read game state from D2 memory."""
        d2win_base = None
        d2client_base = None
        for name, base in self.target_bases.items():
            if name.lower() == "d2win.dll":
                d2win_base = base
            elif name.lower() == "d2client.dll":
                d2client_base = base

        first_ctrl = None
        if d2win_base:
            first_ctrl = read_dword(self.hProcess,
                                     d2win_base + D2_OFFSETS["D2Win.dll"]["FirstControl"])
        player = None
        if d2client_base:
            player = read_dword(self.hProcess,
                                 d2client_base + D2_OFFSETS["D2Client.dll"]["PlayerUnit"])

        if first_ctrl and first_ctrl != 0 and (player is None or player == 0):
            return "MENU"
        if player and player != 0:
            return "IN_GAME"
        if (player is None or player == 0) and (first_ctrl is None or first_ctrl == 0):
            return "NULL"
        return "LOADING"

    def screenshot(self, label):
        """Take a full-screen screenshot."""
        return capture_screen(label)

    def game_screenshot(self, label):
        """Take a game client area screenshot, fall back to full screen."""
        if self.hwnd:
            try:
                return capture_game_area(self.hwnd, label)
            except Exception:
                pass
        return capture_screen(label)

    def terminate(self):
        """Terminate the game process."""
        print("Terminating game...")
        k32.TerminateProcess(self.hProcess, 0)
        k32.CloseHandle(self.hThread)
        k32.CloseHandle(self.hProcess)

    def click_and_check(self, button_name, wait=1.5, screenshot_label=None):
        """Click a button, pump events, take screenshot, check for crash."""
        self.click_button(button_name)
        time.sleep(0.3)
        crash = self.pump_events(duration=wait)
        if screenshot_label:
            self.game_screenshot(screenshot_label)
        return crash


def main():
    os.makedirs(SCREENSHOT_DIR, exist_ok=True)
    gc = GameController()

    try:
        gc.launch()

        # Wait for DLLs to load
        print("\nWaiting for DLLs to load...")
        crash = gc.pump_events(duration=12.0)
        if crash:
            print(f"Crash during load: {crash}")
            gc.screenshot("crash_during_load")
            return

        print(f"\nLoaded: {list(gc.target_bases.keys())}")

        # Find and calibrate window
        if not gc.find_window():
            gc.terminate()
            return

        # Initial state
        state = gc.get_state()
        print(f"\nState: {state}")
        gc.game_screenshot("00_initial")

        # === SINGLE PLAYER ===
        print("\n--- Step 1: SINGLE PLAYER ---")
        crash = gc.click_and_check("single_player", wait=3.0,
                                    screenshot_label="01_after_sp")
        if crash:
            gc.screenshot("crash_sp")
            gc.terminate()
            return

        state = gc.get_state()
        print(f"  State: {state}")

        # === CHARACTER SELECT ===
        print("\n--- Step 2: Select Character ---")
        time.sleep(1.0)
        gc.game_screenshot("02_char_select")

        # Click first character slot
        crash = gc.click_and_check("char_slot_1", wait=1.0,
                                    screenshot_label="02_char_clicked")
        if crash:
            gc.screenshot("crash_char")
            gc.terminate()
            return

        # === ENTER GAME (double click on char) ===
        print("\n--- Step 3: Enter Game ---")
        gc.click_button("char_slot_1")
        time.sleep(0.2)
        crash = gc.click_and_check("char_slot_1", wait=2.0,
                                    screenshot_label="03_after_enter")
        if crash:
            gc.screenshot("crash_enter")
            gc.terminate()
            return

        state = gc.get_state()
        print(f"  State: {state}")

        # === DIFFICULTY SELECT (if still MENU) ===
        if state == "MENU":
            print("\n--- Step 4: Difficulty Select (Normal) ---")
            gc.game_screenshot("04_difficulty_screen")
            crash = gc.click_and_check("normal", wait=3.0,
                                        screenshot_label="04_after_normal")
            if crash:
                gc.screenshot("crash_difficulty")
                gc.terminate()
                return
            state = gc.get_state()
            print(f"  State: {state}")

        # === WAIT FOR IN_GAME ===
        if state != "IN_GAME":
            print("\n--- Waiting for IN_GAME ---")
            for i in range(60):
                crash = gc.pump_events(duration=1.0)
                if crash:
                    gc.screenshot(f"crash_loading_{i}")
                    gc.terminate()
                    return
                state = gc.get_state()
                if state == "IN_GAME":
                    print(f"  IN_GAME after {i+1}s!")
                    break
                if i % 5 == 0:
                    print(f"  ... state={state} ({i+1}s)")
                    gc.game_screenshot(f"05_waiting_{i}")

        # === IN-GAME MONITORING ===
        if state == "IN_GAME":
            print(f"\n{'='*60}")
            print("=== IN GAME! Monitoring for crashes (60s) ===")
            print(f"{'='*60}")
            gc.game_screenshot("06_in_game")

            for i in range(60):
                crash = gc.pump_events(duration=1.0)
                if crash:
                    gc.screenshot(f"crash_ingame_{i}")
                    gc.terminate()
                    return
                if i % 10 == 0 and i > 0:
                    gc.game_screenshot(f"06_ingame_{i}s")
                    print(f"  Still alive at {i}s")

            gc.game_screenshot("07_survived")
            print("\nNo crash after 60s in-game!")
        else:
            print(f"\nFailed to reach IN_GAME. Final state: {state}")
            gc.game_screenshot("99_final_state")

    finally:
        try:
            gc.terminate()
        except Exception:
            pass

    print("Done.")


if __name__ == "__main__":
    main()
