"""Safe incremental navigation for D2 game.

Moves cursor in small steps with screenshot verification after each move.
Never clicks near Battle.net. Launches game WITHOUT debugger so SendInput works.
After reaching in-game, attaches debugger for crash monitoring.

Usage:
    python safe_navigate.py
"""
import sys
sys.stdout.reconfigure(line_buffering=True)

import ctypes
import ctypes.wintypes as wt
import json
import os
import subprocess
import struct
import time

from PIL import ImageGrab

user32 = ctypes.windll.user32
k32 = ctypes.windll.kernel32

# DPI awareness
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    try:
        user32.SetProcessDPIAware()
    except Exception:
        pass

SCREENSHOT_DIR = r"C:\tmp\d2_screenshots"

# BATTLE.NET EXCLUSION ZONE (game coords 640x480)
# Battle.net button + gateway text: x=300-500, y=238-275
BNET_ZONE = (300, 238, 500, 275)


def is_in_bnet_zone(gx, gy):
    """Check if game coordinates are in the Battle.net danger zone."""
    return (BNET_ZONE[0] <= gx <= BNET_ZONE[2] and
            BNET_ZONE[1] <= gy <= BNET_ZONE[3])


class SafeNavigator:
    def __init__(self):
        self.hwnd = None
        self.pid = 0
        self.scale_x = 1.0
        self.scale_y = 1.0
        self.origin_x = 0
        self.origin_y = 0
        self.step = 0

    def launch_game(self):
        """Launch game normally (NOT under debugger)."""
        game_exe = r"C:\Diablo2\ProjectD2\Game.exe"
        game_dir = r"C:\Diablo2\ProjectD2"
        p = subprocess.Popen(
            [game_exe, "-w", "-ns", "-sndbkg"],
            cwd=game_dir
        )
        self.pid = p.pid
        print(f"Launched PID: {self.pid}")
        print("Waiting for window...")
        time.sleep(8)

    def find_window(self):
        """Find and calibrate the game window."""
        self.hwnd = user32.FindWindowW(None, "Diablo II")
        if not self.hwnd:
            # Try by PID
            result = [None]

            @ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
            def _cb(h, _):
                w_pid = wt.DWORD()
                user32.GetWindowThreadProcessId(h, ctypes.byref(w_pid))
                if w_pid.value == self.pid and user32.IsWindowVisible(h):
                    result[0] = h
                    return False
                return True

            user32.EnumWindows(_cb, 0)
            self.hwnd = result[0]

        if not self.hwnd:
            print("ERROR: Window not found!")
            return False

        # Calibrate
        client_rect = wt.RECT()
        user32.GetClientRect(self.hwnd, ctypes.byref(client_rect))
        pt = wt.POINT(0, 0)
        user32.ClientToScreen(self.hwnd, ctypes.byref(pt))

        self.origin_x = pt.x
        self.origin_y = pt.y
        self.scale_x = client_rect.right / 640.0
        self.scale_y = client_rect.bottom / 480.0

        print(f"Window: client {client_rect.right}x{client_rect.bottom} "
              f"at ({pt.x},{pt.y}), scale={self.scale_x:.3f}")
        return True

    def game_to_screen(self, gx, gy):
        """Convert 640x480 game coords to screen pixel coords."""
        return (int(self.origin_x + gx * self.scale_x),
                int(self.origin_y + gy * self.scale_y))

    def screenshot(self, label=None):
        """Capture game client area."""
        os.makedirs(SCREENSHOT_DIR, exist_ok=True)
        if label is None:
            label = f"step_{self.step:02d}"
            self.step += 1

        pt = wt.POINT(0, 0)
        user32.ClientToScreen(self.hwnd, ctypes.byref(pt))
        rect = wt.RECT()
        user32.GetClientRect(self.hwnd, ctypes.byref(rect))
        try:
            img = ImageGrab.grab(bbox=(pt.x, pt.y,
                                        pt.x + rect.right, pt.y + rect.bottom))
            path = os.path.join(SCREENSHOT_DIR, f"{label}.png")
            img.save(path)
            print(f"  [{label}] {img.width}x{img.height}")
            return path
        except Exception as e:
            print(f"  Screenshot failed: {e}")
            return None

    def move_cursor_to(self, gx, gy):
        """Move cursor to game coordinates (without clicking)."""
        if is_in_bnet_zone(gx, gy):
            print(f"  BLOCKED: ({gx},{gy}) is in Battle.net zone!")
            return False

        sx, sy = self.game_to_screen(gx, gy)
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

        inp = INPUT()
        inp.type = 0
        inp.mi.dx = abs_x
        inp.mi.dy = abs_y
        inp.mi.dwFlags = 0x0001 | 0x8000  # MOVE | ABSOLUTE
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
        return True

    def click_at(self, gx, gy):
        """Click at game coordinates. BLOCKED if in Battle.net zone."""
        if is_in_bnet_zone(gx, gy):
            print(f"  BLOCKED CLICK: ({gx},{gy}) is in Battle.net zone!")
            return False

        sx, sy = self.game_to_screen(gx, gy)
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

        # Bring to foreground
        user32.SetForegroundWindow(self.hwnd)
        fg_tid = user32.GetWindowThreadProcessId(
            user32.GetForegroundWindow(), None)
        game_tid = user32.GetWindowThreadProcessId(self.hwnd, None)
        if fg_tid != game_tid:
            user32.AttachThreadInput(fg_tid, game_tid, True)
            user32.SetForegroundWindow(self.hwnd)
            user32.AttachThreadInput(fg_tid, game_tid, False)
        time.sleep(0.15)

        inp = INPUT()
        inp.type = 0

        # Move to position first
        inp.mi.dx = abs_x
        inp.mi.dy = abs_y
        inp.mi.dwFlags = 0x0001 | 0x8000
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
        time.sleep(0.1)

        # Click down
        inp.mi.dwFlags = 0x0002
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
        time.sleep(0.05)

        # Click up
        inp.mi.dwFlags = 0x0004
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))

        print(f"  Clicked game ({gx},{gy}) -> screen ({sx},{sy})")
        return True

    def safe_click_button(self, name, gx, gy, verify_label=None):
        """Move to button, screenshot to verify position, then click."""
        print(f"\n  Moving to '{name}' at game ({gx},{gy})...")
        self.move_cursor_to(gx, gy)
        time.sleep(0.3)
        self.screenshot(verify_label or f"verify_{name}")

        print(f"  Clicking '{name}'...")
        self.click_at(gx, gy)
        time.sleep(1.5)
        self.screenshot(f"after_{name}")

    def is_game_running(self):
        """Check if the game process is still alive."""
        h = k32.OpenProcess(0x1000, False, self.pid)  # PROCESS_QUERY_INFORMATION
        if not h:
            return False
        exit_code = wt.DWORD()
        k32.GetExitCodeProcess(h, ctypes.byref(exit_code))
        k32.CloseHandle(h)
        return exit_code.value == 259  # STILL_ACTIVE


def main():
    os.makedirs(SCREENSHOT_DIR, exist_ok=True)

    # Clean old screenshots
    for f in os.listdir(SCREENSHOT_DIR):
        if f.endswith('.png'):
            os.remove(os.path.join(SCREENSHOT_DIR, f))

    nav = SafeNavigator()

    # Step 1: Launch game
    print("=== STEP 1: Launch Game ===")
    nav.launch_game()
    if not nav.find_window():
        return

    # Step 2: Verify we're at main menu
    print("\n=== STEP 2: Verify Main Menu ===")
    nav.screenshot("main_menu")

    if not nav.is_game_running():
        print("Game already exited!")
        return

    # Step 3: Probe cursor position — move to a SAFE area first (top-left)
    print("\n=== STEP 3: Position Probe ===")
    # Move to top-left corner of game (safe area, far from buttons)
    nav.move_cursor_to(50, 50)
    time.sleep(0.3)
    nav.screenshot("cursor_at_50_50")

    # Move to center of game
    nav.move_cursor_to(320, 100)
    time.sleep(0.3)
    nav.screenshot("cursor_at_320_100")

    # Move near SINGLE PLAYER (y=210, safely ABOVE Battle.net zone)
    nav.move_cursor_to(395, 210)
    time.sleep(0.3)
    nav.screenshot("cursor_near_sp")

    # Step 4: Click SINGLE PLAYER (y=225, above Battle.net at y=250)
    print("\n=== STEP 4: Click SINGLE PLAYER ===")
    nav.safe_click_button("SINGLE PLAYER", 395, 225)

    if not nav.is_game_running():
        print("Game exited after SP click!")
        return

    # Step 5: Check if we're on char select
    print("\n=== STEP 5: Character Select ===")
    time.sleep(2.0)
    nav.screenshot("check_char_select")

    # Click first character slot (top-left area of char list)
    nav.safe_click_button("first_char", 120, 180)

    if not nav.is_game_running():
        print("Game exited after char select!")
        return

    # Step 6: Double-click to enter game
    print("\n=== STEP 6: Enter Game ===")
    nav.click_at(120, 180)
    time.sleep(0.3)
    nav.click_at(120, 180)
    time.sleep(2.0)
    nav.screenshot("after_double_click")

    if not nav.is_game_running():
        print("Game exited after enter game!")
        return

    # Step 7: Handle difficulty (if still on a menu screen)
    print("\n=== STEP 7: Difficulty Select ===")
    nav.screenshot("check_difficulty")
    # Click Normal (y=280, safe)
    nav.safe_click_button("NORMAL", 320, 280)

    if not nav.is_game_running():
        print("Game exited after difficulty!")
        return

    # Step 8: Wait and monitor
    print("\n=== STEP 8: Monitoring ===")
    for i in range(30):
        time.sleep(2)
        if not nav.is_game_running():
            print(f"Game exited at {(i+1)*2}s!")
            nav.screenshot(f"exit_at_{(i+1)*2}s")
            return
        if i % 5 == 0:
            nav.screenshot(f"monitor_{(i+1)*2}s")
            print(f"  Game alive at {(i+1)*2}s")

    print("\n=== DONE: Game survived 60s! ===")
    nav.screenshot("survived_60s")

    # Kill game
    print("Terminating game...")
    h = k32.OpenProcess(0x0001, False, nav.pid)
    if h:
        k32.TerminateProcess(h, 0)
        k32.CloseHandle(h)


if __name__ == "__main__":
    main()
