"""Screenshot helper for debugging D2 game state visually.

Takes periodic screenshots of the game window or full screen.
Saves to C:\tmp\d2_screenshots\ for visual inspection.
"""
import sys
sys.stdout.reconfigure(line_buffering=True)

import ctypes
import ctypes.wintypes as wt
import os
import time
from PIL import ImageGrab

user32 = ctypes.windll.user32

def find_game_window(pid=None):
    """Find the D2 game window, optionally by PID."""
    # Try by title first
    for title in ["Diablo II", "Diablo II - ProjectD2", "Project Diablo 2"]:
        hwnd = user32.FindWindowW(None, title)
        if hwnd:
            return hwnd

    # Enumerate by PID
    if pid:
        result = [None]

        @ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
        def _enum_cb(hwnd, _lParam):
            w_pid = wt.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(w_pid))
            if w_pid.value == pid and user32.IsWindowVisible(hwnd):
                result[0] = hwnd
                return False
            return True

        user32.EnumWindows(_enum_cb, 0)
        return result[0]

    return None


def get_window_rect(hwnd):
    """Get window rectangle."""
    rect = wt.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(rect))
    return (rect.left, rect.top, rect.right, rect.bottom)


def screenshot_window(hwnd, output_path):
    """Capture a screenshot of a specific window."""
    rect = get_window_rect(hwnd)
    img = ImageGrab.grab(bbox=rect)
    img.save(output_path)
    return output_path


def screenshot_full(output_path):
    """Capture full screen."""
    img = ImageGrab.grab()
    img.save(output_path)
    return output_path


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--pid", type=int, default=None)
    parser.add_argument("--output-dir", default=r"C:\tmp\d2_screenshots")
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--count", type=int, default=1, help="Number of screenshots (0=continuous)")
    parser.add_argument("--full", action="store_true", help="Full screen instead of window")
    args = parser.parse_args()

    os.makedirs(args.output_dir, exist_ok=True)

    hwnd = None
    if not args.full:
        hwnd = find_game_window(args.pid)
        if hwnd:
            rect = get_window_rect(hwnd)
            print(f"Found window: 0x{hwnd:X} at {rect}")
        else:
            print("Window not found, using full screen")
            args.full = True

    i = 0
    while args.count == 0 or i < args.count:
        path = os.path.join(args.output_dir, f"d2_{i:04d}.png")
        if args.full:
            screenshot_full(path)
        else:
            screenshot_window(hwnd, path)
        print(f"Saved: {path}")
        i += 1
        if args.count == 0 or i < args.count:
            time.sleep(args.interval)

    print("Done.")


if __name__ == "__main__":
    main()
