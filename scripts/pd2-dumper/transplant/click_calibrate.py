"""Interactive click calibration tool for D2 game automation.

Takes a full-screen screenshot, then sends a click at a specified screenshot
pixel position, converting screenshot coords -> SendInput absolute coords.
Takes a before/after screenshot pair so you can verify the click landed.

Usage:
    # Step 1: Take a reference screenshot
    python click_calibrate.py --screenshot

    # Step 2: Send a click at screenshot pixel (x, y) and capture result
    python click_calibrate.py --click 630 355

    # Step 3: Do both in sequence (screenshot, click, screenshot)
    python click_calibrate.py --click 630 355 --label single_player

    # Run a full menu navigation sequence
    python click_calibrate.py --navigate
"""
import sys
sys.stdout.reconfigure(line_buffering=True)

import argparse
import ctypes
import ctypes.wintypes as wt
import json
import os
import time

from PIL import ImageGrab

user32 = ctypes.windll.user32

# DPI awareness — MUST be set before any window/coord calls
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    try:
        user32.SetProcessDPIAware()
    except Exception:
        pass

SCREENSHOT_DIR = r"C:\tmp\d2_screenshots"
CALIBRATION_FILE = os.path.join(SCREENSHOT_DIR, "calibration.json")


def get_screen_size():
    """Get physical screen resolution."""
    return user32.GetSystemMetrics(0), user32.GetSystemMetrics(1)


def capture_screen(label="screenshot"):
    """Capture full screen and return (path, width, height)."""
    os.makedirs(SCREENSHOT_DIR, exist_ok=True)
    ts = time.strftime("%H%M%S")
    path = os.path.join(SCREENSHOT_DIR, f"{label}_{ts}.png")
    img = ImageGrab.grab()
    img.save(path)
    print(f"Screenshot: {path} ({img.width}x{img.height})")
    return path, img.width, img.height


def click_at_screen_pixel(screen_x, screen_y):
    """Send a click at physical screen coordinates using SendInput.

    The screenshot pixel coordinates ARE the physical screen coordinates
    since PIL.ImageGrab.grab() captures at physical resolution when the
    process is DPI-aware.
    """
    sx, sy = get_screen_size()
    # SendInput absolute coordinates: 0-65535 range mapped to screen
    abs_x = int(screen_x * 65535 / sx)
    abs_y = int(screen_y * 65535 / sy)

    class MOUSEINPUT(ctypes.Structure):
        _fields_ = [
            ("dx", ctypes.c_long), ("dy", ctypes.c_long),
            ("mouseData", wt.DWORD), ("dwFlags", wt.DWORD),
            ("time", wt.DWORD), ("dwExtraInfo", ctypes.POINTER(ctypes.c_ulong)),
        ]

    class INPUT(ctypes.Structure):
        _fields_ = [("type", wt.DWORD), ("mi", MOUSEINPUT)]

    # Move cursor to position
    inp = INPUT()
    inp.type = 0  # INPUT_MOUSE
    inp.mi.dx = abs_x
    inp.mi.dy = abs_y
    inp.mi.dwFlags = 0x0001 | 0x8000  # MOUSEEVENTF_MOVE | ABSOLUTE
    user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
    time.sleep(0.1)

    # Mouse down
    inp.mi.dwFlags = 0x0002  # MOUSEEVENTF_LEFTDOWN
    user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
    time.sleep(0.05)

    # Mouse up
    inp.mi.dwFlags = 0x0004  # MOUSEEVENTF_LEFTUP
    user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))

    print(f"Clicked screen pixel ({screen_x}, {screen_y}) -> "
          f"SendInput abs ({abs_x}, {abs_y}) on {sx}x{sy} screen")


def find_game_window_info():
    """Find D2 window and return its position info."""
    # Try by window title
    for title in ["Diablo II", "Diablo II - ProjectD2"]:
        hwnd = user32.FindWindowW(None, title)
        if hwnd:
            break
    else:
        print("Game window not found")
        return None

    # Get window and client rects
    win_rect = wt.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(win_rect))
    client_rect = wt.RECT()
    user32.GetClientRect(hwnd, ctypes.byref(client_rect))
    pt = wt.POINT(0, 0)
    user32.ClientToScreen(hwnd, ctypes.byref(pt))

    info = {
        "hwnd": f"0x{hwnd:X}",
        "window": {"left": win_rect.left, "top": win_rect.top,
                    "right": win_rect.right, "bottom": win_rect.bottom},
        "client_size": {"w": client_rect.right, "h": client_rect.bottom},
        "client_origin": {"x": pt.x, "y": pt.y},
    }
    print(f"Window: {info['hwnd']}")
    print(f"  Window rect: ({win_rect.left},{win_rect.top})-({win_rect.right},{win_rect.bottom})")
    print(f"  Client area: {client_rect.right}x{client_rect.bottom}")
    print(f"  Client origin on screen: ({pt.x},{pt.y})")

    # Compute game-to-screen mapping
    # Game renders at 640x480, client area is client_rect.right x client_rect.bottom
    scale_x = client_rect.right / 640.0
    scale_y = client_rect.bottom / 480.0
    info["scale"] = {"x": scale_x, "y": scale_y}
    info["game_to_screen"] = {
        "offset_x": pt.x,
        "offset_y": pt.y,
        "scale_x": scale_x,
        "scale_y": scale_y,
    }
    print(f"  DPI scale: {scale_x:.4f}x{scale_y:.4f}")
    print(f"  Game (320,240) -> screen ({int(pt.x + 320*scale_x)},{int(pt.y + 240*scale_y)})")

    return info


def game_to_screen(game_x, game_y, cal):
    """Convert 640x480 game coordinates to screen pixel coordinates."""
    g2s = cal["game_to_screen"]
    sx = int(g2s["offset_x"] + game_x * g2s["scale_x"])
    sy = int(g2s["offset_y"] + game_y * g2s["scale_y"])
    return sx, sy


def click_game_coords(game_x, game_y, cal, label="click"):
    """Click at 640x480 game coordinates, with before/after screenshots."""
    sx, sy = game_to_screen(game_x, game_y, cal)
    print(f"\nGame ({game_x},{game_y}) -> screen ({sx},{sy})")

    # Before screenshot
    capture_screen(f"{label}_before")
    time.sleep(0.2)

    # Click
    click_at_screen_pixel(sx, sy)
    time.sleep(1.0)

    # After screenshot
    capture_screen(f"{label}_after")


def navigate_sequence(cal):
    """Run the full menu navigation with calibrated coordinates.

    D2 640x480 main menu button centers (approximate):
      SINGLE PLAYER:    (400, 265)
      BATTLE.NET:       (400, 290)
      OTHER MULTIPLAYER:(400, 320)
      CREDITS:          (340, 370)
      CINEMATICS:       (460, 370)
      EXIT DIABLO II:   (400, 390)

    Character select:
      First char slot:  (120, 180)
      OK button:        (560, 435)

    Difficulty select:
      Normal:           (320, 280)
      Nightmare:        (320, 310)
      Hell:             (320, 340)
    """
    print("\n=== NAVIGATION SEQUENCE ===\n")

    # Step 1: Click Single Player
    print("Step 1: SINGLE PLAYER")
    click_game_coords(400, 265, cal, "01_single_player")
    time.sleep(2.0)

    # Step 2: Screenshot to see char select
    print("\nStep 2: Character select screen")
    capture_screen("02_char_select")
    time.sleep(1.0)

    # Step 3: Click first character slot
    print("\nStep 3: Select first character")
    click_game_coords(120, 180, cal, "03_char_select")
    time.sleep(1.0)

    # Step 4: Click OK / Enter Game
    print("\nStep 4: OK / Enter Game")
    click_game_coords(560, 435, cal, "04_enter_game")
    time.sleep(2.0)

    # Step 5: Check for difficulty select
    print("\nStep 5: Difficulty select (Normal)")
    capture_screen("05_check_difficulty")
    click_game_coords(320, 280, cal, "05_normal")
    time.sleep(3.0)

    # Step 6: Final state
    print("\nStep 6: Final state")
    capture_screen("06_final")

    print("\n=== NAVIGATION COMPLETE ===")


def main():
    parser = argparse.ArgumentParser(description="D2 click calibration tool")
    parser.add_argument("--screenshot", action="store_true",
                        help="Just take a screenshot")
    parser.add_argument("--click", nargs=2, type=int, metavar=("X", "Y"),
                        help="Click at screen pixel coordinates")
    parser.add_argument("--game-click", nargs=2, type=int, metavar=("X", "Y"),
                        help="Click at 640x480 game coordinates")
    parser.add_argument("--label", default="test",
                        help="Label for screenshot filenames")
    parser.add_argument("--info", action="store_true",
                        help="Show window info and calibration data")
    parser.add_argument("--navigate", action="store_true",
                        help="Run full menu navigation sequence")
    args = parser.parse_args()

    os.makedirs(SCREENSHOT_DIR, exist_ok=True)

    if args.screenshot:
        capture_screen(args.label)
        return

    if args.info or args.navigate or args.game_click:
        cal = find_game_window_info()
        if not cal:
            return

        # Save calibration
        with open(CALIBRATION_FILE, "w") as f:
            json.dump(cal, f, indent=2)
        print(f"\nCalibration saved to {CALIBRATION_FILE}")

        if args.navigate:
            navigate_sequence(cal)
            return

        if args.game_click:
            click_game_coords(args.game_click[0], args.game_click[1], cal, args.label)
            return

        return

    if args.click:
        # Before screenshot
        capture_screen(f"{args.label}_before")
        time.sleep(0.3)

        # Click at raw screen pixel
        click_at_screen_pixel(args.click[0], args.click[1])
        time.sleep(1.0)

        # After screenshot
        capture_screen(f"{args.label}_after")
        return

    # Default: screenshot + info
    capture_screen("current")
    find_game_window_info()


if __name__ == "__main__":
    main()
