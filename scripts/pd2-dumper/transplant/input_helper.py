"""Tiny input helper — sends a click via SendInput then exits.

Usage: python input_helper.py <hwnd> <game_x> <game_y> <game_w> <game_h>

Runs in a separate process so SendInput works even when the parent
is a debugger (which can't get foreground focus).
"""
import ctypes
import ctypes.wintypes as wt
import sys
import time

try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass

user32 = ctypes.windll.user32


def main():
    hwnd_int = int(sys.argv[1])
    gx = int(sys.argv[2])
    gy = int(sys.argv[3])
    game_w = int(sys.argv[4]) if len(sys.argv) > 4 else 800
    game_h = int(sys.argv[5]) if len(sys.argv) > 5 else 600

    hwnd = wt.HWND(hwnd_int)

    # Get client area for coordinate mapping
    client_rect = wt.RECT()
    user32.GetClientRect(hwnd, ctypes.byref(client_rect))
    pt = wt.POINT(0, 0)
    user32.ClientToScreen(hwnd, ctypes.byref(pt))

    scale_x = client_rect.right / game_w
    scale_y = client_rect.bottom / game_h
    sx = int(pt.x + gx * scale_x)
    sy = int(pt.y + gy * scale_y)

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

    # Bring window to foreground
    user32.SetForegroundWindow(hwnd)
    fg_tid = user32.GetWindowThreadProcessId(user32.GetForegroundWindow(), None)
    game_tid = user32.GetWindowThreadProcessId(hwnd, None)
    if fg_tid != game_tid:
        user32.AttachThreadInput(fg_tid, game_tid, True)
        user32.SetForegroundWindow(hwnd)
        user32.AttachThreadInput(fg_tid, game_tid, False)
    time.sleep(0.3)

    inp = INPUT()
    inp.type = 0

    # Move
    inp.mi.dx = abs_x
    inp.mi.dy = abs_y
    inp.mi.dwFlags = 0x0001 | 0x8000
    user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
    time.sleep(0.15)

    # Click down
    inp.mi.dwFlags = 0x0002
    user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
    time.sleep(0.05)

    # Click up
    inp.mi.dwFlags = 0x0004
    user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))

    print(f"OK game({gx},{gy}) screen({sx},{sy})")


if __name__ == "__main__":
    main()
