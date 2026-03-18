"""Game instance manager — list, launch, and kill D2 game processes.

Usage:
    python game_manager.py list          # show all running D2 instances
    python game_manager.py kill          # kill all D2 Game.exe instances
    python game_manager.py kill <pid>    # kill a specific instance
    python game_manager.py launch        # launch one instance (kills existing first)
"""
import ctypes
import ctypes.wintypes as wt
import os
import subprocess
import sys
import time

GAME_DIR = r"C:\Diablo2\ProjectD2"
GAME_EXE = os.path.join(GAME_DIR, "Game.exe")

user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32

EnumWindowsProc = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)


def find_game_windows():
    """Return list of (hwnd, pid, title) for all Diablo II windows."""
    results = []

    def _cb(hwnd, _):
        buf = ctypes.create_string_buffer(256)
        user32.GetWindowTextA(hwnd, buf, 256)
        title = buf.value.decode("ascii", errors="replace")
        if "Diablo II" in title:
            pid = wt.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            results.append((hwnd, pid.value, title))
        return True

    user32.EnumWindows(EnumWindowsProc(_cb), 0)
    return results


def find_game_pids():
    """Return set of PIDs for running Game.exe processes."""
    pids = set()
    for _, pid, _ in find_game_windows():
        pids.add(pid)
    return pids


def list_instances():
    windows = find_game_windows()
    if not windows:
        print("No Diablo II instances running.")
        return
    # Group by PID
    by_pid = {}
    for hwnd, pid, title in windows:
        by_pid.setdefault(pid, []).append((hwnd, title))
    print(f"{'PID':<10} {'HWND':<12} {'Title'}")
    print("-" * 60)
    for pid, wins in sorted(by_pid.items()):
        for hwnd, title in wins:
            print(f"{pid:<10} {hwnd:<12} {title}")


def kill_instances(target_pid=None):
    """Kill game instances. If target_pid is given, only kill that one."""
    windows = find_game_windows()
    killed = set()
    for hwnd, pid, title in windows:
        if target_pid and pid != target_pid:
            continue
        if pid not in killed:
            # Close via window message (graceful)
            user32.PostMessageA(hwnd, 0x0010, 0, 0)  # WM_CLOSE
            # Also click OK on any error dialogs
            if "Exception" in title:
                user32.PostMessageA(hwnd, 0x0111, 1, 0)  # WM_COMMAND(IDOK)
            killed.add(pid)

    if not killed:
        print("No matching instances to kill.")
        return

    time.sleep(1)

    # Force kill any survivors via taskkill
    for pid in killed:
        subprocess.run(["taskkill", "/F", "/PID", str(pid)],
                        capture_output=True)

    time.sleep(1)
    remaining = find_game_pids()
    for pid in killed:
        if pid in remaining:
            print(f"  PID {pid}: still running (may need admin)")
        else:
            print(f"  PID {pid}: killed")


def launch_instance():
    """Kill existing instances then launch one clean instance."""
    existing = find_game_pids()
    if existing:
        print(f"Killing {len(existing)} existing instance(s)...")
        kill_instances()
        time.sleep(2)

    proc = subprocess.Popen([GAME_EXE, "-w"], cwd=GAME_DIR)
    print(f"Launched Game.exe, PID={proc.pid}")

    # Wait for window
    for _ in range(20):
        time.sleep(0.5)
        hwnd = user32.FindWindowA(None, b"Diablo II")
        if hwnd:
            print(f"Window found: HWND={hwnd}")
            return proc.pid, hwnd

    print("Warning: no window found after 10s")
    return proc.pid, None


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "list"

    if cmd == "list":
        list_instances()
    elif cmd == "kill":
        pid = int(sys.argv[2]) if len(sys.argv) > 2 else None
        kill_instances(pid)
    elif cmd == "launch":
        launch_instance()
    else:
        print(__doc__)
