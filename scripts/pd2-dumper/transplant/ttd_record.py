"""WinDbg TTD (Time Travel Debugging) recording wrapper.

Records a game session for offline trace analysis. Requires WinDbg Preview
with TTD support (winget install Microsoft.WinDbg).

Usage:
    python ttd_record.py [--game-dir C:\\Diablo2\\ProjectD2]
                         [--output-dir C:\\tmp\\traces]
                         [--timeout 120]
"""
import sys
sys.stdout.reconfigure(line_buffering=True)

import argparse
import os
import shutil
import subprocess
import time


def find_tttracer():
    """Find TTTracer.exe (TTD recording tool)."""
    candidates = [
        # WinDbg Preview (Store app)
        os.path.expandvars(
            r"%LOCALAPPDATA%\Microsoft\WindowsApps\Microsoft.WinDbg_*\TTD\TTTracer.exe"
        ),
        # Standard install paths
        r"C:\Program Files\Windows Kits\10\Debuggers\x86\TTD\TTTracer.exe",
        r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\TTD\TTTracer.exe",
    ]

    # Also search PATH
    tttracer = shutil.which("TTTracer.exe")
    if tttracer:
        return tttracer

    # Try glob for store app path
    import glob
    for pattern in candidates:
        matches = glob.glob(pattern)
        if matches:
            return matches[0]

    return None


def main():
    parser = argparse.ArgumentParser(description="TTD recording wrapper for D2")
    parser.add_argument("--game-dir", default=r"C:\Diablo2\ProjectD2",
                        help="Game directory")
    parser.add_argument("--output-dir", default=r"C:\tmp\traces",
                        help="Directory for trace output")
    parser.add_argument("--timeout", type=int, default=120,
                        help="Recording timeout in seconds")
    parser.add_argument("--tttracer", default=None,
                        help="Path to TTTracer.exe (auto-detected if not given)")
    args = parser.parse_args()

    game_exe = os.path.join(args.game_dir, "Game.exe")
    if not os.path.exists(game_exe):
        print(f"ERROR: {game_exe} not found")
        sys.exit(1)

    tttracer = args.tttracer or find_tttracer()
    if not tttracer or not os.path.exists(tttracer):
        print("ERROR: TTTracer.exe not found.")
        print("Install WinDbg Preview: winget install Microsoft.WinDbg")
        print("Or specify --tttracer path")
        sys.exit(1)

    os.makedirs(args.output_dir, exist_ok=True)
    trace_name = f"d2_trace_{time.strftime('%Y%m%d_%H%M%S')}"
    trace_dir = os.path.join(args.output_dir, trace_name)
    os.makedirs(trace_dir, exist_ok=True)

    print(f"TTTracer: {tttracer}")
    print(f"Game:     {game_exe}")
    print(f"Output:   {trace_dir}")
    print(f"Timeout:  {args.timeout}s")

    # TTTracer command line
    # -out: output directory
    # -launch: executable to trace
    # Note: TTTracer needs to run elevated for some features
    cmd = [
        tttracer,
        "-out", trace_dir,
        "-launch", game_exe,
        "-w",  # pass -w to game for windowed mode
    ]

    print(f"\nStarting TTD recording...")
    print(f"Command: {' '.join(cmd)}")

    try:
        proc = subprocess.Popen(
            cmd,
            cwd=args.game_dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        # Wait with timeout
        try:
            stdout, stderr = proc.communicate(timeout=args.timeout)
            print(f"\nTTTracer exited (code {proc.returncode})")
            if stdout:
                print(f"stdout: {stdout.decode('utf-8', errors='replace')}")
            if stderr:
                print(f"stderr: {stderr.decode('utf-8', errors='replace')}")
        except subprocess.TimeoutExpired:
            print(f"\nTimeout ({args.timeout}s) — terminating recording...")
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()

    except FileNotFoundError:
        print(f"ERROR: Could not execute {tttracer}")
        sys.exit(1)
    except PermissionError:
        print("ERROR: TTTracer requires elevated permissions. Run as administrator.")
        sys.exit(1)

    # List output files
    trace_files = os.listdir(trace_dir)
    if trace_files:
        print(f"\nTrace files in {trace_dir}:")
        for f in trace_files:
            fpath = os.path.join(trace_dir, f)
            size = os.path.getsize(fpath)
            print(f"  {f}  ({size / 1024 / 1024:.1f} MB)")
        print(f"\nOpen in WinDbg: File → Open Trace → {trace_dir}")
    else:
        print(f"\nNo trace files produced. Check TTTracer output above.")


if __name__ == "__main__":
    main()
