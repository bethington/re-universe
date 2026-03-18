"""Unified test harness for transplant iteration.

One-command workflow: kill old → deploy → launch → navigate → verify → report.

Usage:
    # Full cycle: deploy latest snapshot, launch, navigate to game, verify
    python test_harness.py

    # Deploy specific snapshot and test
    python test_harness.py --snapshot 20260312_223300

    # Just launch and navigate (no deploy)
    python test_harness.py --no-deploy

    # Test with specific character and difficulty
    python test_harness.py --char Vin --difficulty normal

    # Launch under debugger for crash capture
    python test_harness.py --debugger

    # Just monitor game state of already-running instance
    python test_harness.py --monitor

    # Dump all controls on current screen (for debugging navigation)
    python test_harness.py --dump-controls
"""
import sys
sys.stdout.reconfigure(line_buffering=True)

import argparse
import ctypes
import ctypes.wintypes as wt
import json
import os
import subprocess
import struct
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)

from dbg_common import (
    read_process_memory, read_dword, resolve_dll_name,
    D2_OFFSETS, PROCESS_ALL_ACCESS,
    DEBUG_EVENT,
    STARTUPINFO, PROCESS_INFORMATION,
    DEBUG_ONLY_THIS_PROCESS,
    EXCEPTION_ACCESS_VIOLATION, EXCEPTION_BREAKPOINT,
    DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED,
    LOAD_DLL_DEBUG_EVENT, EXCEPTION_DEBUG_EVENT,
    EXIT_PROCESS_DEBUG_EVENT, CREATE_PROCESS_DEBUG_EVENT,
    CONTEXT_FULL,
    enable_debug_privilege, get_thread_context_32,
    open_thread, resolve_module,
    k32,
)
from d2_auto import (
    D2StateReader, D2Input, D2Navigator,
    STATE_IN_GAME, STATE_LOADING, STATE_MENU, STATE_NULL,
    OOG_MAIN_MENU, OOG_CHAR_SELECT, OOG_DIFFICULTY,
    GameState,
)

user32 = ctypes.windll.user32

DEFAULT_GAME_DIR = r"C:\Diablo2\ProjectD2"
DEFAULT_SNAPSHOT_DIR = r"C:\tmp\transplant_snapshots"


def find_game_windows():
    """Return list of (hwnd, pid, title) for Diablo II windows."""
    results = []
    EnumWindowsProc = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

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


def kill_all_games():
    """Kill all running Game.exe instances."""
    windows = find_game_windows()
    if not windows:
        return
    pids = set()
    for hwnd, pid, _ in windows:
        user32.PostMessageA(hwnd, 0x0010, 0, 0)  # WM_CLOSE
        pids.add(pid)
    time.sleep(1.0)
    for pid in pids:
        subprocess.run(["taskkill", "/F", "/PID", str(pid)],
                        capture_output=True)
    time.sleep(1.0)
    remaining = find_game_windows()
    if remaining:
        print(f"  Warning: {len(remaining)} windows still present")
    else:
        print(f"  Killed {len(pids)} game instance(s)")


def deploy_snapshot(snapshot_dir, game_dir):
    """Deploy DLLs from snapshot to game directory."""
    if not os.path.isdir(snapshot_dir):
        print(f"  ERROR: Snapshot not found: {snapshot_dir}")
        return False

    deployed = 0
    for f in os.listdir(snapshot_dir):
        if f.lower().endswith(".dll"):
            src = os.path.join(snapshot_dir, f)
            dst = os.path.join(game_dir, f)
            try:
                # Backup existing
                if os.path.exists(dst):
                    bak = dst + ".bak"
                    if not os.path.exists(bak):
                        import shutil
                        shutil.copy2(dst, bak)
                import shutil
                shutil.copy2(src, dst)
                deployed += 1
            except PermissionError:
                print(f"  SKIP (locked): {f}")
    print(f"  Deployed {deployed} DLLs from {os.path.basename(snapshot_dir)}")
    return deployed > 0


def find_latest_snapshot(snapshot_dir):
    """Find most recent snapshot directory."""
    if not os.path.isdir(snapshot_dir):
        return None
    dirs = sorted([d for d in os.listdir(snapshot_dir)
                   if os.path.isdir(os.path.join(snapshot_dir, d))])
    return os.path.join(snapshot_dir, dirs[-1]) if dirs else None


def get_module_bases(pid):
    """Get loaded module base addresses for a process by PID.

    Uses CreateToolhelp32Snapshot with TH32CS_SNAPMODULE32 to enumerate
    32-bit modules in a WOW64 process.
    """
    TH32CS_SNAPMODULE = 0x8
    TH32CS_SNAPMODULE32 = 0x10

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wt.DWORD),
            ("th32ModuleID", wt.DWORD),
            ("th32ProcessID", wt.DWORD),
            ("GlblcntUsage", wt.DWORD),
            ("ProccntUsage", wt.DWORD),
            ("modBaseAddr", ctypes.c_void_p),
            ("modBaseSize", wt.DWORD),
            ("hModule", ctypes.c_void_p),
            ("szModule", ctypes.c_wchar * 256),
            ("szExePath", ctypes.c_wchar * 260),
        ]

    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    if snap == -1 or snap == 0xFFFFFFFF or snap == ctypes.c_void_p(-1).value:
        return {}

    me = MODULEENTRY32W()
    me.dwSize = ctypes.sizeof(me)

    bases = {}
    if k32.Module32FirstW(snap, ctypes.byref(me)):
        while True:
            name = me.szModule
            base = me.modBaseAddr
            if base and name:
                bases[name] = base
            me.dwSize = ctypes.sizeof(me)
            if not k32.Module32NextW(snap, ctypes.byref(me)):
                break
    k32.CloseHandle(snap)
    return bases


def probe_dll_bases(hProcess, game_dir):
    """Probe known DLL base addresses by reading PE headers from the game dir.

    Works without elevation — uses ReadProcessMemory to check if MZ header
    exists at each DLL's preferred ImageBase address.
    """
    import pefile
    d2_dlls = ['D2Win.dll', 'D2Client.dll', 'D2Common.dll', 'D2Game.dll',
               'D2Gfx.dll', 'D2Multi.dll', 'D2Lang.dll', 'Storm.dll',
               'D2Net.dll', 'D2Sound.dll', 'D2MCPClient.dll', 'D2CMP.dll']

    bases = {}
    for dll in d2_dlls:
        path = os.path.join(game_dir, dll)
        if not os.path.exists(path):
            continue
        try:
            pe = pefile.PE(path, fast_load=True)
            base = pe.OPTIONAL_HEADER.ImageBase
            pe.close()
        except Exception:
            continue

        # Check if MZ header exists at this base in the target process
        header = read_process_memory(hProcess, base, 2)
        if header and header[:2] == b'MZ':
            bases[dll] = base

    return bases


def launch_game(game_dir, args="-w -ns -sndbkg"):
    """Launch Game.exe and return (process_handle, pid, hwnd)."""
    exe = os.path.join(game_dir, "Game.exe")

    # Use CreateProcessW to get full process handle directly
    si = STARTUPINFO()
    si.cb = ctypes.sizeof(si)
    pi = PROCESS_INFORMATION()

    cmd = ctypes.create_unicode_buffer(f'"{exe}" {args}')
    ok = k32.CreateProcessW(
        exe, cmd, None, None, False,
        0,  # No special flags — normal launch
        None, game_dir,
        ctypes.byref(si), ctypes.byref(pi),
    )
    if not ok:
        print(f"  ERROR: CreateProcessW failed: {k32.GetLastError()}")
        return None, 0, None

    pid = pi.dwProcessId
    hProcess = pi.hProcess
    k32.CloseHandle(pi.hThread)
    print(f"  Launched Game.exe, PID={pid}")

    # Wait for window
    hwnd = None
    for _ in range(30):
        time.sleep(0.5)
        hwnd = user32.FindWindowW(None, "Diablo II")
        if hwnd:
            break

    if not hwnd:
        print("  ERROR: No window found after 15s")
        return None, pid, None

    print(f"  Window found: HWND=0x{hwnd:X}")
    return hProcess, pid, hwnd


def launch_game_debugger(game_dir, args="-w -ns -sndbkg"):
    """Launch Game.exe under debugger. Returns (hProcess, pid, dll_map)."""
    exe = os.path.join(game_dir, "Game.exe")
    si = STARTUPINFO()
    si.cb = ctypes.sizeof(si)
    pi = PROCESS_INFORMATION()

    cmd = ctypes.create_unicode_buffer(f'"{exe}" {args}')
    ok = k32.CreateProcessW(
        exe, cmd, None, None, False,
        DEBUG_ONLY_THIS_PROCESS,
        None, game_dir,
        ctypes.byref(si), ctypes.byref(pi),
    )
    if not ok:
        print(f"  ERROR: CreateProcessW failed: {k32.GetLastError()}")
        return None, 0, {}

    pid = pi.dwProcessId
    hProcess = pi.hProcess
    print(f"  Launched under debugger, PID={pid}")
    return hProcess, pid, {}


def run_debug_loop(hProcess, pid, dll_map, state_reader, navigator,
                   char_name=None, difficulty="normal", timeout=120):
    """Run debug event loop with navigation and crash/freeze detection.

    Returns a result dict with outcome and diagnostics.
    """
    de = DEBUG_EVENT()
    start = time.time()
    navigated = False
    loading_start = None
    loading_timeout = 45  # seconds before declaring freeze
    key_dlls_loaded = set()  # track which essential DLLs we've seen
    # Only need D2Win for menu detection — D2Client loads later (after Single Player click)
    REQUIRED_DLLS = {'d2win.dll'}
    last_esc_time = 0
    esc_count = 0

    result = {
        "outcome": "unknown",
        "elapsed": 0,
        "crashes": [],
        "freeze_threads": [],
        "final_state": None,
    }

    while True:
        elapsed = time.time() - start
        result["elapsed"] = elapsed

        if elapsed > timeout:
            result["outcome"] = "timeout"
            print(f"\n  TIMEOUT after {elapsed:.0f}s")
            break

        # Check for loading freeze
        if loading_start and (time.time() - loading_start) > loading_timeout:
            result["outcome"] = "freeze"
            print(f"\n  FREEZE DETECTED: Loading for {time.time()-loading_start:.0f}s")
            # Capture thread states
            result["freeze_threads"] = capture_thread_states(hProcess, pid, dll_map)
            break

        if not k32.WaitForDebugEvent(ctypes.byref(de), 300):
            # No debug event — poll game state only if key DLLs are loaded
            can_read_state = REQUIRED_DLLS.issubset(key_dlls_loaded)

            # Discover HWND if not yet set on navigator's input
            if navigator and not navigator.input.hwnd:
                found_hwnd = user32.FindWindowW(None, "Diablo II")
                if found_hwnd:
                    navigator.input.hwnd = wt.HWND(found_hwnd)
                    print(f"  [{elapsed:.0f}s] Window found: HWND=0x{found_hwnd:X}")

            if can_read_state and state_reader:
                state = state_reader.get_state()

                if state == STATE_MENU and not navigated:
                    # Debug: dump controls on first detection
                    gs_dbg = state_reader.get_full_state()
                    print(f"  [{elapsed:.0f}s] MENU detected: {gs_dbg}")
                    state_reader.dump_controls()
                    print(f"  Starting navigation...")
                    nav_result = navigator.navigate_to_game(
                        char_name=char_name, difficulty=difficulty, timeout=60,
                    )
                    navigated = True
                    if nav_result and nav_result.state == STATE_IN_GAME:
                        result["outcome"] = "in_game"
                        result["final_state"] = str(nav_result)
                        print(f"\n  SUCCESS: In-game after {elapsed:.0f}s")
                        # Stay in game for a bit to check stability
                        stable_start = time.time()
                        while time.time() - stable_start < 10:
                            if not k32.WaitForDebugEvent(ctypes.byref(de), 500):
                                continue
                            code = de.dwDebugEventCode
                            if code == EXCEPTION_DEBUG_EVENT:
                                exc = de.u.Exception
                                if exc.ExceptionRecord.ExceptionCode == EXCEPTION_ACCESS_VIOLATION:
                                    addr = exc.ExceptionRecord.ExceptionAddress or 0
                                    dn, do = resolve_module(addr, dll_map)
                                    print(f"  CRASH during stability check: "
                                          f"AV at 0x{addr:08X} ({dn}+0x{do:X})")
                                    result["outcome"] = "crash_in_game"
                                    result["crashes"].append({
                                        "addr": addr, "module": dn, "offset": do,
                                    })
                                    k32.ContinueDebugEvent(de.dwProcessId, de.dwThreadId,
                                                           DBG_EXCEPTION_NOT_HANDLED)
                                    break
                            elif code == EXIT_PROCESS_DEBUG_EVENT:
                                result["outcome"] = "exit_in_game"
                                break
                            k32.ContinueDebugEvent(de.dwProcessId, de.dwThreadId, DBG_CONTINUE)
                        break

                elif state == STATE_LOADING:
                    if loading_start is None:
                        loading_start = time.time()
                        print(f"  [{elapsed:.0f}s] Loading started...")

                elif state == STATE_IN_GAME:
                    if loading_start:
                        load_time = time.time() - loading_start
                        print(f"  [{elapsed:.0f}s] In-game! Load time: {load_time:.1f}s")
                    result["outcome"] = "in_game"
                    break

            continue

        code = de.dwDebugEventCode

        if code == LOAD_DLL_DEBUG_EVENT:
            info = de.u.LoadDll
            base = info.lpBaseOfDll
            if base:
                name = resolve_dll_name(hProcess, info) or ""
                dll_map[base] = name
                # Update state reader with new DLL base
                if state_reader and name:
                    state_reader._bases[name.lower()] = base
                name_lower = name.lower()
                if any(d in name_lower for d in
                       ['d2client', 'd2common', 'd2game', 'd2win', 'd2gfx',
                        'd2multi', 'd2lang', 'storm']):
                    key_dlls_loaded.add(name_lower)
                    if REQUIRED_DLLS.issubset(key_dlls_loaded):
                        print(f"  All required DLLs loaded ({len(key_dlls_loaded)} D2 DLLs)")
                        # Also update navigator's input with window handle
                        if navigator and not navigator.input.hwnd:
                            hwnd_val = state_reader.get_window_handle()
                            if hwnd_val:
                                navigator.input.hwnd = wt.HWND(hwnd_val)
                                print(f"  HWND: 0x{hwnd_val:X}")

        elif code == CREATE_PROCESS_DEBUG_EVENT:
            # Read lpBaseOfImage from raw padding — it's the 3rd pointer-sized
            # field in CREATE_PROCESS_DEBUG_INFO (after hFile, hProcess, hThread)
            # On 64-bit: offset = 3 * 8 = 24
            import struct as _struct
            ptr_size = ctypes.sizeof(ctypes.c_void_p)
            base_off = 3 * ptr_size  # skip hFile, hProcess, hThread
            raw = bytes(de.u.padding)
            if len(raw) >= base_off + ptr_size:
                if ptr_size == 8:
                    base = _struct.unpack_from('<Q', raw, base_off)[0]
                else:
                    base = _struct.unpack_from('<I', raw, base_off)[0]
                if base:
                    dll_map[base] = "Game.exe"

        elif code == EXCEPTION_DEBUG_EVENT:
            exc = de.u.Exception
            rec = exc.ExceptionRecord
            exc_code = rec.ExceptionCode
            exc_addr = rec.ExceptionAddress or 0
            first_chance = (exc.dwFirstChance != 0)

            if exc_code == EXCEPTION_ACCESS_VIOLATION:
                dn, do = resolve_module(exc_addr, dll_map)
                chance = "1st" if first_chance else "2nd"
                print(f"\n  *** AV at 0x{exc_addr:08X} ({dn}+0x{do:X}) [{chance}]")

                if not first_chance:
                    result["outcome"] = "crash"
                    result["crashes"].append({
                        "addr": exc_addr, "module": dn, "offset": do,
                    })
                    # Get thread context
                    th = open_thread(de.dwThreadId)
                    if th:
                        ctx = get_thread_context_32(th)
                        if ctx:
                            print(f"    EIP=0x{ctx.Eip:08X} EAX=0x{ctx.Eax:08X} "
                                  f"ECX=0x{ctx.Ecx:08X} ESP=0x{ctx.Esp:08X}")
                        k32.CloseHandle(th)
                    k32.ContinueDebugEvent(de.dwProcessId, de.dwThreadId,
                                           DBG_EXCEPTION_NOT_HANDLED)
                    time.sleep(0.3)
                    break

            elif exc_code == EXCEPTION_BREAKPOINT:
                pass  # Normal initial breakpoint

        elif code == EXIT_PROCESS_DEBUG_EVENT:
            exit_code = de.u.ExitProcess.dwExitCode
            print(f"\n  Process exited: code {exit_code}")
            result["outcome"] = "exit"
            break

        # Continue
        if code == EXCEPTION_DEBUG_EVENT:
            k32.ContinueDebugEvent(de.dwProcessId, de.dwThreadId,
                                   DBG_EXCEPTION_NOT_HANDLED)
        else:
            k32.ContinueDebugEvent(de.dwProcessId, de.dwThreadId, DBG_CONTINUE)

    return result


def run_late_attach_debug_loop(hProcess, pid, dll_map, state_reader,
                               timeout=120, loading_timeout=45):
    """Debug loop for late-attach mode: monitors for crash or freeze.

    Unlike run_debug_loop(), this doesn't do navigation — the game is already
    in loading state when we attach. We just watch for:
    1. Access violation (crash)
    2. Loading taking too long (freeze) → capture thread states
    3. Successful transition to IN_GAME

    Returns a result dict.
    """
    de = DEBUG_EVENT()
    start = time.time()
    loading_start = time.time()  # We attached because we saw LOADING
    state_check_interval = 2.0  # Check game state every N seconds
    last_state_check = 0

    result = {
        "outcome": "unknown",
        "elapsed": 0,
        "crashes": [],
        "freeze_threads": [],
        "final_state": None,
    }

    while True:
        elapsed = time.time() - start
        result["elapsed"] = elapsed

        if elapsed > timeout:
            result["outcome"] = "timeout"
            print(f"\n  TIMEOUT after {elapsed:.0f}s")
            result["freeze_threads"] = capture_thread_states(hProcess, pid, dll_map)
            break

        # Check for loading freeze
        load_elapsed = time.time() - loading_start
        if load_elapsed > loading_timeout:
            result["outcome"] = "freeze"
            print(f"\n  FREEZE DETECTED: Loading for {load_elapsed:.0f}s")
            result["freeze_threads"] = capture_thread_states(hProcess, pid, dll_map)
            break

        if not k32.WaitForDebugEvent(ctypes.byref(de), 500):
            # No debug event — check game state periodically
            now = time.time()
            if now - last_state_check > state_check_interval:
                last_state_check = now
                state = state_reader.get_state()
                if state == STATE_IN_GAME:
                    result["outcome"] = "in_game"
                    print(f"\n  SUCCESS: In-game after {elapsed:.0f}s! "
                          f"(load time: {load_elapsed:.1f}s)")
                    # Monitor stability for a few seconds
                    stable_end = time.time() + 10
                    while time.time() < stable_end:
                        if not k32.WaitForDebugEvent(ctypes.byref(de), 500):
                            continue
                        code = de.dwDebugEventCode
                        if code == EXCEPTION_DEBUG_EVENT:
                            exc = de.u.Exception
                            if exc.ExceptionRecord.ExceptionCode == EXCEPTION_ACCESS_VIOLATION:
                                addr = exc.ExceptionRecord.ExceptionAddress or 0
                                dn, do = resolve_module(addr, dll_map)
                                print(f"  CRASH during stability: AV at 0x{addr:08X} "
                                      f"({dn}+0x{do:X})")
                                result["outcome"] = "crash_in_game"
                                result["crashes"].append({
                                    "addr": addr, "module": dn, "offset": do,
                                })
                                break
                        elif code == EXIT_PROCESS_DEBUG_EVENT:
                            result["outcome"] = "exit_in_game"
                            break
                        k32.ContinueDebugEvent(de.dwProcessId, de.dwThreadId, DBG_CONTINUE)
                    break
                elif state == STATE_MENU:
                    # Went back to menu — game failed to load
                    result["outcome"] = "back_to_menu"
                    gs = state_reader.get_full_state()
                    result["final_state"] = str(gs)
                    print(f"\n  Back to MENU: {gs}")
                    break
            continue

        code = de.dwDebugEventCode

        if code == LOAD_DLL_DEBUG_EVENT:
            info = de.u.LoadDll
            base = info.lpBaseOfDll
            if base:
                name = resolve_dll_name(hProcess, info) or ""
                dll_map[base] = name
                if state_reader and name:
                    state_reader._bases[name.lower()] = base

        elif code == EXCEPTION_DEBUG_EVENT:
            exc = de.u.Exception
            rec = exc.ExceptionRecord
            exc_code = rec.ExceptionCode
            exc_addr = rec.ExceptionAddress or 0
            first_chance = (exc.dwFirstChance != 0)

            if exc_code == EXCEPTION_ACCESS_VIOLATION:
                dn, do = resolve_module(exc_addr, dll_map)
                chance = "1st" if first_chance else "2nd"
                print(f"\n  *** AV at 0x{exc_addr:08X} ({dn}+0x{do:X}) [{chance}]")

                if not first_chance:
                    result["outcome"] = "crash"
                    result["crashes"].append({
                        "addr": exc_addr, "module": dn, "offset": do,
                    })
                    th = open_thread(de.dwThreadId)
                    if th:
                        ctx = get_thread_context_32(th)
                        if ctx:
                            print(f"    EIP=0x{ctx.Eip:08X} EAX=0x{ctx.Eax:08X} "
                                  f"ECX=0x{ctx.Ecx:08X} EDX=0x{ctx.Edx:08X} "
                                  f"ESP=0x{ctx.Esp:08X} EBP=0x{ctx.Ebp:08X}")
                            # Read stack for context
                            stack = read_process_memory(hProcess, ctx.Esp, 64)
                            if stack:
                                print(f"    Stack: {stack.hex()}")
                        k32.CloseHandle(th)
                    # Also capture all thread states on crash
                    result["freeze_threads"] = capture_thread_states(hProcess, pid, dll_map)
                    k32.ContinueDebugEvent(de.dwProcessId, de.dwThreadId,
                                           DBG_EXCEPTION_NOT_HANDLED)
                    break

            elif exc_code == EXCEPTION_BREAKPOINT:
                pass  # Ignore initial breakpoint from attach

        elif code == EXIT_PROCESS_DEBUG_EVENT:
            exit_code = de.u.ExitProcess.dwExitCode
            print(f"\n  Process exited: code {exit_code}")
            result["outcome"] = "exit"
            break

        # Continue all events
        if code == EXCEPTION_DEBUG_EVENT:
            k32.ContinueDebugEvent(de.dwProcessId, de.dwThreadId,
                                   DBG_EXCEPTION_NOT_HANDLED)
        else:
            k32.ContinueDebugEvent(de.dwProcessId, de.dwThreadId, DBG_CONTINUE)

    return result


def _walk_stack_frames(hProcess, esp, ebp, dll_map, max_frames=20):
    """Walk stack frames by reading return addresses from EBP chain + ESP scan.

    Returns list of (address, module, offset, source) tuples. Source is
    'ebp' for reliable EBP chain frames or 'esp' for ESP scan candidates.
    """
    results = []
    seen = set()

    # EBP chain walk (reliable — these are actual return addresses)
    cur_ebp = ebp
    visited = set()
    for _ in range(max_frames):
        if cur_ebp == 0 or cur_ebp in visited or cur_ebp < 0x10000:
            break
        visited.add(cur_ebp)
        frame_data = read_process_memory(hProcess, cur_ebp, 8)
        if not frame_data or len(frame_data) < 8:
            break
        saved_ebp = int.from_bytes(frame_data[0:4], 'little')
        ret_addr = int.from_bytes(frame_data[4:8], 'little')
        if 0x10000 < ret_addr < 0x7FFF0000 and ret_addr not in seen:
            seen.add(ret_addr)
            mod, off = resolve_module(ret_addr, dll_map)
            # Verify it's in a code section by reading a byte at the address
            results.append((ret_addr, mod, off, 'ebp'))
        cur_ebp = saved_ebp

    # ESP linear scan — read 2KB of stack, filter to code addresses
    stack_data = read_process_memory(hProcess, esp, 2048)
    if stack_data:
        for i in range(0, len(stack_data) - 3, 4):
            val = int.from_bytes(stack_data[i:i+4], 'little')
            if 0x10000 < val < 0x7FFF0000 and val not in seen:
                seen.add(val)
                mod, off = resolve_module(val, dll_map)
                if mod != "unknown":
                    # Verify this looks like code: read byte before the address
                    # (should be a CALL instruction: E8 or FF 15 pattern)
                    pre = read_process_memory(hProcess, val - 5, 5)
                    if pre and (pre[0] == 0xE8 or  # CALL rel32
                                (pre[3] == 0xFF and pre[4] in (0x15, 0xD0, 0xD1, 0xD2, 0xD6, 0xD7))):
                        results.append((val, mod, off, 'esp'))

    return results


def capture_thread_states(hProcess, pid, dll_map):
    """Enumerate threads and capture WOW64 context for frozen process analysis."""
    TH32CS_SNAPTHREAD = 0x4

    class THREADENTRY32(ctypes.Structure):
        _fields_ = [
            ("dwSize", wt.DWORD), ("cntUsage", wt.DWORD),
            ("th32ThreadID", wt.DWORD), ("th32OwnerProcessID", wt.DWORD),
            ("tpBasePri", ctypes.c_long), ("tpDeltaPri", ctypes.c_long),
            ("dwFlags", wt.DWORD),
        ]

    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    te = THREADENTRY32()
    te.dwSize = ctypes.sizeof(te)

    threads = []
    if k32.Thread32First(snap, ctypes.byref(te)):
        while True:
            if te.th32OwnerProcessID == pid:
                threads.append(te.th32ThreadID)
            te.dwSize = ctypes.sizeof(te)
            if not k32.Thread32Next(snap, ctypes.byref(te)):
                break
    k32.CloseHandle(snap)

    results = []
    for tid in threads:
        th = open_thread(tid, 0x1FFFFF)
        if not th:
            results.append({"tid": tid, "error": "cannot open"})
            continue

        k32.SuspendThread(th)
        ctx = get_thread_context_32(th)
        k32.ResumeThread(th)
        k32.CloseHandle(th)

        if ctx and ctx.Eip != 0:
            dn, do = resolve_module(ctx.Eip, dll_map)
            entry = {
                "tid": tid,
                "eip": ctx.Eip,
                "module": dn,
                "offset": do,
                "eax": ctx.Eax,
                "ecx": ctx.Ecx,
                "edx": ctx.Edx,
                "ebx": ctx.Ebx,
                "esp": ctx.Esp,
                "ebp": ctx.Ebp,
                "esi": ctx.Esi,
                "edi": ctx.Edi,
            }
            # Read code bytes at EIP
            code_buf = read_process_memory(hProcess, ctx.Eip, 16)
            if code_buf:
                entry["code"] = code_buf.hex()
            # Walk stack for D2 return addresses
            frames = _walk_stack_frames(hProcess, ctx.Esp, ctx.Ebp, dll_map)
            if frames:
                entry["d2_stack"] = frames
            results.append(entry)
            if dn == "unknown":
                print(f"  Thread {tid}: EIP=0x{ctx.Eip:08X} (system)")
            else:
                print(f"  Thread {tid}: EIP=0x{ctx.Eip:08X} ({dn}+0x{do:X})")
            if frames:
                for frame in frames[:8]:
                    addr, mod, off = frame[0], frame[1], frame[2]
                    src = frame[3] if len(frame) > 3 else '?'
                    print(f"    -> [{src}] 0x{addr:08X} ({mod}+0x{off:X})")
        else:
            results.append({"tid": tid, "eip": 0, "note": "kernel/64-bit"})

    return results


def cmd_test(args):
    """Main test flow: kill → deploy → launch → navigate → verify."""
    game_dir = args.game_dir

    # Step 1: Kill existing instances
    print("\n[1/5] Killing existing game instances...")
    kill_all_games()

    # Step 2: Deploy snapshot
    if not args.no_deploy:
        print("\n[2/5] Deploying transplanted DLLs...")
        if args.snapshot:
            snap_dir = args.snapshot
            if not os.path.isdir(snap_dir):
                snap_dir = os.path.join(args.snapshot_dir, args.snapshot)
        else:
            snap_dir = find_latest_snapshot(args.snapshot_dir)
        if snap_dir:
            deploy_snapshot(snap_dir, game_dir)
        else:
            print("  No snapshot found — using current DLLs in game dir")
    else:
        print("\n[2/5] Skipping deploy (--no-deploy)")

    # Step 3: Launch
    mode = "late-attach" if args.late_attach else ("debugger" if args.debugger else "normal")
    print(f"\n[3/5] Launching Game.exe ({mode})...")

    if args.late_attach:
        # Two-phase approach: launch normally → navigate → attach debugger
        hProcess, pid, hwnd = launch_game(game_dir)
        if not hProcess:
            return

        # Wait for D2 DLLs to load (needed for state detection)
        print("  Waiting for D2 DLLs to load...")
        d2_bases = {}
        for attempt in range(30):
            time.sleep(1.0)
            # Try module enumeration first (needs elevation)
            bases = get_module_bases(pid)
            if bases:
                for name, base in bases.items():
                    nl = name.lower()
                    if any(d in nl for d in ['d2client', 'd2common', 'd2game', 'd2win',
                                              'd2gfx', 'd2multi', 'd2lang', 'storm']):
                        d2_bases[name] = base
                if d2_bases:
                    break

            # Fallback: probe known PE ImageBase addresses
            probed = probe_dll_bases(hProcess, game_dir)
            if probed:
                d2_bases = probed
                if any('d2win' in n.lower() for n in d2_bases):
                    break

        if d2_bases:
            for name, base in sorted(d2_bases.items()):
                print(f"    {name}: 0x{base:08X}")
        else:
            print("  WARNING: No D2 DLLs found — state detection will not work")

        state_reader = D2StateReader(hProcess, d2_bases)
        inp = D2Input(hwnd=hwnd, use_sendinput=False)  # PostMessage works for normal launch
        nav = D2Navigator(state_reader, inp)

        print(f"\n[4/5] Navigating to game (late-attach)...")

        # Navigate through menus to char select → click OK → wait for loading
        deadline = time.time() + args.timeout
        start_time = time.time()
        entered_loading = False
        last_probe_time = 0
        null_with_dlls_start = None  # Track NULL state after D2Client loads

        while time.time() < deadline:
            elapsed = time.time() - start_time

            # Re-probe DLL bases periodically (D2Client loads after Single Player click)
            if time.time() - last_probe_time > 3.0:
                last_probe_time = time.time()
                new_bases = probe_dll_bases(hProcess, game_dir)
                if new_bases:
                    for name, base in new_bases.items():
                        if name not in d2_bases:
                            d2_bases[name] = base
                            state_reader._bases[name.lower()] = base
                            print(f"  [{elapsed:.0f}s] New DLL: {name} @ 0x{base:08X}")

            # Check for crash dialog windows
            crash_hwnd = user32.FindWindowW(None, "Game.exe - Application Error")
            if not crash_hwnd:
                crash_hwnd = user32.FindWindowW(None, "Microsoft Visual C++ Runtime Library")
            if not crash_hwnd:
                crash_hwnd = user32.FindWindowW(None, "Game")
            # Check for unhandled exception dialog (WerFault)
            if not crash_hwnd:
                crash_hwnd = user32.FindWindowW(None, "Diablo II")
                # Make sure it's not the game window itself
                if crash_hwnd and crash_hwnd == (hwnd.value if hasattr(hwnd, 'value') else hwnd):
                    crash_hwnd = None
            # Check for generic error dialogs
            werfault_hwnd = user32.FindWindowW(None, "Game.exe")
            if werfault_hwnd and werfault_hwnd != (hwnd.value if hasattr(hwnd, 'value') else hwnd):
                # Found a secondary window — likely crash dialog
                buf = ctypes.create_string_buffer(512)
                user32.GetWindowTextA(werfault_hwnd, buf, 512)
                title = buf.value.decode('ascii', errors='replace')
                if 'error' in title.lower() or 'exception' in title.lower() or 'fault' in title.lower():
                    crash_hwnd = werfault_hwnd

            if crash_hwnd:
                print(f"\n  [{elapsed:.0f}s] CRASH DIALOG DETECTED!")
                # Try to attach debugger to capture state
                print("  Attaching debugger for crash analysis...")
                enable_debug_privilege()
                ok = k32.DebugActiveProcess(pid)
                if ok:
                    hProcess_dbg = k32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
                    dll_map = {base: name for name, base in d2_bases.items()}
                    threads = capture_thread_states(hProcess_dbg or hProcess, pid, dll_map)
                    print(f"  {len(threads)} threads captured:")
                    for t in threads:
                        if "eip" in t and t["eip"]:
                            print(f"    TID {t['tid']}: EIP=0x{t['eip']:08X} "
                                  f"({t.get('module','?')}+0x{t.get('offset',0):X})")
                    k32.DebugActiveProcessStop(pid)
                    if hProcess_dbg:
                        k32.CloseHandle(hProcess_dbg)

                k32.CloseHandle(hProcess)
                if not args.keep_running:
                    # Close crash dialog and kill game
                    user32.PostMessageW(crash_hwnd, 0x0010, 0, 0)  # WM_CLOSE
                    time.sleep(1)
                    kill_all_games()
                return

            gs = state_reader.get_full_state()

            # Treat extended NULL state (after D2Client loaded) as loading/freeze
            # D2 goes NULL between clicking OK and LOADING (PlayerUnit not yet set)
            d2client_loaded = 'd2client.dll' in state_reader._bases
            if gs.state == "NULL" and d2client_loaded and not entered_loading:
                if null_with_dlls_start is None:
                    null_with_dlls_start = time.time()
                    print(f"  [{elapsed:.0f}s] NULL state after D2Client loaded — "
                          f"watching for freeze...")
                elif time.time() - null_with_dlls_start > 30:
                    # Been in NULL for 30s with D2Client loaded — likely frozen
                    print(f"  [{elapsed:.0f}s] FREEZE: NULL state for "
                          f"{time.time()-null_with_dlls_start:.0f}s")
                    # Dump key D2Client globals
                    d2c = state_reader._bases.get('d2client.dll', 0)
                    d2g = state_reader._bases.get('d2game.dll', 0)
                    if d2c:
                        _offs = {
                            "PlayerUnit": 0x11BBFC,
                            "GameType": 0x11C394,
                            "Difficulty": 0x11C390,
                            "MapId": 0x11C3BC,
                            "ScreenSizeX": 0xDBC48,
                            "ScreenSizeY": 0xDBC4C,
                            "0x11BBDC": 0x11BBDC,
                            "0x11BBE4": 0x11BBE4,
                        }
                        print(f"  D2Client globals (base=0x{d2c:08X}):")
                        for k, v in _offs.items():
                            _d = read_process_memory(hProcess, d2c + v, 4)
                            _val = struct.unpack('<I', _d)[0] if _d else None
                            print(f"    {k:16} = 0x{_val:08X}" if _val is not None
                                  else f"    {k:16} = UNREADABLE")
                    if d2g:
                        print(f"  D2Game globals (base=0x{d2g:08X}):")
                        for g_off in [0xFF000, 0xFF004, 0xFF008, 0xFF00C]:
                            _d = read_process_memory(hProcess, d2g + g_off, 4)
                            _val = struct.unpack('<I', _d)[0] if _d else None
                            print(f"    .data+0x{g_off-0xFF000:X} = 0x{_val:08X}"
                                  if _val is not None
                                  else f"    .data+0x{g_off-0xFF000:X} = UNREADABLE")
                    # Fall through to LOADING handler to trigger attach
                    gs.state = STATE_LOADING
            elif gs.state != "NULL":
                null_with_dlls_start = None

            if gs.state == STATE_LOADING:
                if not entered_loading:
                    entered_loading = True
                    print(f"  [{elapsed:.0f}s] FREEZE/LOADING detected — "
                          f"capturing thread states (no debugger)...")

                    # Build dll_map from discovered bases + PE sizes
                    dll_map = {}
                    for name, base in d2_bases.items():
                        dll_map[base] = name
                    # Also add DLLs by scanning PE sizes on disk
                    import os as _os
                    for fname in _os.listdir(args.game_dir):
                        if not fname.lower().endswith('.dll'):
                            continue
                        fpath = _os.path.join(args.game_dir, fname)
                        try:
                            with open(fpath, 'rb') as f:
                                hdr = f.read(1024)
                            _pe = struct.unpack_from('<I', hdr, 0x3C)[0]
                            _ib = struct.unpack_from('<I', hdr, _pe + 52)[0]
                            _si = struct.unpack_from('<I', hdr, _pe + 80)[0]
                            # Check if this base is loaded (MZ probe)
                            mz = read_process_memory(hProcess, _ib, 2)
                            if mz == b'MZ' and _ib not in dll_map:
                                dll_map[_ib] = fname
                        except Exception:
                            pass

                    # Capture thread states directly (no debugger needed)
                    threads = capture_thread_states(hProcess, pid, dll_map)

                    print(f"\n[5/5] Freeze diagnosis:")
                    if threads:
                        print(f"  {len(threads)} threads captured:")
                        for t in threads:
                            if "eip" in t and t["eip"]:
                                mod_str = t.get('module', '?')
                                if mod_str == 'unknown':
                                    mod_str = 'system'
                                print(f"\n    TID {t['tid']}: EIP=0x{t['eip']:08X} ({mod_str})")
                                print(f"      EAX=0x{t.get('eax',0):08X} ECX=0x{t.get('ecx',0):08X} "
                                      f"EDX=0x{t.get('edx',0):08X} EBX=0x{t.get('ebx',0):08X}")
                                print(f"      ESP=0x{t.get('esp',0):08X} EBP=0x{t.get('ebp',0):08X} "
                                      f"ESI=0x{t.get('esi',0):08X} EDI=0x{t.get('edi',0):08X}")
                                if t.get("d2_stack"):
                                    print(f"      D2 stack ({len(t['d2_stack'])} frames):")
                                    for frame in t["d2_stack"]:
                                        addr, mod, off = frame[0], frame[1], frame[2]
                                        src = frame[3] if len(frame) > 3 else '?'
                                        print(f"        [{src:3}] 0x{addr:08X} {mod}+0x{off:X}")
                                else:
                                    print(f"      (no D2 DLLs on stack)")
                            elif "error" in t:
                                print(f"    TID {t['tid']}: {t['error']}")
                            else:
                                print(f"    TID {t['tid']}: kernel/64-bit")

                        # Summary: check for transplanted DLL presence
                        transplanted = {'d2client.dll', 'd2common.dll', 'd2game.dll'}
                        has_transplant = False
                        for t in threads:
                            for frame in t.get("d2_stack", []):
                                if frame[1].lower() in transplanted:
                                    has_transplant = True
                        if not has_transplant:
                            print(f"\n  WARNING: No transplanted DLLs "
                                  f"(D2Client/D2Common/D2Game) on any thread stack!")
                            print(f"  This suggests the loading code never ran or exited.")
                    else:
                        print("  No threads captured!")

                    # Cleanup
                    k32.TerminateProcess(hProcess, 1)
                    k32.CloseHandle(hProcess)

                    if not args.keep_running:
                        print("\nCleaning up...")
                        kill_all_games()
                    return

            elif gs.state == STATE_IN_GAME:
                print(f"  [{elapsed:.0f}s] Already IN_GAME (area={gs.area_id})")
                print("  No freeze detected — game loaded normally!")
                k32.CloseHandle(hProcess)
                if not args.keep_running:
                    print("\nCleaning up...")
                    kill_all_games()
                return

            elif gs.state == STATE_MENU:
                print(f"  [{elapsed:.0f}s] Menu detected: {gs.oog_screen}")
                # Navigate through menus
                remaining = max(30, int(deadline - time.time()))
                nav_result = nav.navigate_to_game(
                    char_name=args.char, difficulty=args.difficulty, timeout=remaining,
                )
                if nav_result and nav_result.state == STATE_IN_GAME:
                    print(f"\n[5/5] IN-GAME SUCCESS! Area={nav_result.area_id}")
                    print("  No freeze — game loaded successfully")
                    k32.CloseHandle(hProcess)
                    if not args.keep_running:
                        print("\nCleaning up...")
                        kill_all_games()
                    return
                if nav_result and nav_result.state == STATE_LOADING:
                    print(f"  [{elapsed:.0f}s] Navigation reached LOADING — "
                          f"will attach debugger on next poll...")
                    # Don't set nav_started back — the outer loop will catch LOADING
                else:
                    print(f"  Navigation ended (state={nav_result}), continuing to poll...")

            time.sleep(0.5)

        print(f"\n  TIMEOUT after {args.timeout}s")
        # Capture thread states before cleanup
        print("  Capturing thread states...")
        enable_debug_privilege()
        ok = k32.DebugActiveProcess(pid)
        if ok:
            # Drain the initial breakpoint event
            de = DEBUG_EVENT()
            k32.WaitForDebugEvent(ctypes.byref(de), 3000)
            k32.ContinueDebugEvent(de.dwProcessId, de.dwThreadId, DBG_CONTINUE)

            hProcess2 = k32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
            dll_map = {base: name for name, base in d2_bases.items()}
            threads = capture_thread_states(hProcess2, pid, dll_map)
            print(f"  {len(threads)} threads captured:")
            for t in threads:
                if "eip" in t and t["eip"]:
                    print(f"    TID {t['tid']}: EIP=0x{t['eip']:08X} "
                          f"({t.get('module','?')}+0x{t.get('offset',0):X})")
            k32.DebugActiveProcessStop(pid)
            if hProcess2:
                k32.CloseHandle(hProcess2)

        k32.CloseHandle(hProcess)
        if not args.keep_running:
            print("\nCleaning up...")
            kill_all_games()
        return

    elif args.debugger:
        hProcess, pid, dll_map = launch_game_debugger(game_dir)
        if not hProcess:
            return

        # Build state reader with bases from debug events
        state_reader = D2StateReader(hProcess, {})
        # Use SendInput (via input_helper.py) — PostMessage doesn't work under debugger
        inp = D2Input(hProcess=hProcess, dll_bases={}, use_sendinput=True)
        nav = D2Navigator(state_reader, inp)

        print(f"\n[4/5] Running debug loop with navigation...")
        result = run_debug_loop(
            hProcess, pid, dll_map, state_reader, nav,
            char_name=args.char, difficulty=args.difficulty,
            timeout=args.timeout,
        )

        print(f"\n[5/5] Result: {result['outcome']} ({result['elapsed']:.0f}s)")
        if result["crashes"]:
            for c in result["crashes"]:
                print(f"  CRASH: {c['module']}+0x{c['offset']:X}")
        if result["freeze_threads"]:
            print(f"  Frozen threads: {len(result['freeze_threads'])}")

        # Cleanup
        k32.TerminateProcess(hProcess, 1)
        k32.CloseHandle(hProcess)

    else:
        hProcess, pid, hwnd = launch_game(game_dir)
        if not hProcess:
            return

        # Wait for DLLs to load
        time.sleep(3)

        # Get module bases
        bases = get_module_bases(pid)
        if not bases:
            print("  WARNING: Could not enumerate modules")

        d2_bases = {}
        for name, base in bases.items():
            if any(d in name.lower() for d in
                   ['d2client', 'd2common', 'd2game', 'd2win', 'd2gfx',
                    'd2multi', 'd2lang', 'storm']):
                d2_bases[name] = base
                print(f"  {name}: 0x{base:08X}")

        state_reader = D2StateReader(hProcess, d2_bases)
        inp = D2Input(hwnd=hwnd)
        nav = D2Navigator(state_reader, inp)

        print(f"\n[4/5] Navigating to game...")
        gs = nav.navigate_to_game(
            char_name=args.char,
            difficulty=args.difficulty,
            timeout=60,
        )

        if gs and gs.state == STATE_IN_GAME:
            print(f"\n[5/5] IN-GAME SUCCESS! Area={gs.area_id}")
            # Monitor stability
            print("  Monitoring stability for 15s...")
            stable = True
            for i in range(30):
                time.sleep(0.5)
                state = state_reader.get_state()
                if state != STATE_IN_GAME:
                    print(f"  UNSTABLE: State changed to {state} at {i*0.5:.0f}s")
                    stable = False
                    break
            if stable:
                print("  STABLE: Game running normally for 15s")
        else:
            final = state_reader.get_full_state()
            print(f"\n[5/5] FAILED to enter game. Final state: {final}")

            if final.state == STATE_LOADING:
                print("  FREEZE: Game stuck in loading state")
                print("  Re-run with --debugger for thread-level diagnosis")

        k32.CloseHandle(hProcess)

    # Final cleanup
    if not args.keep_running:
        print("\nCleaning up...")
        kill_all_games()


def cmd_monitor(args):
    """Monitor game state of an already-running instance."""
    windows = find_game_windows()
    if not windows:
        print("No Diablo II instances running.")
        return

    hwnd, pid, title = windows[0]
    print(f"Monitoring PID={pid}, HWND=0x{hwnd:X}")

    hProcess = k32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hProcess:
        print(f"ERROR: Cannot open process {pid}")
        return

    bases = get_module_bases(pid)
    state_reader = D2StateReader(hProcess, bases)

    try:
        while True:
            gs = state_reader.get_full_state()
            ts = time.strftime("%H:%M:%S")
            print(f"  [{ts}] {gs}")
            time.sleep(1.0)
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        k32.CloseHandle(hProcess)


def cmd_dump_controls(args):
    """Dump all controls on the current screen."""
    windows = find_game_windows()
    if not windows:
        print("No Diablo II instances running.")
        return

    hwnd, pid, title = windows[0]
    hProcess = k32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not hProcess:
        print(f"ERROR: Cannot open process {pid}")
        return

    bases = get_module_bases(pid)
    state_reader = D2StateReader(hProcess, bases)

    gs = state_reader.get_full_state()
    print(f"State: {gs}")
    print(f"\nControls:")
    state_reader.dump_controls()

    k32.CloseHandle(hProcess)


def main():
    parser = argparse.ArgumentParser(
        description="Unified test harness for transplant iteration",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python test_harness.py                         # Full test cycle
  python test_harness.py --debugger              # With crash capture
  python test_harness.py --char Vin --no-deploy  # Test existing DLLs
  python test_harness.py --monitor               # Watch running game
  python test_harness.py --dump-controls         # Debug screen detection
""",
    )

    parser.add_argument("--game-dir", default=DEFAULT_GAME_DIR,
                        help="Game directory")
    parser.add_argument("--snapshot-dir", default=DEFAULT_SNAPSHOT_DIR,
                        help="Snapshot storage root")
    parser.add_argument("--snapshot", default=None,
                        help="Specific snapshot to deploy")
    parser.add_argument("--no-deploy", action="store_true",
                        help="Skip DLL deployment")
    parser.add_argument("--char", default=None,
                        help="Character name to select")
    parser.add_argument("--difficulty", default="normal",
                        choices=["normal", "nightmare", "hell"])
    parser.add_argument("--debugger", action="store_true",
                        help="Launch under debugger for crash/freeze capture")
    parser.add_argument("--late-attach", action="store_true",
                        help="Launch normally, navigate, attach debugger at loading")
    parser.add_argument("--timeout", type=int, default=120,
                        help="Overall timeout in seconds (debugger mode)")
    parser.add_argument("--keep-running", action="store_true",
                        help="Don't kill game after test")
    parser.add_argument("--monitor", action="store_true",
                        help="Monitor state of running game instance")
    parser.add_argument("--dump-controls", action="store_true",
                        help="Dump UI controls on current screen")

    args = parser.parse_args()

    if args.monitor:
        cmd_monitor(args)
    elif args.dump_controls:
        cmd_dump_controls(args)
    else:
        cmd_test(args)


if __name__ == "__main__":
    main()
