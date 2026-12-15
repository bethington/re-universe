"""
crash_catcher.py - Simple debugger to catch the crash address when Game.exe -3dfx crashes.
Uses Windows Debug API via ctypes to attach as a debugger and capture exception events.
"""

import ctypes
import ctypes.wintypes as wt
import subprocess
import struct
import sys
import os

# Windows constants
DEBUG_PROCESS = 0x00000001
DEBUG_ONLY_THIS_PROCESS = 0x00000002
EXCEPTION_DEBUG_EVENT = 1
CREATE_THREAD_DEBUG_EVENT = 2
CREATE_PROCESS_DEBUG_EVENT = 3
EXIT_THREAD_DEBUG_EVENT = 4
EXIT_PROCESS_DEBUG_EVENT = 5
LOAD_DLL_DEBUG_EVENT = 6
UNLOAD_DLL_DEBUG_EVENT = 7
OUTPUT_DEBUG_STRING_EVENT = 8
RIP_EVENT = 9

DBG_CONTINUE = 0x00010002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001

EXCEPTION_ACCESS_VIOLATION = 0xC0000005
EXCEPTION_BREAKPOINT = 0x80000003
EXCEPTION_SINGLE_STEP = 0x80000004
EXCEPTION_INT_DIVIDE_BY_ZERO = 0xC0000094
EXCEPTION_STACK_OVERFLOW = 0xC00000FD

INFINITE = 0xFFFFFFFF
CONTEXT_i386 = 0x00010000
CONTEXT_FULL = CONTEXT_i386 | 0x07  # CONTROL | INTEGER | SEGMENTS
THREAD_GET_CONTEXT = 0x0008
THREAD_QUERY_INFORMATION = 0x0040


# WOW64 context for 32-bit process on 64-bit OS
class WOW64_CONTEXT(ctypes.Structure):
    _fields_ = [
        ("ContextFlags", wt.DWORD),
        ("Dr0", wt.DWORD),
        ("Dr1", wt.DWORD),
        ("Dr2", wt.DWORD),
        ("Dr3", wt.DWORD),
        ("Dr6", wt.DWORD),
        ("Dr7", wt.DWORD),
        ("FloatSave", ctypes.c_byte * 112),
        ("SegGs", wt.DWORD),
        ("SegFs", wt.DWORD),
        ("SegEs", wt.DWORD),
        ("SegDs", wt.DWORD),
        ("Edi", wt.DWORD),
        ("Esi", wt.DWORD),
        ("Ebx", wt.DWORD),
        ("Edx", wt.DWORD),
        ("Ecx", wt.DWORD),
        ("Eax", wt.DWORD),
        ("Ebp", wt.DWORD),
        ("Eip", wt.DWORD),
        ("SegCs", wt.DWORD),
        ("EFlags", wt.DWORD),
        ("Esp", wt.DWORD),
        ("SegSs", wt.DWORD),
        ("ExtendedRegisters", ctypes.c_byte * 512),
    ]


# Structures
class EXCEPTION_RECORD(ctypes.Structure):
    pass


EXCEPTION_RECORD._fields_ = [
    ("ExceptionCode", wt.DWORD),
    ("ExceptionFlags", wt.DWORD),
    ("ExceptionRecord", ctypes.POINTER(EXCEPTION_RECORD)),
    ("ExceptionAddress", ctypes.c_void_p),
    ("NumberParameters", wt.DWORD),
    ("ExceptionInformation", ctypes.c_void_p * 15),
]


class EXCEPTION_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("ExceptionRecord", EXCEPTION_RECORD),
        ("dwFirstChance", wt.DWORD),
    ]


class CREATE_PROCESS_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("hFile", wt.HANDLE),
        ("hProcess", wt.HANDLE),
        ("hThread", wt.HANDLE),
        ("lpBaseOfImage", ctypes.c_void_p),
        ("dwDebugInfoFileOffset", wt.DWORD),
        ("nDebugInfoSize", wt.DWORD),
        ("lpThreadLocalBase", ctypes.c_void_p),
        ("lpStartAddress", ctypes.c_void_p),
        ("lpImageName", ctypes.c_void_p),
        ("fUnicode", wt.WORD),
    ]


class LOAD_DLL_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("hFile", wt.HANDLE),
        ("lpBaseOfDll", ctypes.c_void_p),
        ("dwDebugInfoFileOffset", wt.DWORD),
        ("nDebugInfoSize", wt.DWORD),
        ("lpImageName", ctypes.c_void_p),
        ("fUnicode", wt.WORD),
    ]


class EXIT_PROCESS_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("dwExitCode", wt.DWORD),
    ]


class DEBUG_EVENT_UNION(ctypes.Union):
    _fields_ = [
        ("Exception", EXCEPTION_DEBUG_INFO),
        ("CreateProcessInfo", CREATE_PROCESS_DEBUG_INFO),
        ("LoadDll", LOAD_DLL_DEBUG_INFO),
        ("ExitProcess", EXIT_PROCESS_DEBUG_INFO),
        ("padding", ctypes.c_byte * 160),
    ]


class DEBUG_EVENT(ctypes.Structure):
    _fields_ = [
        ("dwDebugEventCode", wt.DWORD),
        ("dwProcessId", wt.DWORD),
        ("dwThreadId", wt.DWORD),
        ("u", DEBUG_EVENT_UNION),
    ]


class STARTUPINFOA(ctypes.Structure):
    _fields_ = [
        ("cb", wt.DWORD),
        ("lpReserved", wt.LPSTR),
        ("lpDesktop", wt.LPSTR),
        ("lpTitle", wt.LPSTR),
        ("dwX", wt.DWORD),
        ("dwY", wt.DWORD),
        ("dwXSize", wt.DWORD),
        ("dwYSize", wt.DWORD),
        ("dwXCountChars", wt.DWORD),
        ("dwYCountChars", wt.DWORD),
        ("dwFillAttribute", wt.DWORD),
        ("dwFlags", wt.DWORD),
        ("wShowWindow", wt.WORD),
        ("cbReserved2", wt.WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wt.HANDLE),
        ("hStdOutput", wt.HANDLE),
        ("hStdError", wt.HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wt.HANDLE),
        ("hThread", wt.HANDLE),
        ("dwProcessId", wt.DWORD),
        ("dwThreadId", wt.DWORD),
    ]


# API functions
kernel32 = ctypes.windll.kernel32
psapi = ctypes.windll.psapi


def get_module_name_from_handle(hProcess, hFile, base_addr):
    """Try to get module filename from base address."""
    buf = ctypes.create_string_buffer(260)
    result = psapi.GetMappedFileNameA(hProcess, ctypes.c_void_p(base_addr), buf, 260)
    if result > 0:
        name = buf.value.decode("ascii", errors="replace")
        return os.path.basename(name)
    return None


def read_process_memory(hProcess, address, size):
    """Read memory from the debugged process."""
    buf = ctypes.create_string_buffer(size)
    bytes_read = ctypes.c_size_t(0)
    ok = kernel32.ReadProcessMemory(
        hProcess, ctypes.c_void_p(address), buf, size, ctypes.byref(bytes_read)
    )
    if ok and bytes_read.value > 0:
        return buf.raw[: bytes_read.value]
    return None


def exception_code_name(code):
    names = {
        0xC0000005: "ACCESS_VIOLATION",
        0x80000003: "BREAKPOINT",
        0x80000004: "SINGLE_STEP",
        0xC0000094: "INT_DIVIDE_BY_ZERO",
        0xC00000FD: "STACK_OVERFLOW",
        0xC0000008: "INVALID_HANDLE",
        0xC0000017: "NO_MEMORY",
        0xC000001D: "ILLEGAL_INSTRUCTION",
        0xC0000096: "PRIVILEGED_INSTRUCTION",
        0x406D1388: "SET_THREAD_NAME",
        0xE06D7363: "CPP_EXCEPTION",
    }
    return names.get(code, f"UNKNOWN_0x{code:08X}")


def main():
    game_dir = r"C:\Diablo2\ProjectD2_dlls_removed"
    game_exe = os.path.join(game_dir, "Game.exe")
    cmd_line = f'"{game_exe}" -3dfx'

    print(f"[*] Launching: {cmd_line}")
    print(f"[*] Working dir: {game_dir}")

    si = STARTUPINFOA()
    si.cb = ctypes.sizeof(si)
    pi = PROCESS_INFORMATION()

    success = kernel32.CreateProcessA(
        None,
        cmd_line.encode("ascii"),
        None,
        None,
        False,
        DEBUG_ONLY_THIS_PROCESS,
        None,
        game_dir.encode("ascii"),
        ctypes.byref(si),
        ctypes.byref(pi),
    )

    if not success:
        print(f"[!] CreateProcess failed: {ctypes.GetLastError()}")
        return

    print(f"[+] Process created: PID={pi.dwProcessId}")

    # Track loaded modules
    modules = {}  # base_addr -> (name, handle)
    h_process = pi.hProcess
    debug_event = DEBUG_EVENT()
    exception_count = 0
    first_chance_exceptions = []

    try:
        while True:
            if not kernel32.WaitForDebugEvent(
                ctypes.byref(debug_event), 30000
            ):  # 30s timeout
                print("[!] Timeout waiting for debug event - game may be running fine")
                break

            event_code = debug_event.dwDebugEventCode
            continue_status = DBG_CONTINUE

            if event_code == CREATE_PROCESS_DEBUG_EVENT:
                cp = debug_event.u.CreateProcessInfo
                base = cp.lpBaseOfImage
                modules[base] = ("Game.exe", cp.hFile)
                print(f"[+] Process loaded at base 0x{base:08X}")
                if cp.hFile:
                    kernel32.CloseHandle(cp.hFile)

            elif event_code == LOAD_DLL_DEBUG_EVENT:
                ld = debug_event.u.LoadDll
                base = ld.lpBaseOfDll
                name = get_module_name_from_handle(h_process, ld.hFile, base)
                if name:
                    modules[base] = (name, ld.hFile)
                    # Only print interesting DLLs
                    name_lower = name.lower()
                    if any(
                        x in name_lower
                        for x in ["d2", "glide", "fog", "storm", "blink", "smack"]
                    ):
                        print(
                            f"[+] Loaded: {name} at 0x{base:08X}"
                        )  # Verify D2Glide.dll patches when it loads
                    if name_lower == "d2glide.dll":
                        cave_addr = base + 0x8BB0  # RVA 0x8BB0
                        entry_addr = base + 0x903E  # RVA 0x903E
                        height_addr = base + 0x15B04  # RVA of height global
                        # Read code cave
                        cave_bytes = read_process_memory(h_process, cave_addr, 16)
                        if cave_bytes:
                            print(
                                f"[DBG] Cave  @ 0x{cave_addr:08X}: {cave_bytes.hex(' ')}"
                            )
                        else:
                            print(f"[DBG] Cave  @ 0x{cave_addr:08X}: FAILED TO READ")
                        # Read entry JMP
                        entry_bytes = read_process_memory(h_process, entry_addr, 9)
                        if entry_bytes:
                            print(
                                f"[DBG] Entry @ 0x{entry_addr:08X}: {entry_bytes.hex(' ')}"
                            )
                        else:
                            print(f"[DBG] Entry @ 0x{entry_addr:08X}: FAILED TO READ")
                        # Read height global
                        h_bytes = read_process_memory(h_process, height_addr, 4)
                        if h_bytes:
                            h_val = struct.unpack("<I", h_bytes)[0]
                            print(
                                f"[DBG] Height global @ 0x{height_addr:08X}: {h_val} (0x{h_val:X})"
                            )
                        else:
                            print(
                                f"[DBG] Height global @ 0x{height_addr:08X}: FAILED TO READ"
                            )
                if ld.hFile:
                    kernel32.CloseHandle(ld.hFile)

            elif event_code == EXCEPTION_DEBUG_EVENT:
                exc = debug_event.u.Exception
                code = exc.ExceptionRecord.ExceptionCode
                addr = exc.ExceptionRecord.ExceptionAddress
                first_chance = exc.dwFirstChance

                # Skip initial breakpoint and thread name exceptions
                if code == EXCEPTION_BREAKPOINT and exception_count == 0:
                    exception_count += 1
                    kernel32.ContinueDebugEvent(
                        debug_event.dwProcessId, debug_event.dwThreadId, DBG_CONTINUE
                    )
                    continue

                if code == 0x406D1388:  # SET_THREAD_NAME
                    kernel32.ContinueDebugEvent(
                        debug_event.dwProcessId, debug_event.dwThreadId, DBG_CONTINUE
                    )
                    continue

                # Find which module this address belongs to
                module_name = "unknown"
                module_offset = addr
                for base, (mname, _) in sorted(modules.items(), reverse=True):
                    if addr >= base:
                        module_name = mname
                        module_offset = addr - base
                        break

                chance_str = "1st-chance" if first_chance else "2nd-chance"

                print(f"\n{'='*70}")
                print(f"[!!] EXCEPTION: {exception_code_name(code)} ({chance_str})")
                print(f"     Code:    0x{code:08X}")
                print(f"     Address: 0x{addr:08X}")
                print(f"     Module:  {module_name} + 0x{module_offset:X}")

                if code == EXCEPTION_ACCESS_VIOLATION:
                    nparams = exc.ExceptionRecord.NumberParameters
                    if nparams >= 2:
                        rw = exc.ExceptionRecord.ExceptionInformation[0]
                        target = exc.ExceptionRecord.ExceptionInformation[1]
                        rw_str = (
                            "READ"
                            if ctypes.cast(rw, ctypes.c_void_p).value == 0
                            else "WRITE"
                        )
                        target_val = ctypes.cast(target, ctypes.c_void_p).value or 0
                        print(f"     Type:    {rw_str} at 0x{target_val:08X}")

                print(f"{'='*70}")

                # On AV, get thread context and dump stack/registers
                if code == EXCEPTION_ACCESS_VIOLATION and first_chance:
                    # Get thread context (WOW64 for 32-bit process)
                    ctx = WOW64_CONTEXT()
                    ctx.ContextFlags = CONTEXT_FULL
                    hThread = kernel32.OpenThread(
                        THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                        False,
                        debug_event.dwThreadId,
                    )
                    if hThread:
                        ok = kernel32.Wow64GetThreadContext(hThread, ctypes.byref(ctx))
                        if ok:
                            print(f"[DBG] Registers at crash:")
                            print(
                                f"      EAX=0x{ctx.Eax:08X} EBX=0x{ctx.Ebx:08X} ECX=0x{ctx.Ecx:08X} EDX=0x{ctx.Edx:08X}"
                            )
                            print(
                                f"      ESI=0x{ctx.Esi:08X} EDI=0x{ctx.Edi:08X} EBP=0x{ctx.Ebp:08X} ESP=0x{ctx.Esp:08X}"
                            )
                            print(f"      EIP=0x{ctx.Eip:08X}")
                            # Dump stack — 256 bytes (64 dwords) to capture call params
                            stack = read_process_memory(h_process, ctx.Esp, 256)
                            if stack:
                                print(f"[DBG] Stack dump (ESP=0x{ctx.Esp:08X}):")
                                for i in range(0, min(len(stack), 256), 4):
                                    val = struct.unpack("<I", stack[i : i + 4])[0]
                                    # Annotate if it looks like a module address
                                    note = ""
                                    for b, (mn, _) in modules.items():
                                        if b <= val < b + 0x200000:
                                            note = f"  <- {mn}+0x{val-b:X}"
                                            break
                                    if val == 600:
                                        note = "  <- 600 (screen height?)"
                                    elif val == 480:
                                        note = "  <- 480 (bink height?)"
                                    elif val == 1068:
                                        note = "  <- 1068 (screen width?)"
                                    elif val == 640:
                                        note = "  <- 640 (orig width?)"
                                    elif val == 2136:
                                        note = "  <- 2136 (stride 1068*2?)"
                                    elif val == 1280:
                                        note = "  <- 1280 (stride 640*2?)"
                                    print(
                                        f"      [ESP+0x{i:02X}] = 0x{val:08X} ({val}){note}"
                                    )
                        else:
                            print(
                                f"[DBG] Wow64GetThreadContext failed: {ctypes.GetLastError()}"
                            )
                        kernel32.CloseHandle(hThread)

                if first_chance:
                    first_chance_exceptions.append(
                        (code, addr, module_name, module_offset)
                    )
                    # On first ACCESS_VIOLATION, read D2Glide globals
                    if code == EXCEPTION_ACCESS_VIOLATION:
                        d2glide_base = None
                        for b, (mn, _) in modules.items():
                            if mn.lower() == "d2glide.dll":
                                d2glide_base = b
                                break
                        if d2glide_base:
                            h_addr = d2glide_base + 0x15B04
                            w_addr = d2glide_base + 0x15A68
                            h_bytes = read_process_memory(h_process, h_addr, 4)
                            w_bytes = read_process_memory(h_process, w_addr, 4)
                            if h_bytes:
                                print(
                                    f"[DBG] Screen height @ crash: {struct.unpack('<I', h_bytes)[0]}"
                                )
                            if w_bytes:
                                print(
                                    f"[DBG] Screen width  @ crash: {struct.unpack('<I', w_bytes)[0]}"
                                )
                            # Read cave and entry to verify patches are in memory
                            cave_bytes = read_process_memory(
                                h_process, d2glide_base + 0x8BB0, 16
                            )
                            entry_bytes = read_process_memory(
                                h_process, d2glide_base + 0x903E, 9
                            )
                            if cave_bytes:
                                print(f"[DBG] Cave  in memory: {cave_bytes.hex(' ')}")
                            if entry_bytes:
                                print(f"[DBG] Entry in memory: {entry_bytes.hex(' ')}")
                    # Let the program handle it
                    continue_status = DBG_EXCEPTION_NOT_HANDLED
                else:
                    # Second chance = fatal
                    print(f"\n[!!!] FATAL CRASH - Second chance exception!")
                    print(f"      Module: {module_name}")
                    print(f"      Offset: 0x{module_offset:X}")
                    print(f"\n[*] Module map:")
                    for base, (mname, _) in sorted(modules.items()):
                        print(f"      0x{base:08X} - {mname}")
                    break

                exception_count += 1

            elif event_code == EXIT_PROCESS_DEBUG_EVENT:
                exit_code = debug_event.u.ExitProcess.dwExitCode
                print(
                    f"\n[*] Process exited with code: 0x{exit_code:08X} ({exit_code})"
                )
                if first_chance_exceptions:
                    print(
                        f"\n[*] First-chance exceptions seen ({len(first_chance_exceptions)}):"
                    )
                    for code, addr, mname, offset in first_chance_exceptions:
                        print(
                            f"    {exception_code_name(code)} at {mname}+0x{offset:X} (0x{addr:08X})"
                        )
                break

            kernel32.ContinueDebugEvent(
                debug_event.dwProcessId, debug_event.dwThreadId, continue_status
            )

    finally:
        kernel32.CloseHandle(pi.hThread)
        kernel32.CloseHandle(pi.hProcess)

    print("\n[*] Done.")


if __name__ == "__main__":
    main()
