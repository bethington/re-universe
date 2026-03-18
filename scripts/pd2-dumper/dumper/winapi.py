"""Thin ctypes layer over Win32 APIs needed for process memory dumping."""

import ctypes
import ctypes.wintypes as wt
from ctypes import (
    POINTER,
    Structure,
    WinError,
    byref,
    c_bool,
    c_size_t,
    c_ubyte,
    c_void_p,
    sizeof,
    windll,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_ACCESS = PROCESS_VM_READ | PROCESS_QUERY_INFORMATION

LIST_MODULES_32BIT = 0x01
LIST_MODULES_64BIT = 0x02
LIST_MODULES_ALL = 0x03

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_FREE = 0x10000

PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100
PAGE_NOCACHE = 0x200

# ---------------------------------------------------------------------------
# Structures
# ---------------------------------------------------------------------------

class MODULEINFO(Structure):
    _fields_ = [
        ("lpBaseOfDll", c_void_p),
        ("SizeOfImage", wt.DWORD),
        ("EntryPoint", c_void_p),
    ]


class MEMORY_BASIC_INFORMATION(Structure):
    _fields_ = [
        ("BaseAddress", c_void_p),
        ("AllocationBase", c_void_p),
        ("AllocationProtect", wt.DWORD),
        ("RegionSize", c_size_t),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
    ]


# ---------------------------------------------------------------------------
# API helpers
# ---------------------------------------------------------------------------

_kernel32 = windll.kernel32
_psapi = windll.psapi


def open_process(pid: int) -> wt.HANDLE:
    """Open a process with VM_READ + QUERY_INFORMATION access."""
    handle = _kernel32.OpenProcess(PROCESS_ACCESS, False, pid)
    if not handle:
        raise WinError()
    return wt.HANDLE(handle)


def close_handle(handle: wt.HANDLE) -> None:
    _kernel32.CloseHandle(handle)


def read_process_memory_raw(
    handle: wt.HANDLE, address: int, size: int
) -> tuple[bytes, int]:
    """Low-level ReadProcessMemory. Returns (data, bytes_read).

    Does NOT raise on partial reads — caller must check bytes_read.
    """
    buf = (c_ubyte * size)()
    bytes_read = c_size_t(0)
    ok = _kernel32.ReadProcessMemory(
        handle, c_void_p(address), buf, size, byref(bytes_read)
    )
    if not ok and bytes_read.value == 0:
        raise WinError()
    return bytes(buf[: bytes_read.value]), bytes_read.value


def virtual_query_ex(
    handle: wt.HANDLE, address: int
) -> MEMORY_BASIC_INFORMATION:
    """Query memory region information at *address* in the target process."""
    mbi = MEMORY_BASIC_INFORMATION()
    ret = _kernel32.VirtualQueryEx(
        handle, c_void_p(address), byref(mbi), sizeof(mbi)
    )
    if ret == 0:
        raise WinError()
    return mbi


def enum_process_modules(handle: wt.HANDLE) -> list[wt.HMODULE]:
    """Return all module handles for the target process (32-bit aware)."""
    # Start with space for 512 modules, grow if needed.
    arr_size = 512
    while True:
        arr = (wt.HMODULE * arr_size)()
        needed = wt.DWORD(0)
        ok = _psapi.EnumProcessModulesEx(
            handle, byref(arr), sizeof(arr), byref(needed), LIST_MODULES_32BIT
        )
        if not ok:
            raise WinError()
        count = needed.value // sizeof(wt.HMODULE)
        if count < arr_size:
            return list(arr[:count])
        arr_size *= 2


def get_module_filename(handle: wt.HANDLE, hmod: wt.HMODULE) -> str:
    """Get the full path of a loaded module."""
    buf = ctypes.create_unicode_buffer(1024)
    n = _psapi.GetModuleFileNameExW(handle, hmod, buf, 1024)
    if n == 0:
        raise WinError()
    return buf.value


def get_module_information(
    handle: wt.HANDLE, hmod: wt.HMODULE
) -> MODULEINFO:
    """Get base address, size, and entry point of a loaded module."""
    info = MODULEINFO()
    ok = _psapi.GetModuleInformation(handle, hmod, byref(info), sizeof(info))
    if not ok:
        raise WinError()
    return info
