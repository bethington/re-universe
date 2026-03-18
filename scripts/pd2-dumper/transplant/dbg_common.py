"""Shared ctypes structures, debug loop helpers, PE reading, and constants.

Extracts duplicated code from debug_launch.py and dump_pd2_data.py into
a reusable foundation for the PD2 transplant debugging toolkit.
"""
import sys
sys.stdout.reconfigure(line_buffering=True)

import ctypes
import ctypes.wintypes as wt
import struct
import os
import time
from dataclasses import dataclass

k32 = ctypes.windll.kernel32

# ---------------------------------------------------------------------------
# Debug constants
# ---------------------------------------------------------------------------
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

EXCEPTION_ACCESS_VIOLATION = 0xC0000005
EXCEPTION_BREAKPOINT = 0x80000003
EXCEPTION_SINGLE_STEP = 0x80000004
DBG_CONTINUE = 0x00010002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001

# WOW64 context flags
CONTEXT_i386 = 0x00010000
CONTEXT_CONTROL = CONTEXT_i386 | 0x0001
CONTEXT_INTEGER = CONTEXT_i386 | 0x0002
CONTEXT_SEGMENTS = CONTEXT_i386 | 0x0004
CONTEXT_FULL = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS

# Thread access rights
THREAD_GET_CONTEXT = 0x0008
THREAD_SET_CONTEXT = 0x0010
THREAD_SUSPEND_RESUME = 0x0002

# VirtualProtect constants
PAGE_EXECUTE_READWRITE = 0x40

# Process access rights for OpenProcess
PROCESS_ALL_ACCESS = 0x001F0FFF

# ---------------------------------------------------------------------------
# Target DLL lists
# ---------------------------------------------------------------------------
TARGET_DLLS = [
    "D2CLIENT.dll", "D2COMMON.dll", "D2GAME.dll",
    "D2Win.dll", "Storm.dll",
]

# PD2 DLLs whose .data sections need to be captured for transplant embedding
PD2_DLLS = [
    "ProjectDiablo.dll", "PD2_EXT.dll", "BH.dll",
    "SGD2FreeRes.dll", "SGD2FreeDisplayFix.dll",
]

# Combined: all DLLs worth tracking during debug sessions
ALL_TRACKED_DLLS = TARGET_DLLS + PD2_DLLS

# D2 1.13c memory offsets for state detection
# Sources: mir-diablo-ii-tools/Diablo-II-Address-Table (1.13C.txt),
#          noah-/d2bs D2Ptrs.h, DiabloRun/DiabloInterface
#
# Two offset families exist:
#   "addr table" offsets (0x11xxxx range) — relative to DLL .data section base
#   "D2BS" offsets (0x3xxxxx range) — include PE section virtual addresses
# Both are added to the DLL's loaded base address.
D2_OFFSETS = {
    "D2Client.dll": {
        # --- Player / Game State ---
        "PlayerUnit": 0x11BBFC,        # UnitAny* — NULL when not in game
        "GameType": 0x11C394,          # 0=SP, 3=BNet, 6-9=other
        "DifficultyLevel": 0x11C390,   # 0=Normal, 1=NM, 2=Hell
        "MapId": 0x11C3BC,             # Current area/level ID
        "ExpCharFlag": 0x3A04F4,       # Expansion character flag (D2BS offset)
        # --- Screen / UI ---
        "ScreenOpenMode": 0x11C414,    # Which panel is open
        "IsGameMenuOpen": 0xFADA4,     # ESC menu visible
        "IsAutomapOpen": 0xFADA8,      # Automap toggle
        "IsHelpScreenOpen": 0xFAE04,   # Help screen toggle
        # --- Display ---
        "ScreenSizeX": 0xDBC48,        # Display width (GeneralDisplayWidth)
        "ScreenSizeY": 0xDBC4C,        # Display height (GeneralDisplayHeight)
        # --- Mouse ---
        "MouseX_InGame": 0x11B828,     # In-game mouse X
        "MouseY_InGame": 0x11B824,     # In-game mouse Y
        "MouseX_Screen": 0x3A6AB0,     # Screen mouse X (D2BS offset)
        "MouseY_Screen": 0x3A6AAC,     # Screen mouse Y (D2BS offset)
        # --- Functions (call offsets, not data) ---
        "fn_GetPlayerUnit": 0x63DD0,   # UnitAny* __stdcall() — same as reading PlayerUnit
        "fn_ClickMap": 0x62D00,        # void __fastcall(x, y, type, ?) — direct click
        "fn_GetDifficulty": 0x4DCD0,   # int __stdcall()
        "fn_ExitGame": 0x4DD60,        # void __stdcall()
        "fn_GetUiVar": 0x538D0,        # BOOL __fastcall(int varno)
        "fn_ClearScreen": 0xB4620,     # void __stdcall()
        "fn_PrintGameString": 0x9E3A0, # void(wchar_t*, int color)
    },
    "D2Win.dll": {
        "FirstControl": 0x214A0,       # Control* — head of UI control linked list
        "FocusedControl": 0x214B0,     # Control* — currently focused control
        "MouseX_Menu": 0x21488,        # Mouse X in menus (addr table)
        "MouseY_Menu": 0x2148C,        # Mouse Y in menus (addr table)
    },
    "D2Gfx.dll": {
        "WindowHandle": 0x11264,       # HWND
        "IsWindowed": 0x1125C,         # 0=fullscreen, 1=windowed
        "VideoMode": 0x11258,          # 1=SW, 2=DDraw, 3=Glide, 4=OGL, 5=D3D
        "ResolutionMode": 0x11260,     # 0=640x480, 1=800x600
    },
    "D2Common.dll": {
        "sgptDataTables": 0x0A33F0,    # Global data tables pointer
    },
    "D2Game.dll": {
        "GameList": 0x111C30,          # Game list pointer
    },
}

# UI variable IDs for fn_GetUiVar (D2CLIENT)
UI_VARS = {
    "GAME": 0x00, "INVENTORY": 0x01, "CHARACTER": 0x02,
    "SKILLTREE": 0x04, "CHAT": 0x05, "NPCMENU": 0x08,
    "ESCMENU": 0x09, "AUTOMAP": 0x0A, "NPCSHOP": 0x0C,
    "GROUND_ITEMS": 0x0D, "QUEST": 0x0F, "WAYPOINT": 0x14,
    "PARTY": 0x16, "TRADE": 0x17, "STASH": 0x19,
    "CUBE": 0x1A, "BELT": 0x1F, "HELP": 0x21, "MERC": 0x24,
}

# Out-of-game screen IDs (from D2BS Constants.h)
OOG_SCREENS = {
    0: "NONE", 1: "LOBBY", 2: "INLINE", 3: "CHAT",
    4: "CREATE", 5: "JOIN", 6: "LADDER", 7: "CHANNEL",
    8: "MAIN_MENU", 9: "LOGIN", 10: "LOGIN_ERROR",
    11: "UNABLE_TO_CONNECT", 12: "CHAR_SELECT",
    13: "REALM_DOWN", 14: "DISCONNECTED", 15: "NEW_CHARACTER",
    16: "CHAR_SELECT_PLEASE_WAIT", 17: "LOST_CONNECTION",
    18: "D2SPLASH", 19: "CDKEY_IN_USE", 20: "DIFFICULTY",
    21: "MAIN_MENU_CONNECTING", 29: "CHARACTER_CREATE",
    35: "CREDITS", 36: "CINEMATICS", 39: "OTHER_MULTIPLAYER",
    40: "TCP_IP", 41: "ENTER_IP_ADDRESS",
    42: "CHAR_SELECT_NO_CHARS", 43: "CHAR_SELECT_CHANGE_REALM",
    44: "UNABLE_TO_CONNECT_TCPIP",
}

# D2Win Control struct offsets (32-bit)
CTRL_OFFSETS = {
    "Type": 0x00,       # DWORD — 1=EditBox, 2=Image, 4=TextBox, 5=Scrollbar, 6=Button, 7=List
    "Disabled": 0x08,   # DWORD
    "PosX": 0x0C,       # DWORD
    "PosY": 0x10,       # DWORD
    "SizeX": 0x14,      # DWORD
    "SizeY": 0x18,      # DWORD
    "Next": 0x3C,       # Control*
    "State": 0x44,      # DWORD
    "FirstText": 0x48,  # ControlText*
    "LastText": 0x4C,   # ControlText*
    "SelectedText": 0x50,  # ControlText*
}

# UnitAny struct key offsets (32-bit, for walking player unit path chain)
UNIT_OFFSETS = {
    "dwType": 0x00,     # DWORD — 0=Player, 1=Monster, 2=Object, 3=Missile, 4=Item, 5=Tile
    "dwTxtFileNo": 0x04,
    "dwUnitId": 0x08,
    "pPath": 0x2C,      # Path* — movement/position data
    "pInventory": 0x60, # Inventory*
}

# Path struct offsets (for checking if unit is fully loaded)
PATH_OFFSETS = {
    "xPos": 0x00,       # WORD
    "yPos": 0x02,       # WORD
    "pRoom1": 0x1C,     # Room1*
}

# Room1 struct offset
ROOM1_OFFSETS = {
    "pRoom2": 0x18,     # Room2*
}

# Room2 struct offset
ROOM2_OFFSETS = {
    "pLevel": 0x10,     # Level*
}

# Level struct offset
LEVEL_OFFSETS = {
    "dwLevelNo": 0x1D0, # DWORD — the area ID
}

# ---------------------------------------------------------------------------
# ctypes structures
# ---------------------------------------------------------------------------
class STARTUPINFO(ctypes.Structure):
    _fields_ = [
        ("cb", wt.DWORD), ("lpReserved", wt.LPWSTR),
        ("lpDesktop", wt.LPWSTR), ("lpTitle", wt.LPWSTR),
        ("dwX", wt.DWORD), ("dwY", wt.DWORD),
        ("dwXSize", wt.DWORD), ("dwYSize", wt.DWORD),
        ("dwXCountChars", wt.DWORD), ("dwYCountChars", wt.DWORD),
        ("dwFillAttribute", wt.DWORD), ("dwFlags", wt.DWORD),
        ("wShowWindow", wt.WORD), ("cbReserved2", wt.WORD),
        ("lpReserved2", ctypes.POINTER(wt.BYTE)),
        ("hStdInput", wt.HANDLE), ("hStdOutput", wt.HANDLE),
        ("hStdError", wt.HANDLE),
    ]

class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wt.HANDLE), ("hThread", wt.HANDLE),
        ("dwProcessId", wt.DWORD), ("dwThreadId", wt.DWORD),
    ]

class EXCEPTION_RECORD(ctypes.Structure):
    pass
EXCEPTION_RECORD._fields_ = [
    ("ExceptionCode", wt.DWORD),
    ("ExceptionFlags", wt.DWORD),
    ("ExceptionRecord", ctypes.POINTER(EXCEPTION_RECORD)),
    ("ExceptionAddress", ctypes.c_void_p),
    ("NumberParameters", wt.DWORD),
    ("ExceptionInformation", wt.DWORD * 15),
]

class EXCEPTION_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("ExceptionRecord", EXCEPTION_RECORD),
        ("dwFirstChance", wt.DWORD),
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
    _fields_ = [("dwExitCode", wt.DWORD)]

class DEBUG_EVENT_UNION(ctypes.Union):
    _fields_ = [
        ("Exception", EXCEPTION_DEBUG_INFO),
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

class WOW64_CONTEXT(ctypes.Structure):
    """32-bit thread context for WoW64 processes."""
    _fields_ = [
        ("ContextFlags", wt.DWORD),
        ("Dr0", wt.DWORD), ("Dr1", wt.DWORD), ("Dr2", wt.DWORD),
        ("Dr3", wt.DWORD), ("Dr6", wt.DWORD), ("Dr7", wt.DWORD),
        ("FloatSave", ctypes.c_byte * 112),
        ("SegGs", wt.DWORD), ("SegFs", wt.DWORD),
        ("SegEs", wt.DWORD), ("SegDs", wt.DWORD),
        ("Edi", wt.DWORD), ("Esi", wt.DWORD), ("Ebx", wt.DWORD),
        ("Edx", wt.DWORD), ("Ecx", wt.DWORD), ("Eax", wt.DWORD),
        ("Ebp", wt.DWORD), ("Eip", wt.DWORD),
        ("SegCs", wt.DWORD), ("EFlags", wt.DWORD),
        ("Esp", wt.DWORD), ("SegSs", wt.DWORD),
        ("ExtendedRegisters", ctypes.c_byte * 512),
    ]


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------
@dataclass
class Section:
    name: str
    rva: int
    virtual_size: int
    raw_size: int
    characteristics: int

@dataclass
class Breakpoint:
    address: int
    original_byte: int
    name: str


# ---------------------------------------------------------------------------
# Privilege helpers
# ---------------------------------------------------------------------------
advapi32 = ctypes.windll.advapi32

def enable_debug_privilege():
    """Enable SeDebugPrivilege for the current process (required for DebugActiveProcess)."""
    TOKEN_ADJUST_PRIVILEGES = 0x0020
    TOKEN_QUERY = 0x0008
    SE_PRIVILEGE_ENABLED = 0x00000002

    class LUID(ctypes.Structure):
        _fields_ = [("LowPart", wt.DWORD), ("HighPart", ctypes.c_long)]

    class LUID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Luid", LUID), ("Attributes", wt.DWORD)]

    class TOKEN_PRIVILEGES(ctypes.Structure):
        _fields_ = [("PrivilegeCount", wt.DWORD),
                     ("Privileges", LUID_AND_ATTRIBUTES * 1)]

    hToken = wt.HANDLE()
    if not advapi32.OpenProcessToken(k32.GetCurrentProcess(),
                                     TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                                     ctypes.byref(hToken)):
        return False

    luid = LUID()
    if not advapi32.LookupPrivilegeValueW(None, "SeDebugPrivilege",
                                          ctypes.byref(luid)):
        k32.CloseHandle(hToken)
        return False

    tp = TOKEN_PRIVILEGES()
    tp.PrivilegeCount = 1
    tp.Privileges[0].Luid = luid
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED
    result = advapi32.AdjustTokenPrivileges(hToken, False, ctypes.byref(tp),
                                            0, None, None)
    err = k32.GetLastError()
    k32.CloseHandle(hToken)
    return result and err == 0


# ---------------------------------------------------------------------------
# Process launch
# ---------------------------------------------------------------------------
def launch_under_debugger(exe_path, work_dir=None, args="-w"):
    """Launch a process under the debugger. Returns (hProcess, hThread, pid, tid)."""
    if work_dir is None:
        work_dir = os.path.dirname(exe_path)

    si = STARTUPINFO()
    si.cb = ctypes.sizeof(si)
    pi = PROCESS_INFORMATION()

    cmd_line = ctypes.create_unicode_buffer(f'"{exe_path}" {args}')
    ok = k32.CreateProcessW(
        exe_path, cmd_line, None, None, False,
        DEBUG_ONLY_THIS_PROCESS,
        None, work_dir,
        ctypes.byref(si), ctypes.byref(pi),
    )
    if not ok:
        raise OSError(f"CreateProcessW failed: error {ctypes.GetLastError()}")

    return pi.hProcess, pi.hThread, pi.dwProcessId, pi.dwThreadId


# ---------------------------------------------------------------------------
# Process memory helpers
# ---------------------------------------------------------------------------
def read_process_memory(hProcess, address, size):
    """Read *size* bytes from the target process. Returns bytes or None."""
    buf = (ctypes.c_ubyte * size)()
    br = ctypes.c_size_t()
    ok = k32.ReadProcessMemory(hProcess, ctypes.c_void_p(address), buf, size, ctypes.byref(br))
    if not ok:
        return None
    return bytes(buf[: br.value])


def write_process_memory(hProcess, address, data):
    """Write *data* bytes into the target process. Returns True on success."""
    buf = (ctypes.c_ubyte * len(data))(*data)
    bw = ctypes.c_size_t()
    ok = k32.WriteProcessMemory(hProcess, ctypes.c_void_p(address), buf, len(data), ctypes.byref(bw))
    return bool(ok)


def read_dword(hProcess, address):
    """Read a single 32-bit DWORD from process memory. Returns int or None."""
    raw = read_process_memory(hProcess, address, 4)
    if raw is None or len(raw) < 4:
        return None
    return struct.unpack_from("<I", raw, 0)[0]


def read_pointer(hProcess, address):
    """Alias for read_dword (32-bit pointers)."""
    return read_dword(hProcess, address)


# ---------------------------------------------------------------------------
# DLL name resolution
# ---------------------------------------------------------------------------
def resolve_dll_name(hProcess, info):
    """Resolve DLL name from LOAD_DLL_DEBUG_INFO. Returns basename or None."""
    if not info.lpImageName:
        return None
    name_ptr_buf = ctypes.c_void_p()
    br = ctypes.c_size_t()
    ok = k32.ReadProcessMemory(
        hProcess, info.lpImageName,
        ctypes.byref(name_ptr_buf), 4, ctypes.byref(br),
    )
    if not ok or not name_ptr_buf.value:
        return None
    name_buf = ctypes.create_unicode_buffer(260)
    ok2 = k32.ReadProcessMemory(
        hProcess, name_ptr_buf.value,
        name_buf, 520, ctypes.byref(br),
    )
    if not ok2:
        return None
    full_path = name_buf.value
    return os.path.basename(full_path) if full_path else None


# ---------------------------------------------------------------------------
# PE section reading (from process memory)
# ---------------------------------------------------------------------------
def get_sections_from_process(hProcess, module_base):
    """Read PE headers from a loaded module and return list of Section objects."""
    # Read DOS header
    dos = read_process_memory(hProcess, module_base, 0x40)
    if dos is None or len(dos) < 0x40:
        return []
    e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]

    # Read PE signature + file header + optional header
    pe_hdr = read_process_memory(hProcess, module_base + e_lfanew, 0x18)
    if pe_hdr is None or len(pe_hdr) < 0x18:
        return []
    num_sections = struct.unpack_from("<H", pe_hdr, 6)[0]
    opt_hdr_size = struct.unpack_from("<H", pe_hdr, 20)[0]

    # Section headers start after optional header
    sec_offset = e_lfanew + 0x18 + opt_hdr_size
    sec_data = read_process_memory(hProcess, module_base + sec_offset, num_sections * 40)
    if sec_data is None:
        return []

    sections = []
    for i in range(num_sections):
        off = i * 40
        name_bytes = sec_data[off: off + 8]
        name = name_bytes.rstrip(b'\x00').decode('ascii', errors='replace')
        virtual_size = struct.unpack_from("<I", sec_data, off + 8)[0]
        rva = struct.unpack_from("<I", sec_data, off + 12)[0]
        raw_size = struct.unpack_from("<I", sec_data, off + 16)[0]
        chars = struct.unpack_from("<I", sec_data, off + 36)[0]
        sections.append(Section(name, rva, virtual_size, raw_size, chars))

    return sections


def get_data_sections_from_process(hProcess, module_base):
    """Return data sections: READ but not EXECUTE. Matches transplant_v2.py logic."""
    sections = get_sections_from_process(hProcess, module_base)
    result = []
    for sec in sections:
        is_read = bool(sec.characteristics & 0x40000000)
        is_exec = bool(sec.characteristics & 0x20000000)
        if is_read and not is_exec:
            result.append(sec)
    return result


# ---------------------------------------------------------------------------
# API breakpoints
# ---------------------------------------------------------------------------
def set_api_breakpoint(hProcess, dll_base, dll_path, export_name):
    """Set a 0xCC breakpoint on an exported function. Returns Breakpoint or None.

    Uses pefile to resolve the export RVA, then patches the remote process.
    """
    import pefile
    try:
        pe = pefile.PE(dll_path, fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']
        ])
    except Exception:
        return None

    target_rva = None
    if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name and exp.name.decode() == export_name:
                target_rva = exp.address
                break
    pe.close()

    if target_rva is None:
        return None

    remote_addr = dll_base + target_rva
    orig = read_process_memory(hProcess, remote_addr, 1)
    if orig is None:
        return None

    old_prot = ctypes.c_ulong()
    k32.VirtualProtectEx(hProcess, ctypes.c_void_p(remote_addr), 1, PAGE_EXECUTE_READWRITE, ctypes.byref(old_prot))
    ok = write_process_memory(hProcess, remote_addr, bytes([0xCC]))
    k32.VirtualProtectEx(hProcess, ctypes.c_void_p(remote_addr), 1, old_prot.value, ctypes.byref(old_prot))

    if not ok:
        return None
    return Breakpoint(remote_addr, orig[0], export_name)


def restore_breakpoint(hProcess, bp):
    """Restore original byte at a breakpoint address."""
    old_prot = ctypes.c_ulong()
    k32.VirtualProtectEx(hProcess, ctypes.c_void_p(bp.address), 1, PAGE_EXECUTE_READWRITE, ctypes.byref(old_prot))
    write_process_memory(hProcess, bp.address, bytes([bp.original_byte]))
    k32.VirtualProtectEx(hProcess, ctypes.c_void_p(bp.address), 1, old_prot.value, ctypes.byref(old_prot))


# ---------------------------------------------------------------------------
# Thread context
# ---------------------------------------------------------------------------
def get_thread_context_32(hThread):
    """Get WOW64_CONTEXT for a 32-bit thread. Returns context or None."""
    ctx = WOW64_CONTEXT()
    ctx.ContextFlags = CONTEXT_FULL
    ok = k32.Wow64GetThreadContext(hThread, ctypes.byref(ctx))
    if not ok:
        return None
    return ctx


def set_thread_context_32(hThread, ctx):
    """Set WOW64_CONTEXT for a 32-bit thread. Returns True on success."""
    return bool(k32.Wow64SetThreadContext(hThread, ctypes.byref(ctx)))


def open_thread(tid, access=THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME):
    """Open a thread handle. Returns handle or None."""
    h = k32.OpenThread(access, False, tid)
    return h if h else None


# ---------------------------------------------------------------------------
# Module address resolution
# ---------------------------------------------------------------------------
def resolve_module(address, dll_map, max_offset=0x200000):
    """Resolve an address to (module_name, offset) given a dll_map {base: name}.

    Only matches if offset is within max_offset of the base (prevents false
    attribution to distant DLLs).
    """
    module = "unknown"
    offset = address
    best_base = None
    for base, name in sorted(dll_map.items()):
        if base is not None and base <= address:
            off = address - base
            if off < max_offset:
                module = name
                offset = off
                best_base = base
    return module, offset


# ---------------------------------------------------------------------------
# RE-KB integration (optional)
# ---------------------------------------------------------------------------
import requests as _requests

RE_KB_URL = os.getenv("RE_KB_URL", "http://localhost:8422")


def kb_available():
    """Check if RE-KB service is reachable."""
    try:
        r = _requests.get(f"{RE_KB_URL}/health", timeout=2)
        return r.ok
    except Exception:
        return False


def kb_store_note(title, content, folder="", tags=None, source="toolkit"):
    """Store a note in RE-KB. Returns response dict or None."""
    if not kb_available():
        return None
    payload = {"title": title, "content": content, "folder": folder, "source": source}
    if tags:
        payload["tags"] = tags
    try:
        r = _requests.post(f"{RE_KB_URL}/v1/notes", json=payload, timeout=10)
        return r.json() if r.ok else None
    except Exception:
        return None


def kb_store_function(address, binary_name, version, name, prototype="",
                      plate_comment="", game_system="", **kwargs):
    """Store a function/global offset in RE-KB."""
    if not kb_available():
        return None
    payload = {
        "address": address, "binary_name": binary_name, "version": version,
        "name": name, "prototype": prototype, "plate_comment": plate_comment,
        "game_system": game_system, **kwargs,
    }
    try:
        r = _requests.post(f"{RE_KB_URL}/v1/functions", json=payload, timeout=10)
        return r.json() if r.ok else None
    except Exception:
        return None


def kb_store_struct(name, binary_name="", version="", notes="", fields=None, **kwargs):
    """Store a struct definition in RE-KB."""
    if not kb_available():
        return None
    payload = {"name": name, "binary_name": binary_name, "version": version,
               "notes": notes, **kwargs}
    if fields:
        payload["fields"] = fields
    try:
        r = _requests.post(f"{RE_KB_URL}/v1/structs", json=payload, timeout=10)
        return r.json() if r.ok else None
    except Exception:
        return None


def kb_search(query, limit=10, binary_name=None, tags=None):
    """Search RE-KB. Returns list of results or empty list."""
    if not kb_available():
        return []
    params = {"query": query, "limit": limit}
    if binary_name:
        params["binary_name"] = binary_name
    if tags:
        params["tags"] = ",".join(tags) if isinstance(tags, list) else tags
    try:
        r = _requests.get(f"{RE_KB_URL}/v1/search", params=params, timeout=10)
        return r.json().get("results", []) if r.ok else []
    except Exception:
        return []


# ---------------------------------------------------------------------------
# Knowledge Integration service (port 8095) — Ghidra/BSim bridge
# ---------------------------------------------------------------------------
KI_URL = os.getenv("KNOWLEDGE_INTEGRATION_URL", "http://localhost:8095")


def ki_available():
    """Check if Knowledge Integration service is reachable."""
    try:
        r = _requests.get(f"{KI_URL}/health", timeout=2)
        return r.ok and r.json().get("status") == "healthy"
    except Exception:
        return False


def ki_push_function_analysis(function_name, binary_name, address,
                              analysis_data, version="1.13c"):
    """Push function analysis results to Knowledge Integration webhook.

    analysis_data: dict with keys like 'decompiled', 'calling_convention',
                   'parameters', 'local_variables', 'called_functions',
                   'complexity', 'insights', etc.
    """
    if not ki_available():
        return None
    payload = {
        "function_name": function_name,
        "binary_name": binary_name,
        "address": address,
        "version": version,
        **analysis_data,
    }
    try:
        r = _requests.post(f"{KI_URL}/webhook/ghidra/function-analysis",
                           json=payload, timeout=15)
        return r.json() if r.ok else None
    except Exception:
        return None


def ki_push_crash_insight(function_name, binary_name, crash_data):
    """Push crash analysis as a function insight via the webhook.

    Wraps crash data into the function-analysis webhook format so the
    Knowledge Integration service can store it as an insight.
    """
    if not ki_available():
        return None
    payload = {
        "function_name": function_name,
        "binary_name": binary_name,
        "address": crash_data.get("crash_addr", ""),
        "insights": [
            f"CRASH: {crash_data.get('exception', 'unknown')} at {crash_data.get('target_addr', '?')}",
            f"Cause: {crash_data.get('likely_cause', 'unknown')}",
        ],
        "complexity": 0,
        "crash_report": crash_data,
    }
    try:
        r = _requests.post(f"{KI_URL}/webhook/ghidra/function-analysis",
                           json=payload, timeout=15)
        return r.json() if r.ok else None
    except Exception:
        return None


def ki_get_function_insights(function_id):
    """Get existing insights for a function from Knowledge Integration."""
    if not ki_available():
        return []
    try:
        r = _requests.get(f"{KI_URL}/function/{function_id}/insights", timeout=10)
        return r.json() if r.ok else []
    except Exception:
        return []


def ki_get_stats():
    """Get Knowledge Integration statistics."""
    if not ki_available():
        return {}
    try:
        r = _requests.get(f"{KI_URL}/stats", timeout=10)
        return r.json() if r.ok else {}
    except Exception:
        return {}
