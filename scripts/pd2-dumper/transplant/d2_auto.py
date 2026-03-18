"""Game state detection + input injection for Diablo II 1.13c automation.

Provides D2StateReader (memory-based state detection), D2Input (input injection),
and D2Navigator (high-level menu automation).

State detection follows the D2BS ClientState() pattern:
  - PlayerUnit != NULL  →  IN_GAME (or LOADING if path chain incomplete)
  - FirstControl != NULL →  MENU (walk controls to identify which screen)
  - Both NULL            →  NULL/transitioning

References:
  - D2BS D2Helpers.cpp ClientState()
  - D2BS Constants.h OOG locations
  - mir-diablo-ii-tools/Diablo-II-Address-Table 1.13C.txt
"""
import sys
sys.stdout.reconfigure(line_buffering=True)

import ctypes
import ctypes.wintypes as wt
import struct
import time
from dataclasses import dataclass, field

# DPI awareness must be set before any user32 calls
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass

from dbg_common import (
    read_process_memory, read_dword, read_pointer,
    D2_OFFSETS, UNIT_OFFSETS, PATH_OFFSETS,
    ROOM1_OFFSETS, ROOM2_OFFSETS, LEVEL_OFFSETS,
    k32,
)

user32 = ctypes.windll.user32

# Win32 message constants
WM_MOUSEMOVE = 0x0200
WM_LBUTTONDOWN = 0x0201
WM_LBUTTONUP = 0x0202
WM_KEYDOWN = 0x0100
WM_KEYUP = 0x0101
MK_LBUTTON = 0x0001

# D2 Control struct offsets (32-bit, 1.13c)
# From D2BS ControlTypes.h / research:
#   +0x00  dwType       (DWORD)  — 1=EditBox, 2=Image, 4=TextBox, 5=Scrollbar, 6=Button
#   +0x08  dwDisabled   (DWORD)
#   +0x0C  dwPosX       (DWORD)
#   +0x10  dwPosY       (DWORD)
#   +0x14  dwSizeX      (DWORD)
#   +0x18  dwSizeY      (DWORD)
#   +0x3C  pNext        (Control*)
#   +0x44  dwState      (DWORD)
#   +0x6C  wText        (wchar_t*) — unicode text pointer (buttons)
CTRL_OFFSET_TYPE = 0x00
CTRL_OFFSET_DISABLED = 0x08
CTRL_OFFSET_POSX = 0x0C
CTRL_OFFSET_POSY = 0x10
CTRL_OFFSET_SIZEX = 0x14
CTRL_OFFSET_SIZEY = 0x18
CTRL_OFFSET_STATE = 0x44
CTRL_OFFSET_NEXT = 0x3C
CTRL_OFFSET_TEXT = 0x6C
CTRL_STRUCT_SIZE = 0x70  # minimum read size

# Control types
CTRL_TYPE_BUTTON = 6
CTRL_TYPE_TEXTBOX = 4
CTRL_TYPE_IMAGE = 5
CTRL_TYPE_LIST = 1
CTRL_TYPE_EDITBOX = 1
CTRL_TYPE_SCROLLBAR = 5


# ---------- Game state constants ----------

# High-level states returned by D2StateReader.get_state()
STATE_NULL = "NULL"          # Neither player nor controls exist
STATE_MENU = "MENU"          # Out-of-game menu (FirstControl linked list active)
STATE_LOADING = "LOADING"    # PlayerUnit exists but path chain incomplete
STATE_IN_GAME = "IN_GAME"    # PlayerUnit exists with valid path chain
STATE_BUSY = "BUSY"          # PlayerUnit exists, no controls, path chain broken

# OOG (Out-of-Game) screen identifiers — detected from control layouts
OOG_UNKNOWN = "OOG_UNKNOWN"
OOG_MAIN_MENU = "OOG_MAIN_MENU"
OOG_CHAR_SELECT = "OOG_CHAR_SELECT"
OOG_DIFFICULTY = "OOG_DIFFICULTY"
OOG_CHAR_CREATE = "OOG_CHAR_CREATE"
OOG_D2SPLASH = "OOG_D2SPLASH"
OOG_CINEMATICS = "OOG_CINEMATICS"
OOG_TCP_IP = "OOG_TCP_IP"
OOG_LOGIN = "OOG_LOGIN"
OOG_LOBBY = "OOG_LOBBY"


@dataclass
class Control:
    """A D2 UI Control read from process memory."""
    address: int
    ctrl_type: int
    x: int
    y: int
    w: int
    h: int
    state: int
    text: str
    next_ptr: int

    @property
    def center(self):
        return (self.x + self.w // 2, self.y + self.h // 2)

    @property
    def is_button(self):
        return self.ctrl_type == CTRL_TYPE_BUTTON

    @property
    def is_disabled(self):
        return bool(self.state & 0x04)


@dataclass
class GameState:
    """Complete snapshot of D2 game state at a point in time."""
    state: str              # STATE_* constant
    oog_screen: str = ""    # OOG_* constant (only when state == MENU)
    player_unit: int = 0    # PlayerUnit pointer
    first_control: int = 0  # FirstControl pointer
    area_id: int = 0        # Current map/area ID (only when IN_GAME)
    difficulty: int = -1    # 0=Normal, 1=NM, 2=Hell
    game_type: int = -1     # 0=SP, 3=BNet
    controls: list = field(default_factory=list)  # Control objects (only when MENU)
    path_valid: bool = False  # Whether path chain is complete

    @property
    def is_frozen(self):
        """True if player exists but path chain is broken — likely frozen/stuck."""
        return self.player_unit != 0 and not self.path_valid and self.state != STATE_IN_GAME

    def __str__(self):
        parts = [f"state={self.state}"]
        if self.oog_screen:
            parts.append(f"screen={self.oog_screen}")
        if self.area_id:
            parts.append(f"area={self.area_id}")
        if self.difficulty >= 0:
            parts.append(f"diff={self.difficulty}")
        if self.controls:
            buttons = [c.text for c in self.controls if c.is_button and c.text]
            if buttons:
                parts.append(f"buttons=[{', '.join(buttons[:5])}]")
        return f"GameState({', '.join(parts)})"


class D2StateReader:
    """Detects game state by reading Diablo II process memory.

    Uses the D2BS ClientState() pattern: check PlayerUnit + FirstControl,
    then walk the path chain for loading detection.
    """

    def __init__(self, hProcess, dll_bases):
        """
        Args:
            hProcess: process handle with PROCESS_VM_READ access
            dll_bases: dict mapping DLL name (case-insensitive key) to base address
        """
        self.hProcess = hProcess
        # Normalize DLL base keys to lowercase
        self._bases = {k.lower(): v for k, v in dll_bases.items()}

    def _dll_base(self, dll_name):
        """Look up base address for a DLL (case-insensitive)."""
        return self._bases.get(dll_name.lower())

    def _read_offset(self, dll_name, offset):
        """Read a DWORD at dll_base + offset."""
        base = self._dll_base(dll_name)
        if base is None:
            return None
        return read_dword(self.hProcess, base + offset)

    def _read_d2client(self, key):
        return self._read_offset("d2client.dll", D2_OFFSETS["D2Client.dll"][key])

    def _read_d2win(self, key):
        return self._read_offset("d2win.dll", D2_OFFSETS["D2Win.dll"][key])

    def _read_d2gfx(self, key):
        return self._read_offset("d2gfx.dll", D2_OFFSETS["D2Gfx.dll"][key])

    # --- Core reads ---

    def get_player_unit(self):
        """Read PlayerUnit pointer from D2Client."""
        return self._read_d2client("PlayerUnit")

    def get_first_control(self):
        """Read FirstControl pointer from D2Win."""
        return self._read_d2win("FirstControl")

    def get_window_handle(self):
        """Read HWND from D2Gfx."""
        return self._read_d2gfx("WindowHandle")

    def get_difficulty(self):
        """Read current difficulty level (0=Normal, 1=NM, 2=Hell)."""
        return self._read_d2client("DifficultyLevel")

    def get_game_type(self):
        """Read game type (0=SP, 3=BNet)."""
        return self._read_d2client("GameType")

    def get_current_area(self):
        """Read the current map/area ID from D2Client."""
        return self._read_d2client("MapId")

    def get_screen_size(self):
        """Read display width and height."""
        w = self._read_d2client("ScreenSizeX")
        h = self._read_d2client("ScreenSizeY")
        return (w, h)

    def is_esc_menu_open(self):
        """Check if ESC menu is open (in-game)."""
        val = self._read_d2client("IsGameMenuOpen")
        return val is not None and val != 0

    def is_automap_open(self):
        """Check if automap is visible."""
        val = self._read_d2client("IsAutomapOpen")
        return val is not None and val != 0

    # --- Path chain validation (D2BS ClientState pattern) ---

    def _is_path_chain_valid(self, player_unit_ptr):
        """Walk PlayerUnit → pPath → pRoom1 → pRoom2 → pLevel → dwLevelNo.

        Returns (is_valid, level_no). If the chain is complete, the character
        is fully loaded in-game. If broken, it's still loading/transitioning.
        """
        if not player_unit_ptr or player_unit_ptr == 0:
            return False, 0

        # Read pPath from UnitAny
        pPath = read_dword(self.hProcess, player_unit_ptr + UNIT_OFFSETS["pPath"])
        if not pPath or pPath == 0:
            return False, 0

        # Read pRoom1 from Path
        pRoom1 = read_dword(self.hProcess, pPath + PATH_OFFSETS["pRoom1"])
        if not pRoom1 or pRoom1 == 0:
            return False, 0

        # Read pRoom2 from Room1
        pRoom2 = read_dword(self.hProcess, pRoom1 + ROOM1_OFFSETS["pRoom2"])
        if not pRoom2 or pRoom2 == 0:
            return False, 0

        # Read pLevel from Room2
        pLevel = read_dword(self.hProcess, pRoom2 + ROOM2_OFFSETS["pLevel"])
        if not pLevel or pLevel == 0:
            return False, 0

        # Read dwLevelNo from Level
        level_no = read_dword(self.hProcess, pLevel + LEVEL_OFFSETS["dwLevelNo"])
        if level_no is None or level_no == 0:
            return False, 0

        return True, level_no

    # --- High-level state detection ---

    def get_state(self):
        """Detect current game state.

        Returns one of: STATE_NULL, STATE_MENU, STATE_LOADING, STATE_IN_GAME, STATE_BUSY
        """
        player = self.get_player_unit()
        first_ctrl = self.get_first_control()

        has_player = player is not None and player != 0
        has_ctrl = first_ctrl is not None and first_ctrl != 0

        if not has_player and has_ctrl:
            return STATE_MENU
        if has_player and not has_ctrl:
            # Player exists, no controls — check path chain
            valid, _ = self._is_path_chain_valid(player)
            if valid:
                return STATE_IN_GAME
            return STATE_LOADING  # Path chain incomplete — still loading
        if has_player and has_ctrl:
            # Both exist — could be transitioning or ESC menu
            return STATE_IN_GAME
        # Neither exists
        return STATE_NULL

    def get_full_state(self):
        """Get a complete GameState snapshot.

        More expensive than get_state() but gives full context including
        OOG screen identification, controls, and path chain status.
        """
        player = self.get_player_unit() or 0
        first_ctrl = self.get_first_control() or 0
        has_player = player != 0
        has_ctrl = first_ctrl != 0

        gs = GameState(state=STATE_NULL, player_unit=player, first_control=first_ctrl)

        if has_player:
            gs.path_valid, area = self._is_path_chain_valid(player)
            if gs.path_valid:
                gs.state = STATE_IN_GAME
                gs.area_id = area
            elif has_ctrl:
                gs.state = STATE_IN_GAME  # ESC menu or panel open
                gs.area_id = self.get_current_area() or 0
            else:
                gs.state = STATE_LOADING
        elif has_ctrl:
            gs.state = STATE_MENU
            gs.controls = self.get_menu_controls()
            gs.oog_screen = self._identify_oog_screen(gs.controls)
        else:
            gs.state = STATE_NULL

        gs.difficulty = self.get_difficulty() or -1
        gs.game_type = self.get_game_type() or -1

        return gs

    def _identify_oog_screen(self, controls):
        """Identify which OOG screen we're on by inspecting control layouts.

        Uses position-based heuristics since D2 buttons use string table IDs
        (not text pointers) for labels — text at offset 0x6C is usually empty.

        Screen signatures (800x600):
          - Splash: ~5 controls, 0 buttons, has TextBox at (100,580)
          - Main Menu: ~11 controls, 7 buttons at x=264, y in [324..568]
          - Char Select: different button layout, buttons at bottom-right
          - Difficulty: 3 stacked buttons
        """
        if not controls:
            return OOG_UNKNOWN

        buttons = [c for c in controls if c.ctrl_type == CTRL_TYPE_BUTTON]
        n_buttons = len(buttons)
        n_total = len(controls)

        # Also try text-based identification (works for some versions)
        button_texts = set()
        for c in buttons:
            if c.text:
                button_texts.add(c.text.upper().strip())

        if "SINGLE PLAYER" in button_texts or "SINGLE\nPLAYER" in button_texts:
            return OOG_MAIN_MENU
        if "DELETE CHARACTER" in button_texts or "CREATE NEW CHARACTER" in button_texts:
            return OOG_CHAR_SELECT
        if "NORMAL" in button_texts and ("NIGHTMARE" in button_texts or "HELL" in button_texts):
            return OOG_DIFFICULTY

        # Position-based identification:

        # Splash: few controls, no buttons
        if n_buttons == 0 and n_total <= 6:
            return OOG_D2SPLASH

        # Main Menu: 7 buttons, buttons at x=264 with specific y values
        if n_buttons >= 6:
            menu_y_vals = {324, 366, 391, 433, 528, 568}
            btn_ys = {c.y for c in buttons}
            if len(menu_y_vals & btn_ys) >= 4:  # At least 4 matching y values
                return OOG_MAIN_MENU
            # Also check for buttons clustered around x=264
            x264_btns = sum(1 for c in buttons if 260 <= c.x <= 270)
            if x264_btns >= 5:
                return OOG_MAIN_MENU

        # Char Select: has buttons at bottom-right area (x > 500, y > 400)
        # and typically many more total controls (char list items)
        bottom_right_btns = [c for c in buttons if c.x > 500 and c.y > 400]
        if bottom_right_btns and n_total > 12:
            return OOG_CHAR_SELECT

        # Difficulty: exactly 3 buttons stacked vertically at similar x
        if n_buttons == 3:
            btn_xs = [c.x for c in buttons]
            if max(btn_xs) - min(btn_xs) < 50:  # All at similar x
                return OOG_DIFFICULTY

        # Popup/dialog: main menu controls + extra controls (popup overlay)
        if n_buttons >= 8 and n_total > 12:
            # Check if it's main menu + popup
            btn_ys = {c.y for c in buttons}
            menu_y_vals = {324, 366, 391, 433, 528, 568}
            if len(menu_y_vals & btn_ys) >= 4:
                # Has popup button(s) not at menu positions
                popup_btns = [c for c in buttons if c.y not in menu_y_vals]
                if popup_btns:
                    return OOG_MAIN_MENU  # Menu with popup — still main menu

        return OOG_UNKNOWN

    # --- Control walking ---

    def get_menu_controls(self, max_controls=200):
        """Walk the Control linked list from FirstControl.

        Returns list of Control objects.
        """
        first = self.get_first_control()
        if not first or first == 0:
            return []

        controls = []
        visited = set()
        ptr = first

        while ptr and ptr != 0 and len(controls) < max_controls:
            if ptr in visited:
                break
            visited.add(ptr)

            raw = read_process_memory(self.hProcess, ptr, CTRL_STRUCT_SIZE)
            if raw is None or len(raw) < CTRL_STRUCT_SIZE:
                break

            ctrl_type = struct.unpack_from("<I", raw, CTRL_OFFSET_TYPE)[0]
            pos_x = struct.unpack_from("<i", raw, CTRL_OFFSET_POSX)[0]
            pos_y = struct.unpack_from("<i", raw, CTRL_OFFSET_POSY)[0]
            size_x = struct.unpack_from("<I", raw, CTRL_OFFSET_SIZEX)[0]
            size_y = struct.unpack_from("<I", raw, CTRL_OFFSET_SIZEY)[0]
            disabled = struct.unpack_from("<I", raw, CTRL_OFFSET_DISABLED)[0]
            state = struct.unpack_from("<I", raw, CTRL_OFFSET_STATE)[0]
            next_ptr = struct.unpack_from("<I", raw, CTRL_OFFSET_NEXT)[0]
            text_ptr = struct.unpack_from("<I", raw, CTRL_OFFSET_TEXT)[0]

            # Read text if pointer is valid
            text = ""
            if text_ptr and 0x10000 <= text_ptr <= 0x7FFFFFFF:
                text_raw = read_process_memory(self.hProcess, text_ptr, 256)
                if text_raw:
                    try:
                        text = text_raw.decode('utf-16-le').split('\x00')[0]
                    except Exception:
                        text = ""

            controls.append(Control(
                address=ptr, ctrl_type=ctrl_type,
                x=pos_x, y=pos_y, w=size_x, h=size_y,
                state=state, text=text, next_ptr=next_ptr,
            ))
            ptr = next_ptr

        return controls

    def find_button(self, text_substr):
        """Find a button by text content (case-insensitive substring match).

        Returns (center_x, center_y) or None.
        """
        text_lower = text_substr.lower()
        for ctrl in self.get_menu_controls():
            if ctrl.is_button and text_lower in ctrl.text.lower():
                return ctrl.center
        return None

    def is_in_game(self):
        """Check if a character is loaded in-game."""
        return self.get_state() == STATE_IN_GAME

    def is_loading(self):
        """Check if game is in loading state (player exists, path chain incomplete)."""
        return self.get_state() == STATE_LOADING

    def dump_controls(self):
        """Print all current controls (for debugging screen identification)."""
        controls = self.get_menu_controls()
        if not controls:
            print("  No controls (not in menu state)")
            return
        print(f"  {len(controls)} controls:")
        for c in controls:
            type_name = {1: "List", 2: "Image", 4: "TextBox",
                         5: "Scrollbar", 6: "Button", 7: "List2"}.get(c.ctrl_type, f"?{c.ctrl_type}")
            disabled = " [DISABLED]" if c.is_disabled else ""
            text_str = f' "{c.text}"' if c.text else ""
            print(f"    {type_name:10} ({c.x},{c.y}) {c.w}x{c.h}{disabled}{text_str}")


class D2Input:
    """Sends input to a Diablo II game window."""

    def __init__(self, hwnd=None, hProcess=None, dll_bases=None, use_sendinput=False):
        """Provide hwnd directly, or hProcess+dll_bases to auto-detect.

        Args:
            use_sendinput: if True, click() uses SendInput instead of PostMessage.
                          Requires foreground window but works with DirectDraw.
        """
        self.hwnd = hwnd
        self.use_sendinput = use_sendinput
        if self.hwnd is None and hProcess and dll_bases:
            reader = D2StateReader(hProcess, dll_bases)
            self.hwnd = reader.get_window_handle()
        if self.hwnd is None:
            # Try various window titles as fallback
            for title in ["Diablo II", "Diablo II - ProjectD2", "Project Diablo 2"]:
                self.hwnd = user32.FindWindowW(None, title)
                if self.hwnd:
                    break
        if self.hwnd is None and hProcess:
            # Last resort: find window by PID
            self.hwnd = self._find_window_by_pid(hProcess)
        if self.hwnd:
            if not isinstance(self.hwnd, wt.HWND):
                self.hwnd = wt.HWND(self.hwnd)

    @staticmethod
    def _find_window_by_pid(hProcess):
        """Find the main window for a process by its handle."""
        pid = wt.DWORD()
        k32.GetProcessId.restype = wt.DWORD
        target_pid = k32.GetProcessId(hProcess)
        if not target_pid:
            return None

        result = [None]

        @ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
        def _enum_cb(hwnd, _lParam):
            w_pid = wt.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(w_pid))
            if w_pid.value == target_pid:
                # Check if it's a visible top-level window
                if user32.IsWindowVisible(hwnd):
                    result[0] = hwnd
                    return False  # stop enumeration
            return True

        user32.EnumWindows(_enum_cb, 0)
        if result[0]:
            print(f"  [input] Found window by PID {target_pid}: 0x{result[0]:X}")
        return result[0]

    def _client_to_screen(self, x, y):
        """Convert client-area coords to screen coords."""
        pt = wt.POINT(x, y)
        user32.ClientToScreen(self.hwnd, ctypes.byref(pt))
        return pt.x, pt.y

    def click(self, x, y, delay=0.1, method=None):
        """Send a click at game coordinates (800x600 space).

        Args:
            method: 'postmessage', 'sendinput', 'helper', or None (auto).
                    Auto uses PostMessage for menus, SendInput for in-game.
        """
        if not self.hwnd:
            return False

        if method == 'postmessage' or method is None:
            return self._click_postmessage(x, y, delay=delay)
        elif method == 'helper':
            return self._click_via_helper(x, y)
        else:
            return self._click_sendinput_direct(x, y)

    def _click_postmessage(self, game_x, game_y, delay=0.1):
        """Click via PostMessage with client pixel coordinate mapping.

        Works for D2 menus (OOG screens). D2BS uses this approach:
        PostMessage(hwnd, WM_LBUTTONDOWN, 0, x|(y<<16)) with wParam=0.
        lParam uses client pixel coords, not game coords.
        """
        if not self.hwnd:
            return False

        # Map game coords (800x600) to client pixel coords
        rect = wt.RECT()
        user32.GetClientRect(self.hwnd, ctypes.byref(rect))
        cw, ch = rect.right, rect.bottom

        px = int(game_x * cw / 800)
        py = int(game_y * ch / 600)
        lparam = px | (py << 16)

        user32.PostMessageW(self.hwnd, WM_LBUTTONDOWN, 0, lparam)
        time.sleep(delay)
        user32.PostMessageW(self.hwnd, WM_LBUTTONUP, 0, lparam)
        return True

    def _click_via_helper(self, game_x, game_y):
        """Send click via input_helper.py subprocess (works under debugger)."""
        import subprocess
        import os
        helper = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "input_helper.py")
        # Extract integer HWND value from ctypes HWND
        if hasattr(self.hwnd, 'value'):
            hwnd_int = self.hwnd.value
        elif isinstance(self.hwnd, int):
            hwnd_int = self.hwnd
        else:
            hwnd_int = ctypes.cast(self.hwnd, ctypes.c_void_p).value or 0
        if not hwnd_int:
            return False
        try:
            result = subprocess.run(
                ["python", helper, str(hwnd_int), str(game_x), str(game_y)],
                capture_output=True, text=True, timeout=10,
            )
            return result.returncode == 0
        except Exception as e:
            print(f"  [input] Helper failed: {e}")
            return False

    def press_key(self, vk_code, delay=0.05):
        """Send a key press via PostMessage."""
        if not self.hwnd:
            return False
        user32.PostMessageW(self.hwnd, WM_KEYDOWN, vk_code, 0)
        time.sleep(delay)
        user32.PostMessageW(self.hwnd, WM_KEYUP, vk_code, 0)
        return True

    def _click_sendinput_direct(self, game_x, game_y):
        """Click at game coords using SendInput with DPI-aware coordinate mapping."""
        if not self.hwnd:
            return False

        # Map game coords to screen coords
        rect = wt.RECT()
        user32.GetClientRect(self.hwnd, ctypes.byref(rect))
        pt = wt.POINT(0, 0)
        user32.ClientToScreen(self.hwnd, ctypes.byref(pt))
        cw, ch = rect.right, rect.bottom

        sx = pt.x + int(game_x * cw / 800)
        sy = pt.y + int(game_y * ch / 600)

        screen_w = user32.GetSystemMetrics(0)
        screen_h = user32.GetSystemMetrics(1)
        abs_x = int(sx * 65535 / screen_w)
        abs_y = int(sy * 65535 / screen_h)

        # Bring window to foreground
        user32.SetForegroundWindow(self.hwnd)
        time.sleep(0.2)

        class MOUSEINPUT(ctypes.Structure):
            _fields_ = [
                ("dx", ctypes.c_long), ("dy", ctypes.c_long),
                ("mouseData", wt.DWORD), ("dwFlags", wt.DWORD),
                ("time", wt.DWORD), ("dwExtraInfo", ctypes.POINTER(ctypes.c_ulong)),
            ]

        class INPUT(ctypes.Structure):
            _fields_ = [("type", wt.DWORD), ("mi", MOUSEINPUT)]

        inp = INPUT()
        inp.type = 0  # INPUT_MOUSE

        # Move
        inp.mi.dx = abs_x
        inp.mi.dy = abs_y
        inp.mi.dwFlags = 0x0001 | 0x8000  # MOVE | ABSOLUTE
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
        time.sleep(0.15)

        # Click down
        inp.mi.dwFlags = 0x0002  # LEFTDOWN
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
        time.sleep(0.05)

        # Click up
        inp.mi.dwFlags = 0x0004  # LEFTUP
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
        return True

    def click_sendinput(self, screen_x, screen_y, delay=0.05):
        """Fallback: SendInput with absolute screen coordinates.

        Requires the window to be in the foreground.
        """
        if not self.hwnd:
            return False

        # Bring window to front
        user32.SetForegroundWindow(self.hwnd)
        time.sleep(0.1)

        # Convert to absolute coordinates (0-65535 range)
        sx = ctypes.windll.user32.GetSystemMetrics(0)
        sy = ctypes.windll.user32.GetSystemMetrics(1)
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

        # Move
        inp = INPUT()
        inp.type = 0  # INPUT_MOUSE
        inp.mi.dx = abs_x
        inp.mi.dy = abs_y
        inp.mi.dwFlags = 0x0001 | 0x8000  # MOUSEEVENTF_MOVE | ABSOLUTE
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
        time.sleep(delay)

        # Click down
        inp.mi.dwFlags = 0x0002  # MOUSEEVENTF_LEFTDOWN
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
        time.sleep(delay)

        # Click up
        inp.mi.dwFlags = 0x0004  # MOUSEEVENTF_LEFTUP
        user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(inp))
        return True


class D2Navigator:
    """High-level menu automation for Diablo II.

    Uses D2StateReader to detect current screen, then sends appropriate clicks
    to navigate through menus. All coordinates are in 800x600 game space.
    """

    # Button click coordinates for 800x600 game resolution.
    # NOTE: These are empirically determined click targets, NOT the control
    # struct center coordinates. D2 uses DirectInput for mouse input, and the
    # hit regions don't always match the control struct positions exactly.
    # Verified working coordinates from navigate_then_debug.py testing.
    COORDS_800x600 = {
        "single_player": (490, 294),    # Verified working
        "other_multiplayer": (400, 403),
        "exit": (400, 450),
        # Char select
        "first_char_slot": (137, 224),   # center of first char TextBox
        "second_char_slot": (137, 317),  # center of second char TextBox
        "third_char_slot": (137, 410),   # center of third char TextBox
        "ok_char_select": (627, 537),    # From test_full_nav.py (worked for difficulty)
        "delete_char": (117, 558),
        "create_new_char": (317, 558),
        # Difficulty select
        "normal": (400, 290),
        "nightmare": (400, 329),
        "hell": (400, 372),
    }

    def __init__(self, state, inp):
        """
        Args:
            state: D2StateReader instance
            inp: D2Input instance
        """
        self.state = state
        self.input = inp

    def wait_for_state(self, target_state, timeout=30, poll_interval=0.5):
        """Poll get_state() until target reached or timeout.

        Args:
            target_state: STATE_* constant or list of acceptable states

        Returns True if target state reached, False on timeout.
        """
        if isinstance(target_state, str):
            target_state = [target_state]
        deadline = time.time() + timeout
        while time.time() < deadline:
            current = self.state.get_state()
            if current in target_state:
                return True
            time.sleep(poll_interval)
        return False

    def wait_for_screen(self, target_screen, timeout=30, poll_interval=0.5):
        """Wait until a specific OOG screen is detected.

        Args:
            target_screen: OOG_* constant or list of acceptable screens

        Returns the detected screen or None on timeout.
        """
        if isinstance(target_screen, str):
            target_screen = [target_screen]
        deadline = time.time() + timeout
        while time.time() < deadline:
            gs = self.state.get_full_state()
            if gs.state == STATE_MENU and gs.oog_screen in target_screen:
                return gs.oog_screen
            time.sleep(poll_interval)
        return None

    def _click(self, coord_key, delay=1.0):
        """Click a coordinate by key name."""
        coords = self.COORDS_800x600[coord_key]
        self.input.click(*coords, delay=0.1)
        time.sleep(delay)

    def _click_button_or_coords(self, text_substr, fallback_key, delay=1.0):
        """Try to find a button by text, fall back to hardcoded coords."""
        pos = self.state.find_button(text_substr)
        if pos:
            print(f"  [nav] Found '{text_substr}' button at {pos}")
            self.input.click(*pos, delay=0.1)
        else:
            coords = self.COORDS_800x600[fallback_key]
            print(f"  [nav] Button '{text_substr}' not found, using fallback {coords}")
            self.input.click(*coords, delay=0.1)
        time.sleep(delay)

    def navigate_to_game(self, char_name=None, difficulty="normal", timeout=90):
        """Full automation: main menu -> single player -> select char -> enter game.

        Uses memory-based state detection to reliably navigate through each screen.
        Does NOT use timing — waits for actual state transitions.

        Args:
            char_name: character name to select (None = first char slot)
            difficulty: "normal", "nightmare", or "hell"
            timeout: overall timeout in seconds

        Returns GameState on success, None on failure.
        """
        deadline = time.time() + timeout

        # Step 1: Wait for MENU state
        print("[nav] Waiting for menu...")
        if not self.wait_for_state(STATE_MENU, timeout=min(30, timeout)):
            print("[nav] ERROR: Timed out waiting for MENU")
            return None

        time.sleep(0.5)

        # Step 2: Identify which menu screen we're on
        gs = self.state.get_full_state()
        print(f"[nav] Current: {gs}")

        # Step 3: Navigate through screens using state detection
        # Use timeout-based loop instead of iteration count to avoid
        # burning through iterations during long NULL transitions
        null_count = 0
        while time.time() < deadline:

            gs = self.state.get_full_state()

            if gs.state == STATE_IN_GAME:
                area = gs.area_id
                print(f"[nav] SUCCESS: In-game, area={area}")
                return gs

            if gs.state == STATE_LOADING:
                print(f"[nav] Loading...")
                # Return immediately — caller (late-attach) handles loading
                return gs

            if gs.state == STATE_NULL:
                null_count += 1
                if null_count % 10 == 1:
                    print(f"[nav] NULL state — transitioning...")
                if null_count > 20:
                    # Been in NULL for 20+ seconds — return so caller can handle
                    print(f"[nav] Extended NULL state — returning to caller")
                    return gs
                time.sleep(1.0)
                continue
            null_count = 0

            # MENU state — identify and act
            screen = gs.oog_screen

            if screen == OOG_MAIN_MENU:
                print("[nav] At MAIN MENU — clicking Single Player")
                self._click("single_player")
                time.sleep(1.5)

            elif screen == OOG_CHAR_SELECT:
                # D2 buttons use string table IDs — can't find by text.
                # Always click first char slot, then OK.
                print("[nav] At CHAR SELECT — clicking first slot + OK")
                self._click("first_char_slot", delay=0.5)
                time.sleep(0.5)
                self._click("ok_char_select")
                # Rapid poll to catch exact transition
                for _p in range(20):
                    time.sleep(0.2)
                    _gs = self.state.get_full_state()
                    _nc = len(_gs.controls) if _gs.controls else 0
                    _nb = sum(1 for c in _gs.controls if c.ctrl_type == 6) if _gs.controls else 0
                    if _p == 0 or _gs.state != gs.state or _gs.oog_screen != gs.oog_screen:
                        print(f"[nav]   +{_p*0.2:.1f}s: state={_gs.state} screen={_gs.oog_screen} "
                              f"ctrls={_nc} btns={_nb}")
                    if _gs.oog_screen == "OOG_DIFFICULTY":
                        break
                    if _gs.state in (STATE_LOADING, STATE_IN_GAME):
                        break

            elif screen == OOG_DIFFICULTY:
                diff_key = difficulty.lower()
                if diff_key not in self.COORDS_800x600:
                    diff_key = "normal"
                print(f"[nav] At DIFFICULTY SELECT — clicking {diff_key}")
                self._click(diff_key)
                time.sleep(2.0)

            elif screen == OOG_D2SPLASH:
                print("[nav] At SPLASH — waiting for auto-dismiss...")
                # D2 splash auto-advances after a few seconds.
                # Do NOT send ESC — it exits the game!
                # A gentle click or Space might help but splash often just needs time.
                self.input.click(400, 300, delay=0.1)
                self.input.press_key(0x20)  # Space
                time.sleep(3.0)

            else:
                # Unknown menu screen — dump controls for debugging
                # Do NOT send ESC — it exits the game from most OOG screens!
                print(f"[nav] Unknown screen: {screen}")
                self.state.dump_controls()
                time.sleep(2.0)

        print("[nav] ERROR: Navigation timeout reached")
        return None

    def wait_for_in_game(self, timeout=60, loading_timeout=30):
        """Wait for the game to fully load (path chain valid).

        Distinguishes between LOADING (normal, still progressing) and
        FROZEN (loading started but took too long — likely stuck).

        Returns:
            GameState if successfully in-game
            None if timeout (with diagnostic info printed)
        """
        deadline = time.time() + timeout
        loading_start = None

        while time.time() < deadline:
            gs = self.state.get_full_state()

            if gs.state == STATE_IN_GAME and gs.path_valid:
                elapsed = time.time() - (loading_start or time.time())
                print(f"[nav] Game loaded! Area={gs.area_id} (load time: {elapsed:.1f}s)")
                return gs

            if gs.state == STATE_LOADING:
                if loading_start is None:
                    loading_start = time.time()
                    print("[nav] Loading started...")
                load_elapsed = time.time() - loading_start
                if load_elapsed > loading_timeout:
                    print(f"[nav] FREEZE DETECTED: Loading for {load_elapsed:.0f}s "
                          f"(timeout={loading_timeout}s)")
                    print(f"[nav] PlayerUnit=0x{gs.player_unit:08X}, "
                          f"path_valid={gs.path_valid}")
                    return None

            time.sleep(0.5)

        print(f"[nav] Timeout waiting for in-game. Last state: {self.state.get_full_state()}")
        return None
