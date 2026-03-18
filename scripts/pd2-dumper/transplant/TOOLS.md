# PD2 Transplant Tools Reference

Complete catalog of debugging, analysis, and automation tools for the PD2-to-vanilla DLL transplant project.

**Base directory**: `scripts/pd2-dumper/transplant/`

---

## Quick-Reference Workflows

### 1. One-Command Test Cycle (Recommended)

```bash
# Full cycle: kill old → deploy latest → launch → navigate → verify → cleanup
python test_harness.py

# With debugger for crash/freeze capture
python test_harness.py --debugger

# Test specific character
python test_harness.py --char Vin --difficulty normal

# Deploy specific snapshot
python test_harness.py --snapshot 20260312_223300

# Skip deploy, just test current DLLs
python test_harness.py --no-deploy --debugger
```

### 2. Manual Iteration Cycle

```bash
python -m transplant_v2                                          # 1. Build
python snapshot_deploy.py snapshot --label "description"         # 2. Snapshot
python snapshot_deploy.py deploy --game-dir C:\Diablo2\ProjectD2 # 3. Deploy
python game_manager.py kill                                      # 4. Kill old
python test_harness.py --no-deploy                               # 5. Test
```

### 3. Debug a Crash

```bash
# Launch under debugger, navigate, catch crash with full context
python test_harness.py --debugger --char Vin --timeout 120

# Legacy: crash_analyze with data diffs
python crash_analyze.py --late-attach --navigate --char-name Vin \
    --good-dumps C:\tmp\pd2_data_dumps \
    --game-dir C:\Diablo2\ProjectD2
```

### 4. Capture Ground Truth Dumps

```bash
# OpenCV-guided navigation + control loop + PostMessage input
python C:\tmp\navigate_and_dump_v2.py \
    --game-dir C:\Diablo2\ProjectD2_backup \
    --output-dir C:\tmp\pd2_ground_truth_v2
```

### 5. Side-by-Side Comparison

```bash
python dual_launch.py --navigate-input \
    --pd2-dir C:\Diablo2\ProjectD2_backup \
    --transplant-dir C:\Diablo2\ProjectD2

python mem_diff.py --pid1 <PD2_PID> --pid2 <TP_PID> \
    --all-dlls --rebase --output diff.json
```

### 6. Monitor Running Game

```bash
# Real-time game state polling
python test_harness.py --monitor

# Dump current screen controls (for debugging navigation)
python test_harness.py --dump-controls
```

---

## Game State Detection

### Architecture (D2BS ClientState Pattern)

Game state is detected by reading process memory — no injection needed.
The pattern comes from D2BS (Diablo 2 Bot System), the engine behind kolbot/d2jsp automation.

**Two key memory reads determine everything:**

| Read | DLL + Offset | Meaning |
|------|-------------|---------|
| `PlayerUnit` | D2CLIENT + 0x11BBFC | Pointer to player's UnitAny struct |
| `FirstControl` | D2WIN + 0x214A0 | Head of UI control linked list |

**State logic:**

```
PlayerUnit = NULL, FirstControl != NULL  →  MENU (walk controls to identify which screen)
PlayerUnit != NULL, path chain valid     →  IN_GAME
PlayerUnit != NULL, path chain broken    →  LOADING (or FROZEN if too long)
Both NULL                                →  NULL (transitioning)
```

**Path chain validation** (distinguishes LOADING from IN_GAME):
```
PlayerUnit → pPath(+0x2C) → pRoom1(+0x1C) → pRoom2(+0x18) → pLevel(+0x10) → dwLevelNo(+0x1D0)
```
If the chain is complete and dwLevelNo > 0, the character is fully loaded.

**OOG screen identification** (which menu are we on):
Walk the FirstControl linked list, inspect button texts:
- Has "SINGLE PLAYER" → Main Menu
- Has "DELETE CHARACTER" / "CREATE NEW CHARACTER" → Character Select
- Has "NORMAL" + "NIGHTMARE" → Difficulty Select

### Implementation

```python
from d2_auto import D2StateReader, D2Input, D2Navigator

# Create reader from process handle + module bases
reader = D2StateReader(hProcess, dll_bases)

# Simple state check
state = reader.get_state()       # "MENU", "IN_GAME", "LOADING", "NULL"

# Full state snapshot with screen identification
gs = reader.get_full_state()     # GameState object
print(gs.state)                  # "MENU"
print(gs.oog_screen)             # "OOG_MAIN_MENU"
print(gs.controls)               # [Control(...), ...]

# Loading/freeze detection
if gs.state == "LOADING":
    print(f"Loading... path_valid={gs.path_valid}")
if gs.is_frozen:
    print("FROZEN: player exists but path chain broken")

# Dump controls for debugging
reader.dump_controls()
```

### Key D2 1.13c Memory Offsets

All offsets are added to the DLL's loaded base address.

**D2CLIENT.dll — Player & Game State:**

| Offset | Name | Description |
|--------|------|-------------|
| `0x11BBFC` | PlayerUnit | UnitAny* — NULL when not in game |
| `0x11C394` | GameType | 0=Single Player, 3=Battle.net |
| `0x11C390` | DifficultyLevel | 0=Normal, 1=Nightmare, 2=Hell |
| `0x11C3BC` | MapId | Current area/level ID |
| `0x11C414` | ScreenOpenMode | Which panel is open |
| `0xFADA4` | IsGameMenuOpen | ESC menu visible |
| `0xFADA8` | IsAutomapOpen | Automap toggle |
| `0xDBC48` | ScreenSizeX | Display width |
| `0xDBC4C` | ScreenSizeY | Display height |
| `0x11B828` | MouseX_InGame | In-game mouse X |
| `0x11B824` | MouseY_InGame | In-game mouse Y |

**D2CLIENT.dll — Functions (callable offsets):**

| Offset | Name | Signature |
|--------|------|-----------|
| `0x63DD0` | GetPlayerUnit | `UnitAny* __stdcall()` |
| `0x62D00` | ClickMap | `void __fastcall(x, y, type, ?)` — direct game click |
| `0x4DCD0` | GetDifficulty | `int __stdcall()` |
| `0x4DD60` | ExitGame | `void __stdcall()` |
| `0x538D0` | GetUiVar | `BOOL __fastcall(int varno)` |
| `0x9E3A0` | PrintGameString | `void(wchar_t*, int color)` |

**D2WIN.dll:**

| Offset | Name | Description |
|--------|------|-------------|
| `0x214A0` | FirstControl | Control* — head of UI control linked list |
| `0x214B0` | FocusedControl | Control* — currently focused control |
| `0x21488` | MouseX_Menu | Mouse X in menus |
| `0x2148C` | MouseY_Menu | Mouse Y in menus |

**D2GFX.dll:**

| Offset | Name | Description |
|--------|------|-------------|
| `0x11264` | WindowHandle | HWND |
| `0x1125C` | IsWindowed | 0=fullscreen, 1=windowed |
| `0x11258` | VideoMode | 1=SW, 2=DDraw, 3=Glide, 4=OGL, 5=D3D |
| `0x11260` | ResolutionMode | 0=640x480, 1=800x600 |

**Offset Sources:**
- [Diablo-II-Address-Table 1.13C](https://github.com/mir-diablo-ii-tools/Diablo-II-Address-Table/blob/master/1.13C.txt)
- [D2BS D2Ptrs.h](https://github.com/noah-/d2bs/blob/master/D2Ptrs.h)
- [DiabloInterface](https://github.com/DiabloRun/DiabloInterface)

### Struct Layouts

**UnitAny (player unit):**

| Offset | Field | Type |
|--------|-------|------|
| `0x00` | dwType | DWORD (0=Player) |
| `0x04` | dwTxtFileNo | DWORD |
| `0x08` | dwUnitId | DWORD |
| `0x2C` | pPath | Path* |
| `0x60` | pInventory | Inventory* |

**Path → Room chain:**

| Struct | Offset | Field | Type |
|--------|--------|-------|------|
| Path | `0x00` | xPos | WORD |
| Path | `0x02` | yPos | WORD |
| Path | `0x1C` | pRoom1 | Room1* |
| Room1 | `0x18` | pRoom2 | Room2* |
| Room2 | `0x10` | pLevel | Level* |
| Level | `0x1D0` | dwLevelNo | DWORD |

**Control (UI element):**

| Offset | Field | Type |
|--------|-------|------|
| `0x00` | dwType | DWORD (1=EditBox, 4=TextBox, 6=Button) |
| `0x04` | dwPosX | DWORD |
| `0x08` | dwPosY | DWORD |
| `0x0C` | dwSizeX | DWORD |
| `0x10` | dwSizeY | DWORD |
| `0x24` | dwState | DWORD (bit 2 = disabled) |
| `0x2C` | pNext | Control* (linked list next) |
| `0x6C` | wText | wchar_t* (button text) |

---

## Input Methods — Priority Order

### 1. PostMessage (PRIMARY — no focus needed)

Send WM_LBUTTONDOWN/UP directly to the game's message queue. Works with both
PD2 and vanilla D2 menus. The user can work in other windows while tests run.

```python
from d2_auto import D2Input

inp = D2Input(hwnd=hwnd)
inp.click(400, 300)          # Click at 800x600 game coordinates
inp.press_key(0x1B)          # Press ESC
```

**Key points:**
- `wParam = 0` for mouse messages (D2BS proven pattern)
- Coordinates are in 800x600 game space — DPI scaling is automatic
- 100ms delays between move/down/up for D2's message loop
- Re-reads `GetClientRect` before each click for current window size

### 2. Memory-Based Navigation (state-driven, most reliable)

Uses D2StateReader to detect current screen, then clicks appropriate buttons.
No timing assumptions — waits for actual state transitions.

```python
from d2_auto import D2StateReader, D2Input, D2Navigator

reader = D2StateReader(hProcess, dll_bases)
inp = D2Input(hwnd=hwnd)
nav = D2Navigator(reader, inp)

# Full automation: menu → single player → char select → enter game
result = nav.navigate_to_game(char_name="Vin", difficulty="normal")
if result and result.state == "IN_GAME":
    print(f"In-game! Area={result.area_id}")
```

### 3. SendInput via input_helper.py (FALLBACK)

Requires foreground focus but works with DirectDraw. Used as subprocess when
the main process is a debugger (which can't get foreground focus).

```bash
python input_helper.py <hwnd> <game_x> <game_y> [game_w] [game_h]
```

```python
import subprocess
subprocess.run(["python", "input_helper.py", str(hwnd), "400", "300"])
```

### 4. OpenCV Vision (discovery, not primary)

Captures the game window and identifies interactive elements visually.
Used for building initial coordinate maps and debugging.

```python
from game_vision import capture_window, detect_screen_state
img = capture_window(hwnd)
state, info = detect_screen_state(img)
```

---

## Tool Catalog

### Core Automation

| Tool | Description | Usage |
|------|-------------|-------|
| **test_harness.py** | One-command test cycle: kill → deploy → launch → navigate → verify | `python test_harness.py --debugger --char Vin` |
| **d2_auto.py** | Game state detection + input + navigation (D2BS pattern) | `from d2_auto import D2StateReader, D2Navigator` |
| **game_manager.py** | List/kill/launch D2 instances | `python game_manager.py kill` |
| **input_helper.py** | SendInput click subprocess (foreground focus) | `python input_helper.py <hwnd> <x> <y>` |
| **snapshot_deploy.py** | Snapshot/deploy/list transplanted DLLs | `python snapshot_deploy.py deploy` |

### Debugging & Analysis

| Tool | Description | Usage |
|------|-------------|-------|
| **crash_analyze.py** | Enhanced crash handler with auto-diff | `python crash_analyze.py --late-attach` |
| **dump_dll_data.py** | Ground truth .data section dumper | `python dump_dll_data.py --late-attach --navigate` |
| **mem_diff.py** | Live memory differ between instances | `python mem_diff.py --pid1 X --pid2 Y` |
| **dual_launch.py** | Side-by-side PD2 + transplant comparison | `python dual_launch.py --navigate-input` |
| **dbg_common.py** | Shared debugging primitives, D2 offsets, ctypes structs | `from dbg_common import ...` |

### Navigation & Vision

| Tool | Description | Usage |
|------|-------------|-------|
| **navigate_and_dump_v2.py** | OpenCV-guided nav + PostMessage + dump | `python C:\tmp\navigate_and_dump_v2.py` |
| **game_vision.py** | Screen capture + state detection (OpenCV) | `from game_vision import detect_screen_state` |
| **visual_navigate.py** | Visual debugger with dual input methods | `python visual_navigate.py` |
| **safe_navigate.py** | Battle.net-aware navigation | `python safe_navigate.py` |
| **click_calibrate.py** | Interactive click coordinate calibration | `python click_calibrate.py` |

### Support

| Tool | Description | Usage |
|------|-------------|-------|
| **screenshot_helper.py** | Periodic screenshot capture | `python screenshot_helper.py` |
| **bootstrap_d2_offsets.py** | RE-KB initialization with D2 offsets | `python bootstrap_d2_offsets.py` |
| **analyze_hooks.py** | Hook catalog processing | `python analyze_hooks.py` |
| **ttd_record.py** | WinDbg Time Travel Debugging recording | `python ttd_record.py` |

---

## dbg_common.py — Shared Foundation

Central module providing all shared primitives. Import from here instead of
reimplementing across tools.

### Constants

```python
from dbg_common import (
    # Debug event codes
    EXCEPTION_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT,
    # Exception codes
    EXCEPTION_ACCESS_VIOLATION, EXCEPTION_BREAKPOINT,
    # Continue codes
    DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED,
    # D2 memory offsets
    D2_OFFSETS,        # Dict of {dll: {name: offset}}
    UI_VARS,           # UI variable IDs for GetUiVar
    OOG_SCREENS,       # Out-of-game screen enum
    CTRL_OFFSETS,      # Control struct field offsets
    UNIT_OFFSETS,      # UnitAny struct offsets
    PATH_OFFSETS,      # Path struct offsets
    ROOM1_OFFSETS, ROOM2_OFFSETS, LEVEL_OFFSETS,
)
```

### Functions

```python
from dbg_common import (
    # Process launch
    launch_under_debugger,      # Launch with DEBUG_ONLY_THIS_PROCESS
    enable_debug_privilege,     # SeDebugPrivilege for attach

    # Memory access
    read_process_memory,        # Read N bytes → bytes or None
    write_process_memory,       # Write bytes → bool
    read_dword,                 # Read 32-bit DWORD → int or None
    read_pointer,               # Alias for read_dword

    # DLL resolution
    resolve_dll_name,           # LOAD_DLL_DEBUG_INFO → basename str
    resolve_module,             # Address → (module_name, offset)

    # Thread context (WOW64)
    get_thread_context_32,      # → WOW64_CONTEXT or None
    set_thread_context_32,      # → bool
    open_thread,                # → handle or None

    # PE sections
    get_sections_from_process,  # → [Section, ...]
    get_data_sections_from_process,  # → [Section, ...] (READ, not EXEC)

    # Breakpoints
    set_api_breakpoint,         # Set 0xCC on export → Breakpoint
    restore_breakpoint,         # Restore original byte

    # RE-KB integration
    kb_available, kb_store_note, kb_store_function,
    kb_store_struct, kb_search,

    # Knowledge Integration
    ki_available, ki_push_function_analysis,
    ki_push_crash_insight, ki_get_function_insights,
)
```

### ctypes Structures

```python
from dbg_common import (
    STARTUPINFO, PROCESS_INFORMATION,
    DEBUG_EVENT, DEBUG_EVENT_UNION,
    EXCEPTION_RECORD, EXCEPTION_DEBUG_INFO,
    LOAD_DLL_DEBUG_INFO, EXIT_PROCESS_DEBUG_INFO,
    WOW64_CONTEXT,
    Section, Breakpoint,
)
```

---

## d2_auto.py — Game Automation Library

Three-layer architecture:

### D2StateReader — Memory-Based State Detection

```python
reader = D2StateReader(hProcess, {"D2Client.dll": 0x6FAB0000, ...})

# Core reads
player = reader.get_player_unit()    # UnitAny* or 0
ctrl = reader.get_first_control()    # Control* or 0
hwnd = reader.get_window_handle()    # HWND
diff = reader.get_difficulty()       # 0/1/2
area = reader.get_current_area()     # Level number

# State detection
state = reader.get_state()           # "MENU" / "IN_GAME" / "LOADING" / "NULL"
gs = reader.get_full_state()         # GameState with OOG screen + controls

# Menu inspection
controls = reader.get_menu_controls()  # [Control, ...]
pos = reader.find_button("SINGLE PLAYER")  # (x, y) or None
reader.dump_controls()               # Print all controls to stdout
```

### D2Input — Input Injection

```python
inp = D2Input(hwnd=hwnd)                    # PostMessage mode
inp = D2Input(hwnd=hwnd, use_sendinput=True) # SendInput mode

inp.click(400, 300)        # Click at 800x600 game coords (DPI-aware)
inp.press_key(0x1B)        # Press ESC
```

### D2Navigator — High-Level Menu Automation

```python
nav = D2Navigator(reader, inp)

# Full navigation (state-driven, no timing assumptions)
gs = nav.navigate_to_game(char_name="Vin", difficulty="normal", timeout=90)

# Wait for specific states
nav.wait_for_state("IN_GAME", timeout=30)
nav.wait_for_screen("OOG_CHAR_SELECT", timeout=15)

# Loading/freeze detection
gs = nav.wait_for_in_game(timeout=60, loading_timeout=30)
if gs is None:
    print("FREEZE or timeout during loading")
```

---

## test_harness.py — Unified Test Runner

One-command test cycle integrating all tools:

```
kill old → deploy DLLs → launch game → navigate to game → verify → cleanup
```

### Commands

```bash
# Full cycle with latest snapshot
python test_harness.py

# Full cycle under debugger (crash/freeze capture)
python test_harness.py --debugger

# Specific character and difficulty
python test_harness.py --char Vin --difficulty normal

# Deploy specific snapshot
python test_harness.py --snapshot 20260312_223300

# Skip deploy, test current DLLs
python test_harness.py --no-deploy

# Keep game running after test
python test_harness.py --keep-running

# Monitor running game state
python test_harness.py --monitor

# Debug screen detection
python test_harness.py --dump-controls
```

### Normal Mode (--no-debugger, default)

1. Kills existing Game.exe instances
2. Deploys DLLs from latest snapshot
3. Launches Game.exe normally (subprocess)
4. Reads module bases via CreateToolhelp32Snapshot
5. Creates D2StateReader + D2Navigator
6. Navigates: Main Menu → Single Player → Char Select → Difficulty → Enter Game
7. Monitors stability for 15 seconds
8. Reports success/failure
9. Cleans up

### Debugger Mode (--debugger)

1-2: Same as normal
3. Launches Game.exe with DEBUG_ONLY_THIS_PROCESS
4. Runs debug event loop — processes DLL loads, exceptions
5. On MENU: triggers D2Navigator
6. Monitors for crashes (ACCESS_VIOLATION) or freeze (loading timeout)
7. On crash: captures registers (WOW64_CONTEXT), stack, module info
8. On freeze: enumerates threads, captures all EIPs, code bytes
9. Reports detailed diagnostics
10. Cleans up

### Outcomes

| Outcome | Meaning |
|---------|---------|
| `in_game` | Successfully entered game and stable |
| `crash` | Access violation during loading |
| `crash_in_game` | Crash after entering game (stability check) |
| `freeze` | Loading stuck (exceeded loading_timeout) |
| `exit` | Process exited cleanly |
| `exit_in_game` | Process exited while in-game |
| `timeout` | Overall timeout exceeded |

---

## Game Input — Technical Details

### Coordinate System

- Game runs at **800x600** logical resolution
- Dev machine DPI: 1.25x → client area is 1000x750 physical pixels
- `D2Input.click()` accepts 800x600 game coordinates and scales automatically
- Scaling: `pixel_x = game_x * client_width / 800`

### PostMessage Details

```python
# D2BS proven pattern: wParam=0, not MK_LBUTTON
WM_MOUSEMOVE    = 0x0200   # Move cursor first
WM_LBUTTONDOWN  = 0x0201   # Mouse down
WM_LBUTTONUP    = 0x0202   # Mouse up

# lParam encodes pixel coordinates: (y << 16) | x
lparam = (pixel_y << 16) | (pixel_x & 0xFFFF)

PostMessageW(hwnd, WM_MOUSEMOVE, 0, lparam)
sleep(0.1)
PostMessageW(hwnd, WM_LBUTTONDOWN, 0, lparam)
sleep(0.1)
PostMessageW(hwnd, WM_LBUTTONUP, 0, lparam)
```

### Button Coordinates (800x600)

| Button | (x, y) | Screen |
|--------|--------|--------|
| Single Player | (400, 245) | Main Menu |
| Other Multiplayer | (400, 286) | Main Menu |
| Exit | (400, 450) | Main Menu |
| First char slot | (160, 180) | Char Select |
| OK (enter game) | (627, 537) | Char Select |
| Normal | (400, 290) | Difficulty |
| Nightmare | (400, 329) | Difficulty |
| Hell | (400, 372) | Difficulty |

---

## Reference: External Automation Tools

Research into how D2 automation frameworks solve input and state detection:

### D2BS (Diablo 2 Bot System)

The gold standard for D2 automation. Injects a DLL with SpiderMonkey JS engine.

- **State detection**: `ClientState()` reads PlayerUnit + FirstControl — same pattern we use
- **Screen identification**: `getLocation()` walks Control linked list, identifies 44 OOG screens
- **Input**: Calls `D2CLIENT_ClickMap()` directly — no window messages needed
- **Repos**: [noah-/d2bs](https://github.com/noah-/d2bs), [blizzhackers/kolbot](https://github.com/blizzhackers/kolbot)
- **Key files**: `D2Helpers.cpp` (state logic), `D2Ptrs.h` (offsets), `Constants.h` (enums)

### DiabloInterface

External memory reader (C#) for streamers/speedrunners.

- Reads D2 memory without injection
- Exposes data via named pipe server
- Supports 1.13c
- **Repo**: [DiabloRun/DiabloInterface](https://github.com/DiabloRun/DiabloInterface)

### Diablo-II-Address-Table

Comprehensive offset documentation for all D2 versions.

- Complete variable and function offset listings
- Community-maintained, cross-referenced
- **Repo**: [mir-diablo-ii-tools/Diablo-II-Address-Table](https://github.com/mir-diablo-ii-tools/Diablo-II-Address-Table)

### D2Template

Template C++ project for D2 code injection.

- Patcher framework for hooking game functions
- Starting point for custom test harness DLL
- **Repo**: [ThePhrozenKeep/D2Template](https://github.com/ThePhrozenKeep/D2Template)

### Future: Injection-Based Test Harness (Phase 2)

If external memory reading proves insufficient, build a lightweight DLL:
- Based on D2Template
- Exposes game state via named pipe to Python test harness
- Can call `ClickMap()` directly (no foreground focus needed)
- Eliminates all input reliability issues

---

## File Paths

| Path | Purpose |
|------|---------|
| `C:\Diablo2\ProjectD2` | Transplant game directory |
| `C:\Diablo2\ProjectD2_backup` | Original PD2 (ground truth source) |
| `scripts/pd2-dumper/transplant/` | All automation scripts |
| `scripts/pd2-dumper/transplant/output_v2/` | Transplant build output |
| `C:\tmp\transplant_snapshots\` | Timestamped DLL snapshots |
| `C:\tmp\pd2_ground_truth_v2\` | PD2 in-game .data section dumps |
| `C:\tmp\transplant_dumps\` | Transplant .data section dumps |

---

## Game Resolution & Display

- Game resolution: **800x600** (D2 LoD default)
- Dev machine DPI: 1.25x (120 DPI) → client area = 1000x750 physical pixels
- Video mode: DirectDraw (cnc-ddraw removed, uses system DDraw)
- Windowed mode: `-w` flag
