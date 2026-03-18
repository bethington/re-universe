"""Bootstrap RE-KB with known Diablo II 1.13c memory offsets and struct layouts.

One-time script that stores D2BS-sourced offset tables and struct definitions
into the RE-KB knowledge base.

Usage:
    python bootstrap_d2_offsets.py [--kb-url http://localhost:8422]
"""
import sys
sys.stdout.reconfigure(line_buffering=True)

import argparse
import os
import requests
import time

VERSION = "1.13c"

# Known 1.13c global variable offsets (from D2BS, SlashDiablo maphack, mir-diablo-ii-tools)
FUNCTIONS = [
    # D2Client.dll
    {"address": "0x11BBFC", "binary_name": "D2Client.dll", "name": "PlayerUnit",
     "prototype": "UnitAny*", "game_system": "core",
     "plate_comment": "Pointer to local player UnitAny. Non-NULL when character is loaded in-game."},
    {"address": "0x11C394", "binary_name": "D2Client.dll", "name": "GameType",
     "prototype": "DWORD", "game_system": "core",
     "plate_comment": "Current game type (single player, multiplayer, etc.)"},
    {"address": "0x0DBC48", "binary_name": "D2Client.dll", "name": "ScreenSizeX",
     "prototype": "DWORD", "game_system": "ui",
     "plate_comment": "Current screen width in pixels"},
    {"address": "0x11C3BC", "binary_name": "D2Client.dll", "name": "MapId",
     "prototype": "DWORD", "game_system": "core",
     "plate_comment": "Current area/map ID (Act-specific)"},

    # D2Win.dll
    {"address": "0x214A0", "binary_name": "D2Win.dll", "name": "FirstControl",
     "prototype": "Control*", "game_system": "ui",
     "plate_comment": "Head of UI control linked list. Non-NULL when a menu screen is active."},
    {"address": "0x214B0", "binary_name": "D2Win.dll", "name": "FocusedControl",
     "prototype": "Control*", "game_system": "ui",
     "plate_comment": "Currently focused UI control (text input, button, etc.)"},

    # D2Gfx.dll
    {"address": "0x11264", "binary_name": "D2Gfx.dll", "name": "WindowHandle",
     "prototype": "HWND", "game_system": "gfx",
     "plate_comment": "Main game window handle"},
    {"address": "0x1125C", "binary_name": "D2Gfx.dll", "name": "IsWindowedMode",
     "prototype": "BOOL", "game_system": "gfx",
     "plate_comment": "Non-zero when running in windowed mode"},

    # D2COMMON.dll
    {"address": "0x0A33F0", "binary_name": "D2COMMON.dll", "name": "sgptDataTables",
     "prototype": "DataTables*", "game_system": "data",
     "plate_comment": "Master pointer to all game data tables (items, skills, monsters, etc.)"},

    # D2GAME.dll
    {"address": "0x0111C30", "binary_name": "D2GAME.dll", "name": "GameList",
     "prototype": "Game*", "game_system": "core",
     "plate_comment": "Head of active game list (server-side)"},
]

# D2 Control struct layout
CONTROL_STRUCT = {
    "name": "Control",
    "binary_name": "D2Win.dll",
    "notes": "UI control element. Forms a linked list starting at D2Win.FirstControl. "
             "Buttons, text boxes, images, and list controls all use this struct.",
    "size_bytes": 0x70,
    "fields": [
        {"offset_bytes": 0x00, "name": "dwType", "data_type": "DWORD", "size_bytes": 4,
         "notes": "Control type: 1=list, 4=textbox, 5=image, 6=button"},
        {"offset_bytes": 0x04, "name": "dwPosX", "data_type": "DWORD", "size_bytes": 4,
         "notes": "X position (client area, pixels)"},
        {"offset_bytes": 0x08, "name": "dwPosY", "data_type": "DWORD", "size_bytes": 4,
         "notes": "Y position (client area, pixels)"},
        {"offset_bytes": 0x0C, "name": "dwSizeX", "data_type": "DWORD", "size_bytes": 4,
         "notes": "Width in pixels"},
        {"offset_bytes": 0x10, "name": "dwSizeY", "data_type": "DWORD", "size_bytes": 4,
         "notes": "Height in pixels"},
        {"offset_bytes": 0x24, "name": "dwState", "data_type": "DWORD", "size_bytes": 4,
         "notes": "State flags. Bit 2 (0x04) = disabled/hidden."},
        {"offset_bytes": 0x2C, "name": "pNext", "data_type": "Control*", "size_bytes": 4,
         "notes": "Next control in linked list (NULL = end)"},
        {"offset_bytes": 0x6C, "name": "wText", "data_type": "wchar_t*", "size_bytes": 4,
         "notes": "Pointer to Unicode text content (button label, textbox text)"},
    ],
}

# UnitAny struct (partial — fields needed for state detection)
UNITANY_STRUCT = {
    "name": "UnitAny",
    "binary_name": "D2Client.dll",
    "notes": "Core game unit struct. Used for player, monsters, items, objects, missiles. "
             "Path chain fields used for in-game state detection.",
    "fields": [
        {"offset_bytes": 0x00, "name": "dwType", "data_type": "DWORD", "size_bytes": 4,
         "notes": "Unit type: 0=player, 1=monster, 2=object, 3=missile, 4=item, 5=tile"},
        {"offset_bytes": 0x04, "name": "dwTxtFileNo", "data_type": "DWORD", "size_bytes": 4,
         "notes": "Index into txt data table for this unit type"},
        {"offset_bytes": 0x0C, "name": "dwUnitId", "data_type": "DWORD", "size_bytes": 4,
         "notes": "Unique ID for this unit instance"},
        {"offset_bytes": 0x2C, "name": "pPath", "data_type": "Path*", "size_bytes": 4,
         "notes": "Pointer to path/position data. Non-NULL with valid chain = unit is active."},
    ],
}


def main():
    parser = argparse.ArgumentParser(description="Bootstrap RE-KB with D2 offsets")
    parser.add_argument("--kb-url", default=os.getenv("RE_KB_URL", "http://localhost:8422"),
                        help="RE-KB API URL")
    args = parser.parse_args()

    base_url = args.kb_url.rstrip("/")

    # Check health
    try:
        r = requests.get(f"{base_url}/health", timeout=5)
        if not r.ok:
            print(f"ERROR: RE-KB health check failed: {r.status_code}")
            sys.exit(1)
        print(f"RE-KB is running at {base_url}")
    except Exception as e:
        print(f"ERROR: Cannot connect to RE-KB at {base_url}: {e}")
        sys.exit(1)

    # Store functions/globals
    print(f"\nStoring {len(FUNCTIONS)} function/global offset records...")
    for func in FUNCTIONS:
        func["version"] = VERSION
        try:
            r = requests.post(f"{base_url}/v1/functions", json=func, timeout=10)
            if r.ok:
                print(f"  + {func['binary_name']} {func['name']} @ {func['address']}")
            else:
                print(f"  ! {func['binary_name']} {func['name']}: {r.status_code} {r.text[:100]}")
        except Exception as e:
            print(f"  ! {func['binary_name']} {func['name']}: {e}")

    # Store structs
    print(f"\nStoring struct definitions...")
    for struct_def in [CONTROL_STRUCT, UNITANY_STRUCT]:
        struct_def["version"] = VERSION
        try:
            r = requests.post(f"{base_url}/v1/structs", json=struct_def, timeout=10)
            if r.ok:
                print(f"  + {struct_def['name']} ({len(struct_def.get('fields', []))} fields)")
            else:
                print(f"  ! {struct_def['name']}: {r.status_code} {r.text[:100]}")
        except Exception as e:
            print(f"  ! {struct_def['name']}: {e}")

    # Store a summary note
    print("\nStoring summary note...")
    note = {
        "title": "D2 1.13c Offset Bootstrap",
        "content": (
            "## Bootstrapped D2 1.13c Knowledge\n\n"
            f"- **Functions/globals**: {len(FUNCTIONS)} offsets from D2BS, SlashDiablo maphack\n"
            f"- **Structs**: Control (D2Win UI), UnitAny (core game unit)\n"
            f"- **Version**: {VERSION}\n"
            f"- **Date**: {time.strftime('%Y-%m-%d %H:%M')}\n\n"
            "Sources: D2BS ClientState, mir-diablo-ii-tools, SlashDiablo maphack"
        ),
        "folder": "d2/offsets",
        "tags": ["d2", "1.13c", "offsets", "bootstrap"],
        "source": "bootstrap_d2_offsets",
    }
    try:
        r = requests.post(f"{base_url}/v1/notes", json=note, timeout=10)
        if r.ok:
            print("  + Summary note stored")
        else:
            print(f"  ! Note: {r.status_code}")
    except Exception as e:
        print(f"  ! Note: {e}")

    print("\nDone!")


if __name__ == "__main__":
    main()
