"""Configuration constants for the transplant v2 package.

Centralises paths, safety limits, DLL sets, TLS configuration, and binary
stubs so they can be imported by any module in the package without pulling
in the full transplant_v2 implementation.
"""

import logging
import os

log = logging.getLogger("transplant_v2")

OUTPUT_DIR = r"C:\Users\benam\source\docker\re-universe\scripts\pd2-dumper\output_exe"
BACKUP_DIR = r"C:\Diablo2\ProjectD2_backup"
TRANSPLANT_DIR = r"C:\Users\benam\source\docker\re-universe\scripts\pd2-dumper\transplant"
WORK_DIR = os.path.join(TRANSPLANT_DIR, "output_v2")
REPORT_PATH = os.path.join(OUTPUT_DIR, "_metadata", "dump_report.json")
CATALOG_PATH = os.path.join(OUTPUT_DIR, "_metadata", "hook_catalog.json")

MAX_RECURSE_DEPTH = 20  # safety limit
MAX_FUNC_SIZE = 0x20000  # 128KB max function size

# PD2 DLLs we want to eliminate
PD2_DLLS = {"projectdiablo.dll", "pd2_ext.dll", "bh.dll",
            "sgd2freeres.dll", "sgd2freedisplayfix.dll"}

# D2 DLLs to skip transplanting.  D2DDraw hooks are cosmetic display mods
# (SGD2FreeRes, SGD2FreeDisplayFix) that push .xpat past the address gap,
# forcing relocation and breaking DirectDraw initialization.
# D2 DLLs to skip transplanting.  All rendering/display DLL hooks are cosmetic
# mods (SGD2FreeRes, SGD2FreeDisplayFix) not needed for data format compatibility.
# D2DDraw overflows its address gap when transplanted, and the display mods form
# a linked set across D2gfx/D2DDraw/D2Direct3D/D2Glide/DDRAW — skip all.
# These DLLs get their clean backup restored instead of being transplanted.
SKIP_TRANSPLANT_DLLS = {"d2ddraw.dll", "ddraw.dll", "d2gfx.dll",
                        "d2direct3d.dll", "d2glide.dll",
                        # Online/multiplayer DLLs — all hooks target BH.dll (UI overlay),
                        # none are data-format related. Skip for single-player only.
                        "bnclient.dll", "d2mcpclient.dll", "d2net.dll"}

# DLLs where ALL hooks (CALL/JMP/PATCH/NOP) must be fully reverted to
# vanilla, even if targets resolve.  D2LAUNCH has PD2 hooks that replace
# the vanilla main menu with an online login screen — must revert all.
REVERT_ALL_HOOKS_DLLS = {"d2launch.dll", "d2multi.dll"}

# DLLs to DELETE from the output (not deploy to game directory).
# cnc-ddraw (DDRAW.dll) must be removed so the game uses system DirectDraw;
# the custom wrapper fails without PD2's runtime configuration.
# PD2 mod DLLs must be removed — they hook the game at load time, replacing
# the vanilla menu with PD2's online login screen.  Their data-format code
# is already transplanted into the vanilla D2 DLLs.
REMOVE_FROM_OUTPUT = {"ddraw.dll", "projectdiablo.dll", "pd2_ext.dll",
                      "bh.dll", "sgd2freeres.dll", "sgd2freedisplayfix.dll"}

# PE TLS directory configuration for PD2 DLLs that use __declspec(thread).
# Each PD2 source gets a "host" D2 DLL that carries the PE TLS directory.
# Non-host D2 DLLs with code from the same PD2 source get cross-DLL references.
TLS_CONFIG = {
    "sgd2freeres.dll": {
        "host": "D2gfx.dll",
        "template": bytes.fromhex(
            "00000000000000000000000000000000000000000000000000000080"
        ),
        "tls_index_rva": 0x045550,  # RVA of _tls_index in PD2 DLL
        "on_disk_value": 0xFF000000,  # on-disk value to identify in .xdat
        "chars": 0x00400000,
        # Template offsets that are pointers needing static buffer allocation.
        # The PE loader relocates these before copying the template.
        "ptr_offsets": [0],
    },
    "sgd2freedisplayfix.dll": {
        "host": "D2DDraw.dll",
        "template": bytes.fromhex("0000000000000080"),
        "tls_index_rva": 0x02F818,
        "on_disk_value": 0x00000000,
        "chars": 0x00300000,
        "ptr_offsets": [0],
    },
    "bh.dll": {
        "host": "D2CLIENT.dll",
        "template": bytes.fromhex("0000000000000080"),
        "tls_index_rva": 0x1236FC,
        "on_disk_value": 0x36873680,
        "chars": 0x00300000,
    },
    "projectdiablo.dll": {
        "host": "D2GAME.dll",
        "template": bytes.fromhex("0000000000000080"),
        "tls_index_rva": 0x30D920,
        "on_disk_value": 0x3C4F3C2F,
        "chars": 0x00300000,
    },
}


# Safe stub: XOR EAX,EAX; RET — used for unresolved code pointers
# Offset 8: bytes 0-7 are sacrificial padding that may be overwritten by the
# game's heap init loop (writes 0xFFFFFFFF to the first dword of .xpat when
# the DLL is relocated and .xpat follows .reloc).
SAFE_STUB = b'\x31\xC0\xC3'  # xor eax, eax; ret
SAFE_STUB_OFFSET = 8

# SEH stub: XOR EAX,EAX; INC EAX; RET — returns 1 (ExceptionContinueSearch)
# Used specifically for SEH handler registrations.  The safe stub returns 0
# (ExceptionContinueExecution) which causes infinite retry loops when the
# faulting instruction can never succeed.
SEH_STUB = b'\x31\xC0\x40\xC3'  # xor eax, eax; inc eax; ret
SEH_STUB_OFFSET = 12  # placed right after safe stub + 1-byte pad
