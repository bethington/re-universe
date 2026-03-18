"""Module classification — game vs system DLLs."""

import os

# Diablo II / Project Diablo 2 game modules (case-insensitive comparison)
GAME_MODULES = {
    # Core D2 engine
    "game.exe",
    "d2game.dll",
    "d2client.dll",
    "d2common.dll",
    "d2launch.dll",
    "d2multi.dll",
    "d2net.dll",
    "d2mcpclient.dll",
    # Graphics / rendering
    "d2gfx.dll",
    "d2ddraw.dll",
    "d2direct3d.dll",
    "d2glide.dll",
    "d2win.dll",
    "d2gdi.dll",
    # Audio / media
    "d2sound.dll",
    "binkw32.dll",
    "smackw32.dll",
    # Data / language
    "d2lang.dll",
    "d2cmp.dll",
    "ijl11.dll",
    # Blizzard shared libraries
    "fog.dll",
    "storm.dll",
    "bnclient.dll",
    # Project Diablo 2 mod
    "projectdiablo.dll",
    "pd2_ext.dll",
    "bh.dll",
    # Enhancement / compatibility
    "sgd2freeres.dll",
    "sgd2freedisplayfix.dll",
    "ddraw.dll",
    "glide3x.dll",
}

SYSTEM_MODULES = {
    "kernel32.dll",
    "kernelbase.dll",
    "ntdll.dll",
    "user32.dll",
    "gdi32.dll",
    "gdi32full.dll",
    "advapi32.dll",
    "shell32.dll",
    "ole32.dll",
    "oleaut32.dll",
    "msvcrt.dll",
    "msvcp_win.dll",
    "ucrtbase.dll",
    "ws2_32.dll",
    "winmm.dll",
    "version.dll",
    "comctl32.dll",
    "comdlg32.dll",
    "imm32.dll",
    "setupapi.dll",
    "crypt32.dll",
    "wintrust.dll",
    "rpcrt4.dll",
    "secur32.dll",
    "shlwapi.dll",
    "win32u.dll",
    "bcrypt.dll",
    "bcryptprimitives.dll",
    "mswsock.dll",
    "nsi.dll",
    "iphlpapi.dll",
    "dnsapi.dll",
    "powrprof.dll",
    "umpdc.dll",
    "profapi.dll",
    "cfgmgr32.dll",
    "msasn1.dll",
    "cryptsp.dll",
    "rsaenh.dll",
    "dpapi.dll",
    "sspicli.dll",
    "msvcr71.dll",
    "msvcr100.dll",
    "msvcp60.dll",
    "dbghelp.dll",
    "dbgcore.dll",
    "clbcatq.dll",
    "combase.dll",
    "dinput.dll",
    "dsound.dll",
    "d3d9.dll",
    "d3d11.dll",
    "dxgi.dll",
}


def classify_module(name: str) -> str:
    """Classify a module as 'game', 'system', or 'unknown'."""
    lower = os.path.basename(name).lower()
    if lower in GAME_MODULES:
        return "game"
    if lower in SYSTEM_MODULES:
        return "system"
    return "unknown"


def should_dump(name: str, mode: str = "game") -> bool:
    """Decide whether to dump a module based on filter mode.

    Modes:
        all          — dump everything
        game         — only known game modules
        game+unknown — game modules + anything not recognized as system
    """
    if mode == "all":
        return True
    cat = classify_module(name)
    if mode == "game":
        return cat == "game"
    if mode == "game+unknown":
        return cat != "system"
    return cat == "game"
