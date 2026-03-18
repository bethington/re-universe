"""Process attachment and module enumeration."""

from __future__ import annotations

import dataclasses
import os

import psutil

from . import winapi


@dataclasses.dataclass
class ModuleInfo:
    """Metadata for a single loaded module."""

    name: str  # e.g. "D2Client.dll"
    path: str  # e.g. "C:\\Diablo2\\ProjectD2\\D2Client.dll"
    base_address: int
    size: int
    entry_point: int


class ProcessHandle:
    """RAII wrapper around a Win32 process handle with module enumeration."""

    def __init__(self, pid: int) -> None:
        self.pid = pid
        self._handle = winapi.open_process(pid)

    # -- context manager --------------------------------------------------

    def __enter__(self) -> ProcessHandle:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        if self._handle:
            winapi.close_handle(self._handle)
            self._handle = None

    # -- public API -------------------------------------------------------

    @property
    def handle(self):
        return self._handle

    @classmethod
    def from_name(cls, name: str) -> ProcessHandle:
        """Find a running process by executable name and attach.

        Raises RuntimeError if the process is not found.
        """
        target = name.lower()
        matches: list[int] = []
        for proc in psutil.process_iter(["name", "pid"]):
            try:
                if proc.info["name"] and proc.info["name"].lower() == target:
                    matches.append(proc.info["pid"])
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        if not matches:
            raise RuntimeError(
                f"Process '{name}' not found. Is the game running?"
            )
        if len(matches) > 1:
            print(
                f"[warn] Multiple '{name}' processes found "
                f"(PIDs: {matches}). Using first: {matches[0]}"
            )
        return cls(matches[0])

    def enumerate_modules(self) -> list[ModuleInfo]:
        """List all loaded modules (DLLs + EXE) in the target process."""
        hmodules = winapi.enum_process_modules(self._handle)
        modules: list[ModuleInfo] = []
        for hmod in hmodules:
            try:
                path = winapi.get_module_filename(self._handle, hmod)
                info = winapi.get_module_information(self._handle, hmod)
                modules.append(
                    ModuleInfo(
                        name=os.path.basename(path),
                        path=path,
                        base_address=info.lpBaseOfDll or 0,
                        size=info.SizeOfImage,
                        entry_point=info.EntryPoint or 0,
                    )
                )
            except OSError:
                # Module may have been unloaded between enum and query
                continue
        return modules
