"""Build a global address → (dll_name, export_name/ordinal) map.

Used by IAT reconstruction to resolve live function pointers back to their
symbolic names.
"""

from __future__ import annotations

import logging
import os
from typing import Union

import pefile

from .process import ModuleInfo

log = logging.getLogger(__name__)

ExportKey = Union[str, int]  # function name or ordinal number


class ExportMap:
    """Maps absolute virtual addresses to (dll_name, export_name_or_ordinal).

    Built by scanning the export tables of every loaded module.
    """

    def __init__(self) -> None:
        self._addr_to_export: dict[int, tuple[str, ExportKey]] = {}
        self._forwarded: dict[str, tuple[str, str]] = {}  # for diagnostics
        self._module_count = 0
        self._total_exports = 0

    # ------------------------------------------------------------------
    # Building the map
    # ------------------------------------------------------------------

    def add_module(self, module: ModuleInfo, raw_memory: bytes) -> int:
        """Parse the export table of *module* and add entries to the map.

        Returns the number of exports added.
        """
        try:
            pe = pefile.PE(data=raw_memory, fast_load=True)
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
            )
        except (pefile.PEFormatError, Exception) as exc:
            log.debug("Cannot parse exports for %s: %s", module.name, exc)
            return 0

        if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            pe.close()
            return 0

        dll_name = module.name
        count = 0

        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            # Forwarded exports have a non-None forwarder string
            if exp.forwarder is not None:
                fwd = exp.forwarder.decode("ascii", errors="replace")
                name = (
                    exp.name.decode("ascii", errors="replace")
                    if exp.name
                    else exp.ordinal
                )
                self._forwarded[f"{dll_name}!{name}"] = _parse_forwarder(fwd)
                continue

            abs_addr = module.base_address + exp.address
            if exp.name:
                name = exp.name.decode("ascii", errors="replace")
            else:
                name = exp.ordinal  # ordinal-only export

            self._addr_to_export[abs_addr] = (dll_name, name)
            count += 1

        pe.close()
        self._module_count += 1
        self._total_exports += count
        log.debug(
            "ExportMap: %s → %d exports (base=0x%08X)",
            dll_name,
            count,
            module.base_address,
        )
        return count

    # ------------------------------------------------------------------
    # Lookup
    # ------------------------------------------------------------------

    def resolve(self, address: int) -> tuple[str, ExportKey] | None:
        """Look up an absolute address. Returns (dll_name, name_or_ord) or None."""
        return self._addr_to_export.get(address)

    # ------------------------------------------------------------------
    # Stats
    # ------------------------------------------------------------------

    @property
    def module_count(self) -> int:
        return self._module_count

    @property
    def total_exports(self) -> int:
        return self._total_exports

    def stats(self) -> dict:
        return {
            "modules_scanned": self._module_count,
            "total_exports": self._total_exports,
            "forwarded_exports": len(self._forwarded),
        }


def _parse_forwarder(fwd: str) -> tuple[str, str]:
    """Parse a forwarder string like 'NTDLL.RtlAllocateHeap'.

    Returns (target_dll, target_func).
    """
    dot = fwd.find(".")
    if dot == -1:
        return (fwd, "")
    return (fwd[:dot], fwd[dot + 1 :])
