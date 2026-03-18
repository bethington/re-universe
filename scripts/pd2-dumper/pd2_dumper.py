#!/usr/bin/env python3
"""PD2 Process Memory Dumper — dump loaded modules from Game.exe with IAT reconstruction.

Produces PE files suitable for static analysis in Ghidra.

Usage:
    python pd2_dumper.py                          # Dump game modules from Game.exe
    python pd2_dumper.py --list-only              # Just list loaded modules
    python pd2_dumper.py --no-iat -o dumps        # Quick dump without IAT fix
    python pd2_dumper.py -f all -o dumps          # Dump everything (incl. system DLLs)
    python pd2_dumper.py --modules D2Client.dll,D2Game.dll   # Specific modules only
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from dumper.add_imports import add_synthetic_imports
from dumper.config import DEFAULT_OUTPUT_DIR, TARGET_PROCESS
from dumper.export_map import ExportMap
from dumper.filters import classify_module, should_dump
from dumper.iat_reconstruct import reconstruct_iat
from dumper.memory import read_process_memory
from dumper.pe_fixer import fix_dumped_pe, has_valid_pe_signature, splice_header_from_disk
from dumper.pe_rebuild import rebuild_executable
from dumper.pointer_scan import scan_and_build_imports
from dumper.process import ModuleInfo, ProcessHandle

log = logging.getLogger("pd2_dumper")


def main() -> int:
    args = parse_args()
    setup_logging(args.verbose)

    # ── Attach to process ────────────────────────────────────────────
    log.info("Looking for process: %s", args.process)
    try:
        proc = ProcessHandle.from_name(args.process)
    except RuntimeError as e:
        log.error("%s", e)
        return 1
    except OSError as e:
        log.error(
            "Cannot open process (run as Administrator?): %s", e
        )
        return 1

    with proc:
        log.info("Attached to PID %d", proc.pid)

        # ── Enumerate modules ────────────────────────────────────────
        modules = proc.enumerate_modules()
        log.info("Found %d loaded modules", len(modules))

        if args.list_only:
            print_module_table(modules)
            return 0

        # ── Filter modules to dump ───────────────────────────────────
        if args.modules:
            explicit = {m.strip().lower() for m in args.modules.split(",")}
            to_dump = [m for m in modules if m.name.lower() in explicit]
            not_found = explicit - {m.name.lower() for m in to_dump}
            if not_found:
                log.warning("Modules not found: %s", ", ".join(not_found))
        else:
            to_dump = [m for m in modules if should_dump(m.name, args.filter)]

        log.info(
            "Dumping %d modules (filter=%s)",
            len(to_dump),
            args.filter if not args.modules else "explicit",
        )

        # ── Build export map (from ALL modules, needed for IAT) ──────
        export_map = ExportMap()
        if not args.no_iat:
            log.info("Building export map from all %d modules...", len(modules))
            for mod in modules:
                try:
                    raw = read_process_memory(
                        proc.handle, mod.base_address, mod.size
                    )
                    export_map.add_module(mod, bytes(raw))
                except Exception as e:
                    log.debug("Export scan failed for %s: %s", mod.name, e)
            log.info(
                "Export map: %d exports from %d modules",
                export_map.total_exports,
                export_map.module_count,
            )

        # ── Dump each module ─────────────────────────────────────────
        output_dir = Path(args.output)
        output_dir.mkdir(parents=True, exist_ok=True)
        meta_dir = output_dir / "_metadata"
        meta_dir.mkdir(exist_ok=True)

        report = {
            "process": args.process,
            "pid": proc.pid,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "export_map": export_map.stats() if not args.no_iat else None,
            "modules": [],
        }

        for mod in to_dump:
            mod_report = dump_module(
                proc, mod, export_map, output_dir,
                reconstruct=not args.no_iat,
                executable=args.executable,
                verbose=args.verbose,
            )
            report["modules"].append(mod_report)

        # ── Write report ─────────────────────────────────────────────
        report_path = meta_dir / "dump_report.json"
        with open(report_path, "w") as f:
            json.dump(report, f, indent=2)
        log.info("Report written to %s", report_path)

        # ── Summary ──────────────────────────────────────────────────
        dumped = sum(1 for m in report["modules"] if m["dumped"])
        failed = len(report["modules"]) - dumped
        total_resolved = sum(
            (m.get("iat_stats") or {}).get("resolved", 0) for m in report["modules"]
        )
        total_unresolved = sum(
            (m.get("iat_stats") or {}).get("unresolved", 0) for m in report["modules"]
        )
        total_scanned = sum(
            m.get("scan_stats", {}).get("synthetic_imports", 0)
            for m in report["modules"]
        )

        mode_str = "executable" if args.executable else "analysis (Ghidra)"
        print(f"\n{'='*60}")
        print(f"  Mode: {mode_str}")
        print(f"  Dumped: {dumped}  |  Failed: {failed}")
        if not args.no_iat and not args.executable:
            print(
                f"  Imports resolved: {total_resolved}  |  "
                f"Unresolved: {total_unresolved}"
            )
            if total_scanned:
                print(
                    f"  Pointer scan recovered: {total_scanned} "
                    f"synthetic imports"
                )
        print(f"  Output: {output_dir.resolve()}")
        print(f"{'='*60}\n")

    return 0


def dump_module(
    proc: ProcessHandle,
    mod: ModuleInfo,
    export_map: ExportMap,
    output_dir: Path,
    *,
    reconstruct: bool = True,
    executable: bool = False,
    verbose: bool = False,
) -> dict:
    """Dump a single module. Returns a report dict."""
    entry = {
        "name": mod.name,
        "base_address": f"0x{mod.base_address:08X}",
        "size": mod.size,
        "category": classify_module(mod.name),
        "dumped": False,
        "iat_stats": None,
        "mode": "executable" if executable else "analysis",
    }

    mode_label = "EXE" if executable else "Dumping"
    log.info(
        "%s %-30s  base=0x%08X  size=0x%X",
        mode_label,
        mod.name,
        mod.base_address,
        mod.size,
    )

    try:
        # 1. Read module memory
        raw = read_process_memory(proc.handle, mod.base_address, mod.size)

        # 2. Check PE signature; splice from disk if damaged
        if not has_valid_pe_signature(raw):
            log.warning(
                "%s: PE header damaged in memory, splicing from disk (%s)",
                mod.name,
                mod.path,
            )
            raw = splice_header_from_disk(raw, mod.path)
            if not has_valid_pe_signature(raw):
                log.error("%s: Cannot recover PE header — skipping", mod.name)
                return entry

        if executable:
            # ── Executable mode ──────────────────────────────────────
            rebuilt = rebuild_executable(raw, mod.base_address, mod.path)
            if rebuilt is None:
                log.error("  Rebuild failed for %s", mod.name)
                return entry

            # For Game.exe: use original code (PD2's Game.exe hooks
            # crash without PD2's init sequence) but add synthetic
            # imports to force-load PD2 DLLs at startup.
            is_game_exe = mod.name.lower() == "game.exe"
            if is_game_exe and mod.path and os.path.isfile(mod.path):
                log.info("  Game.exe: using original code + synthetic imports")
                with open(mod.path, "rb") as f:
                    rebuilt = bytearray(f.read())

            if is_game_exe:
                # Injected DLLs that PD2 patches reference
                synthetic = [
                    ("ProjectDiablo.dll", "_D2Client_PlaySoundWithCustomVolumeOrPriority@20"),
                    ("PD2_EXT.dll", "GetFileVersionInfoA"),
                    ("BH.dll", "Initialize"),
                ]
                rebuilt = add_synthetic_imports(rebuilt, synthetic)
                entry["synthetic_imports"] = [s[0] for s in synthetic]

            out_path = output_dir / mod.name
            with open(out_path, "wb") as f:
                f.write(rebuilt)

            entry["dumped"] = True
            entry["output_path"] = str(out_path)
            log.info("  Rebuilt → %s (%d bytes)", out_path, len(rebuilt))

        else:
            # ── Analysis mode (Ghidra) ───────────────────────────────
            pe = fix_dumped_pe(raw, mod.base_address)

            iat_stats = None
            scan_stats = None
            if reconstruct:
                try:
                    fixed_data = bytearray(pe.write())
                    iat_stats = reconstruct_iat(
                        pe, fixed_data, mod.base_address, export_map
                    )
                    entry["iat_stats"] = iat_stats

                    if iat_stats["total_imports"] > 0:
                        log.info(
                            "  IAT: %d/%d resolved",
                            iat_stats["resolved"],
                            iat_stats["total_imports"],
                        )
                    else:
                        log.info(
                            "  No import directory — running pointer scan..."
                        )
                        scan_stats = scan_and_build_imports(
                            pe, fixed_data, mod.base_address, export_map
                        )
                        entry["scan_stats"] = scan_stats
                        iat_stats["resolved"] = scan_stats["synthetic_imports"]
                        iat_stats["total_imports"] = scan_stats["synthetic_imports"]
                        iat_stats["dlls_processed"] = scan_stats["synthetic_dlls"]
                        iat_stats["per_dll"] = {
                            dll: {"total": n, "resolved": n, "unresolved": 0}
                            for dll, n in scan_stats["per_dll"].items()
                        }
                except Exception as e:
                    log.warning("  IAT/scan failed: %s", e)
                    if verbose:
                        import traceback
                        traceback.print_exc()
                    fixed_data = bytearray(pe.write())
            else:
                fixed_data = bytearray(pe.write())

            out_path = output_dir / mod.name
            with open(out_path, "wb") as f:
                f.write(fixed_data)

            entry["dumped"] = True
            entry["output_path"] = str(out_path)
            log.info("  Saved → %s", out_path)
            pe.close()

    except Exception as e:
        log.error("  Failed to dump %s: %s", mod.name, e)
        if verbose:
            import traceback
            traceback.print_exc()

    return entry


# ──────────────────────────────────────────────────────────────────────
# Display helpers
# ──────────────────────────────────────────────────────────────────────

def print_module_table(modules: list[ModuleInfo]) -> None:
    """Print a formatted table of loaded modules."""
    print(f"\n{'Name':<35} {'Base':>12} {'Size':>12}  {'Category'}")
    print(f"{'-'*35} {'-'*12} {'-'*12}  {'-'*10}")
    for mod in sorted(modules, key=lambda m: m.base_address):
        cat = classify_module(mod.name)
        marker = "*" if cat == "game" else " "
        print(
            f"{marker}{mod.name:<34} 0x{mod.base_address:08X} "
            f"0x{mod.size:08X}  {cat}"
        )
    print(f"\nTotal: {len(modules)} modules  (* = game module)\n")


# ──────────────────────────────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────────────────────────────

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Dump loaded modules from a running process with IAT reconstruction.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument(
        "-p", "--process", default=TARGET_PROCESS,
        help=f"Target process name (default: {TARGET_PROCESS})",
    )
    p.add_argument(
        "--pid", type=int, default=None,
        help="Attach by PID instead of process name",
    )
    p.add_argument(
        "-o", "--output", default=DEFAULT_OUTPUT_DIR,
        help=f"Output directory (default: {DEFAULT_OUTPUT_DIR})",
    )
    p.add_argument(
        "-f", "--filter", default="game",
        choices=["all", "game", "game+unknown"],
        help="Which modules to dump (default: game)",
    )
    p.add_argument(
        "--executable", "-x", action="store_true",
        help="Produce runnable PEs (restores file alignment, resets IAT, splices relocations)",
    )
    p.add_argument(
        "--no-iat", action="store_true",
        help="Skip IAT reconstruction (faster, but Ghidra won't resolve imports)",
    )
    p.add_argument(
        "--modules",
        help="Comma-separated list of specific module names to dump",
    )
    p.add_argument(
        "--list-only", action="store_true",
        help="List loaded modules and exit (no dumping)",
    )
    p.add_argument(
        "-v", "--verbose", action="store_true",
        help="Enable verbose/debug logging",
    )
    return p.parse_args()


def setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )


if __name__ == "__main__":
    sys.exit(main())
