"""Snapshot and deploy utility for transplant iteration.

Manages timestamped snapshots of transplanted DLLs and deploys them
to the game directory for rapid test cycles.

Usage:
    python snapshot_deploy.py snapshot [--label "description"]
                                       [--source-dir output_v2]
                                       [--snapshot-dir C:\\tmp\\transplant_snapshots]

    python snapshot_deploy.py deploy [--from <snapshot_dir_or_label>]
                                      [--game-dir C:\\Diablo2\\ProjectD2]
                                      [--snapshot-dir C:\\tmp\\transplant_snapshots]

    python snapshot_deploy.py list [--snapshot-dir C:\\tmp\\transplant_snapshots]
"""
import sys
sys.stdout.reconfigure(line_buffering=True)

import argparse
import json
import os
import shutil
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SOURCE = os.path.join(SCRIPT_DIR, "output_v2")
DEFAULT_SNAPSHOT_DIR = r"C:\tmp\transplant_snapshots"
DEFAULT_GAME_DIR = r"C:\Diablo2\ProjectD2"

DLL_EXTENSIONS = {".dll"}


def find_dlls(source_dir):
    """Find all DLL files in source directory."""
    dlls = []
    for f in os.listdir(source_dir):
        if os.path.splitext(f)[1].lower() in DLL_EXTENSIONS:
            dlls.append(f)
    return sorted(dlls)


def cmd_snapshot(args):
    """Create a timestamped snapshot of transplanted DLLs."""
    source = args.source_dir
    if not os.path.isdir(source):
        print(f"ERROR: Source directory not found: {source}")
        sys.exit(1)

    dlls = find_dlls(source)
    if not dlls:
        print(f"ERROR: No DLL files found in {source}")
        sys.exit(1)

    ts = time.strftime("%Y%m%d_%H%M%S")
    snap_name = ts
    snap_dir = os.path.join(args.snapshot_dir, snap_name)
    os.makedirs(snap_dir, exist_ok=True)

    # Copy DLLs
    for dll in dlls:
        src = os.path.join(source, dll)
        dst = os.path.join(snap_dir, dll)
        shutil.copy2(src, dst)

    # Write metadata
    meta = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "label": args.label or "",
        "source": source,
        "dlls": dlls,
        "dll_count": len(dlls),
        "total_size": sum(os.path.getsize(os.path.join(snap_dir, d)) for d in dlls),
    }
    meta_path = os.path.join(snap_dir, "snapshot.json")
    with open(meta_path, "w") as f:
        json.dump(meta, f, indent=2)

    size_mb = meta["total_size"] / (1024 * 1024)
    print(f"Snapshot created: {snap_dir}")
    print(f"  {len(dlls)} DLLs, {size_mb:.1f} MB total")
    if args.label:
        print(f"  Label: {args.label}")


def cmd_deploy(args):
    """Deploy DLLs from a snapshot (or latest) to the game directory."""
    game_dir = args.game_dir
    if not os.path.isdir(game_dir):
        print(f"ERROR: Game directory not found: {game_dir}")
        sys.exit(1)

    # Resolve snapshot source
    snap_dir = None
    if args.source:
        # Direct path?
        if os.path.isdir(args.source):
            snap_dir = args.source
        else:
            # Search by label or partial name
            snap_dir = _find_snapshot(args.snapshot_dir, args.source)
    else:
        # Use latest
        snap_dir = _find_latest_snapshot(args.snapshot_dir)

    if not snap_dir:
        print("ERROR: No snapshot found")
        sys.exit(1)

    # Read metadata if available
    meta_path = os.path.join(snap_dir, "snapshot.json")
    if os.path.exists(meta_path):
        with open(meta_path) as f:
            meta = json.load(f)
        label = meta.get("label", "")
        print(f"Deploying snapshot: {os.path.basename(snap_dir)}")
        if label:
            print(f"  Label: {label}")
    else:
        print(f"Deploying from: {snap_dir}")

    # Copy DLLs to game dir
    dlls = find_dlls(snap_dir)
    if not dlls:
        print(f"ERROR: No DLL files in {snap_dir}")
        sys.exit(1)

    deployed = 0
    for dll in dlls:
        src = os.path.join(snap_dir, dll)
        dst = os.path.join(game_dir, dll)
        # Back up existing if present
        if os.path.exists(dst):
            bak = dst + ".bak"
            if not os.path.exists(bak):
                shutil.copy2(dst, bak)
        shutil.copy2(src, dst)
        size_kb = os.path.getsize(src) / 1024
        print(f"  {dll} ({size_kb:.0f} KB)")
        deployed += 1

    print(f"\nDeployed {deployed} DLLs to {game_dir}")


def cmd_list(args):
    """List all snapshots."""
    snap_root = args.snapshot_dir
    if not os.path.isdir(snap_root):
        print(f"No snapshots found (directory doesn't exist: {snap_root})")
        return

    entries = []
    for name in sorted(os.listdir(snap_root)):
        snap_path = os.path.join(snap_root, name)
        if not os.path.isdir(snap_path):
            continue

        meta_path = os.path.join(snap_path, "snapshot.json")
        if os.path.exists(meta_path):
            with open(meta_path) as f:
                meta = json.load(f)
        else:
            dlls = find_dlls(snap_path)
            meta = {
                "timestamp": name,
                "label": "",
                "dll_count": len(dlls),
                "total_size": sum(os.path.getsize(os.path.join(snap_path, d)) for d in dlls),
            }

        entries.append((name, meta))

    if not entries:
        print("No snapshots found.")
        return

    print(f"{'Name':<20} {'DLLs':>5} {'Size':>8}  Label")
    print("-" * 60)
    for name, meta in entries:
        size_mb = meta.get("total_size", 0) / (1024 * 1024)
        label = meta.get("label", "")
        dll_count = meta.get("dll_count", 0)
        print(f"{name:<20} {dll_count:>5} {size_mb:>6.1f}MB  {label}")

    print(f"\n{len(entries)} snapshot(s) in {snap_root}")


def _find_latest_snapshot(snap_root):
    """Find the most recent snapshot directory."""
    if not os.path.isdir(snap_root):
        return None
    dirs = [d for d in os.listdir(snap_root)
            if os.path.isdir(os.path.join(snap_root, d))]
    if not dirs:
        return None
    return os.path.join(snap_root, sorted(dirs)[-1])


def _find_snapshot(snap_root, query):
    """Find a snapshot by label or partial name."""
    if not os.path.isdir(snap_root):
        return None

    for name in sorted(os.listdir(snap_root), reverse=True):
        snap_path = os.path.join(snap_root, name)
        if not os.path.isdir(snap_path):
            continue

        # Match by name substring
        if query in name:
            return snap_path

        # Match by label
        meta_path = os.path.join(snap_path, "snapshot.json")
        if os.path.exists(meta_path):
            with open(meta_path) as f:
                meta = json.load(f)
            if query.lower() in meta.get("label", "").lower():
                return snap_path

    return None


def main():
    parser = argparse.ArgumentParser(
        description="Snapshot and deploy transplanted DLLs")
    sub = parser.add_subparsers(dest="command", required=True)

    # snapshot
    p_snap = sub.add_parser("snapshot", help="Create a snapshot")
    p_snap.add_argument("--label", default="",
                        help="Description label for the snapshot")
    p_snap.add_argument("--source-dir", default=DEFAULT_SOURCE,
                        help=f"Source directory with DLLs (default: {DEFAULT_SOURCE})")
    p_snap.add_argument("--snapshot-dir", default=DEFAULT_SNAPSHOT_DIR,
                        help=f"Snapshot storage root (default: {DEFAULT_SNAPSHOT_DIR})")

    # deploy
    p_deploy = sub.add_parser("deploy", help="Deploy a snapshot to game dir")
    p_deploy.add_argument("--from", dest="source", default=None,
                          help="Snapshot name, label, or path (default: latest)")
    p_deploy.add_argument("--game-dir", default=DEFAULT_GAME_DIR,
                          help=f"Game directory (default: {DEFAULT_GAME_DIR})")
    p_deploy.add_argument("--snapshot-dir", default=DEFAULT_SNAPSHOT_DIR,
                          help=f"Snapshot storage root (default: {DEFAULT_SNAPSHOT_DIR})")

    # list
    p_list = sub.add_parser("list", help="List all snapshots")
    p_list.add_argument("--snapshot-dir", default=DEFAULT_SNAPSHOT_DIR,
                        help=f"Snapshot storage root (default: {DEFAULT_SNAPSHOT_DIR})")

    args = parser.parse_args()

    if args.command == "snapshot":
        cmd_snapshot(args)
    elif args.command == "deploy":
        cmd_deploy(args)
    elif args.command == "list":
        cmd_list(args)


if __name__ == "__main__":
    main()
