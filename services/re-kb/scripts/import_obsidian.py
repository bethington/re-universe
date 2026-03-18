#!/usr/bin/env python3
"""One-time import of Obsidian vault notes into the re_kb.notes table.

Usage (API mode):
    python scripts/import_obsidian.py \
        --api-url http://localhost:8422 \
        --vault-path /path/to/your/obsidian/Notes

Usage (direct DB mode):
    python scripts/import_obsidian.py \
        --db-url postgresql://user:PASSWORD@localhost:5432/bsim \
        --vault-path /path/to/your/obsidian/Notes

Options:
    --dry-run   Count files without importing
    --batch-size  Number of notes per batch (API mode, default 50)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

def parse_frontmatter(content: str) -> tuple[dict[str, Any], str]:
    """Extract YAML frontmatter from markdown content.

    Returns (frontmatter_dict, content_without_frontmatter).
    """
    if not content.startswith("---"):
        return {}, content

    end = content.find("\n---", 3)
    if end == -1:
        return {}, content

    yaml_block = content[3:end].strip()
    body = content[end + 4:].lstrip("\n")

    # Simple YAML parser (key: value pairs, no nested structures)
    fm: dict[str, Any] = {}
    for line in yaml_block.split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line:
            key, _, value = line.partition(":")
            key = key.strip()
            value = value.strip()
            # Handle YAML lists on a single line: [a, b, c]
            if value.startswith("[") and value.endswith("]"):
                items = [v.strip().strip("'\"") for v in value[1:-1].split(",")]
                fm[key] = [i for i in items if i]
            elif value.lower() in ("true", "false"):
                fm[key] = value.lower() == "true"
            elif value.isdigit():
                fm[key] = int(value)
            else:
                fm[key] = value.strip("'\"") if value else ""

    return fm, body


def extract_title(content: str) -> str | None:
    """Extract title from first # heading."""
    for line in content.split("\n"):
        line = line.strip()
        if line.startswith("# ") and not line.startswith("## "):
            return line[2:].strip()
    return None


def extract_tags(content: str) -> list[str]:
    """Extract #tags from content, excluding ## headings."""
    tags: set[str] = set()
    for match in re.finditer(r"(?<!\w)#([A-Za-z][A-Za-z0-9_-]*)", content):
        tag = match.group(1)
        # Exclude if preceded by another # (heading)
        start = match.start()
        if start > 0 and content[start - 1] == "#":
            continue
        tags.add(tag)
    return sorted(tags)


def extract_wikilinks(content: str) -> list[str]:
    """Extract [[wikilinks]] from content."""
    links: set[str] = set()
    for match in re.finditer(r"\[\[([^\]|]+?)(?:\|[^\]]+?)?\]\]", content):
        links.add(match.group(1).strip())
    return sorted(links)


def compute_hash(content: str) -> str:
    """SHA-256 of content."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# File discovery
# ---------------------------------------------------------------------------

def discover_notes(vault_path: Path) -> list[Path]:
    """Walk vault directory for *.md files."""
    notes: list[Path] = []
    for root, _dirs, files in os.walk(vault_path):
        for f in files:
            if f.endswith(".md"):
                notes.append(Path(root) / f)
    notes.sort()
    return notes


def build_note_record(file_path: Path, vault_path: Path) -> dict[str, Any]:
    """Parse a single markdown file into a note record."""
    raw = file_path.read_text(encoding="utf-8", errors="replace")
    rel = file_path.relative_to(vault_path)

    frontmatter, body = parse_frontmatter(raw)
    title = extract_title(body) or file_path.stem
    tags = extract_tags(body)
    wikilinks = extract_wikilinks(body)
    content_hash = compute_hash(raw)

    # Folder = parent directory relative to vault root (None if top-level)
    folder = str(rel.parent) if str(rel.parent) != "." else None

    # Frontmatter tags merged with inline tags
    fm_tags = frontmatter.pop("tags", None)
    if isinstance(fm_tags, list):
        tags = sorted(set(tags) | set(fm_tags))
    elif isinstance(fm_tags, str):
        tags = sorted(set(tags) | {fm_tags})

    return {
        "title": title,
        "file_path": str(rel).replace("\\", "/"),
        "content": raw,
        "content_hash": content_hash,
        "folder": folder,
        "tags": tags,
        "wikilinks": wikilinks,
        "frontmatter": frontmatter,
        "source": "obsidian",
    }


# ---------------------------------------------------------------------------
# API mode
# ---------------------------------------------------------------------------

def import_via_api(
    records: list[dict[str, Any]],
    api_url: str,
    batch_size: int,
    dry_run: bool,
) -> dict[str, int]:
    """Import notes via HTTP POST to the RE-KB API."""
    import urllib.request
    import urllib.error

    stats = {"imported": 0, "skipped": 0, "errors": 0}
    url = f"{api_url.rstrip('/')}/notes/"
    total = len(records)

    if dry_run:
        print(f"[DRY RUN] Would import {total} notes to {url}")
        return {"imported": 0, "skipped": 0, "errors": 0, "total": total}

    for i, rec in enumerate(records, 1):
        payload = json.dumps(rec).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                if resp.status == 201:
                    stats["imported"] += 1
                else:
                    stats["skipped"] += 1
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            # 409 or duplicate = skip
            if e.code == 409 or "duplicate" in body.lower() or "unique" in body.lower():
                stats["skipped"] += 1
            else:
                stats["errors"] += 1
                print(f"  ERROR [{e.code}] {rec['title']}: {body[:200]}", file=sys.stderr)
        except Exception as e:
            stats["errors"] += 1
            print(f"  ERROR {rec['title']}: {e}", file=sys.stderr)

        if i % 25 == 0 or i == total:
            print(f"  [{i}/{total}] imported={stats['imported']} "
                  f"skipped={stats['skipped']} errors={stats['errors']}")

    return stats


# ---------------------------------------------------------------------------
# Direct DB mode
# ---------------------------------------------------------------------------

def import_via_db(
    records: list[dict[str, Any]],
    db_url: str,
    dry_run: bool,
) -> dict[str, int]:
    """Import notes directly into re_kb.notes using psycopg2."""
    import psycopg2
    import psycopg2.extras

    stats = {"imported": 0, "skipped": 0, "errors": 0}
    total = len(records)

    if dry_run:
        print(f"[DRY RUN] Would import {total} notes to {db_url.split('@')[1]}")
        return {"imported": 0, "skipped": 0, "errors": 0, "total": total}

    conn = psycopg2.connect(db_url)
    cur = conn.cursor()

    try:
        for i, rec in enumerate(records, 1):
            try:
                # Check if note already exists with same content_hash
                cur.execute(
                    "SELECT id, content_hash FROM re_kb.notes WHERE file_path = %s",
                    (rec["file_path"],),
                )
                existing = cur.fetchone()

                if existing and existing[1] == rec["content_hash"]:
                    stats["skipped"] += 1
                    continue

                if existing:
                    # Update existing note
                    cur.execute(
                        """
                        UPDATE re_kb.notes SET
                            title = %s, content = %s, content_hash = %s,
                            folder = %s, tags = %s, wikilinks = %s,
                            frontmatter = %s, source = %s
                        WHERE id = %s
                        """,
                        (
                            rec["title"], rec["content"], rec["content_hash"],
                            rec["folder"], rec["tags"], rec["wikilinks"],
                            json.dumps(rec["frontmatter"]), rec["source"],
                            existing[0],
                        ),
                    )
                    stats["imported"] += 1
                else:
                    # Insert new note
                    cur.execute(
                        """
                        INSERT INTO re_kb.notes
                            (title, file_path, content, content_hash, folder,
                             tags, wikilinks, frontmatter, source)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (file_path) DO NOTHING
                        """,
                        (
                            rec["title"], rec["file_path"], rec["content"],
                            rec["content_hash"], rec["folder"],
                            rec["tags"], rec["wikilinks"],
                            json.dumps(rec["frontmatter"]), rec["source"],
                        ),
                    )
                    if cur.rowcount > 0:
                        stats["imported"] += 1
                    else:
                        stats["skipped"] += 1

                if i % 100 == 0:
                    conn.commit()

            except Exception as e:
                stats["errors"] += 1
                print(f"  ERROR {rec['title']}: {e}", file=sys.stderr)
                conn.rollback()

            if i % 100 == 0 or i == total:
                print(f"  [{i}/{total}] imported={stats['imported']} "
                      f"skipped={stats['skipped']} errors={stats['errors']}")

        conn.commit()
    finally:
        cur.close()
        conn.close()

    return stats


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Import Obsidian vault notes into RE-KB"
    )
    parser.add_argument(
        "--vault-path", required=True,
        help="Path to Obsidian vault root directory",
    )
    parser.add_argument(
        "--api-url",
        help="RE-KB API URL (e.g. http://localhost:8422)",
    )
    parser.add_argument(
        "--db-url",
        help="Direct DB URL (e.g. postgresql://user:PASS@localhost:5432/bsim)",
    )
    parser.add_argument(
        "--batch-size", type=int, default=50,
        help="Notes per batch in API mode (default: 50)",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Count files without importing",
    )
    args = parser.parse_args()

    if not args.api_url and not args.db_url:
        parser.error("Must specify either --api-url or --db-url")

    vault_path = Path(args.vault_path)
    if not vault_path.is_dir():
        print(f"ERROR: Vault path does not exist: {vault_path}", file=sys.stderr)
        sys.exit(1)

    print(f"Discovering notes in {vault_path} ...")
    files = discover_notes(vault_path)
    print(f"Found {len(files)} markdown files")

    if not files:
        print("Nothing to import.")
        return

    if args.dry_run:
        # Show folder breakdown
        folders: dict[str, int] = {}
        for f in files:
            rel = f.relative_to(vault_path)
            folder = str(rel.parent) if str(rel.parent) != "." else "(root)"
            folders[folder] = folders.get(folder, 0) + 1
        print("\nFolder breakdown:")
        for folder, count in sorted(folders.items(), key=lambda x: -x[1]):
            print(f"  {folder}: {count}")
        print(f"\nTotal: {len(files)} notes (dry run, nothing imported)")
        return

    print("Parsing notes ...")
    t0 = time.time()
    records = []
    parse_errors = 0
    for f in files:
        try:
            records.append(build_note_record(f, vault_path))
        except Exception as e:
            parse_errors += 1
            print(f"  PARSE ERROR {f.name}: {e}", file=sys.stderr)
    elapsed = time.time() - t0
    print(f"Parsed {len(records)} notes in {elapsed:.1f}s ({parse_errors} errors)")

    print("Importing ...")
    t0 = time.time()
    if args.api_url:
        stats = import_via_api(records, args.api_url, args.batch_size, dry_run=False)
    else:
        stats = import_via_db(records, args.db_url, dry_run=False)
    elapsed = time.time() - t0

    print(f"\nDone in {elapsed:.1f}s")
    print(f"  Imported: {stats['imported']}")
    print(f"  Skipped (unchanged): {stats['skipped']}")
    print(f"  Errors: {stats['errors']}")


if __name__ == "__main__":
    main()
