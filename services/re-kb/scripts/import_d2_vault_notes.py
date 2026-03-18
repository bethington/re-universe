#!/usr/bin/env python3
"""Import the 15 D2 knowledge vault markdown files into RE-KB as notes.

Usage:
    python scripts/import_d2_vault_notes.py \
        --api-url http://localhost:8422 \
        --source-dir C:/tmp/d2_knowledge_vault

Or direct DB mode:
    python scripts/import_d2_vault_notes.py \
        --db-url postgresql://user:PASSWORD@localhost:5432/bsim \
        --source-dir C:/tmp/d2_knowledge_vault
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def extract_title(content: str) -> str:
    """Extract title from first # heading, or return empty string."""
    for line in content.split("\n"):
        line = line.strip()
        if line.startswith("# ") and not line.startswith("## "):
            return line[2:].strip()
    return ""


def extract_tags(content: str) -> list[str]:
    """Extract #tags from content (typically from ## Metadata section)."""
    tags: set[str] = set()
    for match in re.finditer(r"(?<!\w)#([A-Za-z][A-Za-z0-9_-]*)", content):
        tag = match.group(1)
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


# ---------------------------------------------------------------------------
# API mode
# ---------------------------------------------------------------------------

def import_via_api(records: list[dict[str, Any]], api_url: str) -> dict[str, int]:
    """POST each note to the RE-KB API."""
    import urllib.request
    import urllib.error

    stats = {"imported": 0, "skipped": 0, "errors": 0}
    url = f"{api_url.rstrip('/')}/notes/"

    for rec in records:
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
                    result = json.loads(resp.read().decode())
                    print(f"  OK  [{result.get('id', '?')}] {rec['title']}")
                else:
                    stats["skipped"] += 1
                    print(f"  SKIP {rec['title']} (status {resp.status})")
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            if e.code == 409 or "duplicate" in body.lower() or "unique" in body.lower():
                stats["skipped"] += 1
                print(f"  SKIP {rec['title']} (already exists)")
            else:
                stats["errors"] += 1
                print(f"  ERR  {rec['title']}: [{e.code}] {body[:200]}", file=sys.stderr)
        except Exception as e:
            stats["errors"] += 1
            print(f"  ERR  {rec['title']}: {e}", file=sys.stderr)

    return stats


# ---------------------------------------------------------------------------
# Direct DB mode
# ---------------------------------------------------------------------------

def import_via_db(records: list[dict[str, Any]], db_url: str) -> dict[str, int]:
    """Insert notes directly into re_kb.notes using psycopg2."""
    import psycopg2

    stats = {"imported": 0, "skipped": 0, "errors": 0}
    conn = psycopg2.connect(db_url)
    cur = conn.cursor()

    try:
        for rec in records:
            content_hash = hashlib.sha256(rec["content"].encode()).hexdigest()
            file_path = f"D2_Research/{rec['file_path']}" if rec.get("file_path") else None

            try:
                cur.execute(
                    """
                    INSERT INTO re_kb.notes
                        (title, file_path, content, content_hash, folder,
                         tags, wikilinks, frontmatter, source)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (file_path) DO NOTHING
                    """,
                    (
                        rec["title"], file_path, rec["content"],
                        content_hash, rec["folder"],
                        rec["tags"], rec["wikilinks"],
                        json.dumps(rec.get("frontmatter", {})),
                        rec["source"],
                    ),
                )
                if cur.rowcount > 0:
                    stats["imported"] += 1
                    print(f"  OK   {rec['title']}")
                else:
                    stats["skipped"] += 1
                    print(f"  SKIP {rec['title']} (already exists)")
                conn.commit()
            except Exception as e:
                conn.rollback()
                stats["errors"] += 1
                print(f"  ERR  {rec['title']}: {e}", file=sys.stderr)
    finally:
        cur.close()
        conn.close()

    return stats


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Import D2 knowledge vault notes into RE-KB"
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
        "--source-dir", default="C:/tmp/d2_knowledge_vault",
        help="Path to D2 knowledge vault files (default: C:/tmp/d2_knowledge_vault)",
    )
    args = parser.parse_args()

    if not args.api_url and not args.db_url:
        parser.error("Must specify either --api-url or --db-url")

    source_dir = Path(args.source_dir)
    if not source_dir.is_dir():
        print(f"ERROR: Source directory does not exist: {source_dir}", file=sys.stderr)
        sys.exit(1)

    # Discover D2_*.md files (exclude helper scripts like deploy_*.py)
    md_files = sorted(source_dir.glob("D2_*.md"))
    if not md_files:
        print(f"No D2_*.md files found in {source_dir}")
        return

    print(f"Found {len(md_files)} D2 knowledge vault files in {source_dir}")
    print()

    # Build records
    records: list[dict[str, Any]] = []
    for file_path in md_files:
        content = file_path.read_text(encoding="utf-8", errors="replace")
        title = extract_title(content) or file_path.stem.replace("_", " ")
        tags = extract_tags(content)
        wikilinks = extract_wikilinks(content)

        # Add common tags based on filename patterns
        if "D2" not in tags:
            tags.append("D2")
        if "Struct" in file_path.name and "struct" not in tags:
            tags.append("struct")
        if "Data_Tables" in file_path.name and "data-tables" not in tags:
            tags.append("data-tables")
        tags = sorted(set(tags))

        records.append({
            "title": title,
            "file_path": file_path.name,
            "content": content,
            "folder": "D2_Research",
            "tags": tags,
            "wikilinks": wikilinks,
            "frontmatter": {},
            "source": "import",
        })

    # Import
    t0 = time.time()
    if args.api_url:
        stats = import_via_api(records, args.api_url)
    else:
        stats = import_via_db(records, args.db_url)
    elapsed = time.time() - t0

    print(f"\nDone in {elapsed:.1f}s")
    print(f"  Imported: {stats['imported']}")
    print(f"  Skipped:  {stats['skipped']}")
    print(f"  Errors:   {stats['errors']}")


if __name__ == "__main__":
    main()
