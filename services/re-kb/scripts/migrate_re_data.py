#!/usr/bin/env python3
"""Migrate existing RE data from public schema tables and local files into re_kb tables.

Usage:
    python scripts/migrate_re_data.py \
        --db-url postgresql://user:PASSWORD@localhost:5432/bsim

Tasks:
    1. Import documented_functions from public.documented_functions -> re_kb.functions
    2. Apply ordinal_mappings from public.ordinal_mappings -> UPDATE re_kb.functions
    3. Import structs from C:/tmp/d2_knowledge_vault/D2_Struct_*.md files
    4. Import data tables from C:/tmp/d2_knowledge_vault/D2_Data_Tables.md

Options:
    --struct-dir    Override path to D2 knowledge vault (default: C:/tmp/d2_knowledge_vault)
    --skip-functions  Skip function import step
    --skip-ordinals   Skip ordinal mapping step
    --skip-structs    Skip struct import step
    --skip-tables     Skip data table import step
    --dry-run         Show what would be done without writing
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Step 1: Import documented_functions -> re_kb.functions
# ---------------------------------------------------------------------------

def import_functions(conn, dry_run: bool) -> int:
    """Copy documented_functions from public schema to re_kb.functions."""
    cur = conn.cursor()

    # Check source table exists
    cur.execute(
        "SELECT EXISTS(SELECT 1 FROM information_schema.tables "
        "WHERE table_schema = 'public' AND table_name = 'documented_functions')"
    )
    if not cur.fetchone()[0]:
        print("  WARNING: public.documented_functions does not exist, skipping")
        cur.close()
        return 0

    cur.execute("SELECT COUNT(*) FROM public.documented_functions")
    total = cur.fetchone()[0]
    print(f"  Source: {total} rows in public.documented_functions")

    if dry_run:
        print(f"  [DRY RUN] Would import up to {total} functions")
        cur.close()
        return 0

    # Map columns: address, binary_name, version, new_name->name,
    # prototype, plate_comment, score, classification, game_system
    cur.execute(
        """
        INSERT INTO re_kb.functions
            (address, binary_name, version, name, prototype, plate_comment,
             score, classification, game_system)
        SELECT
            df.address,
            df.binary_name,
            df.version,
            df.new_name,
            df.prototype,
            df.plate_comment,
            df.score,
            df.classification,
            df.game_system
        FROM public.documented_functions df
        ON CONFLICT (address, binary_name, version) DO NOTHING
        """
    )
    count = cur.rowcount
    conn.commit()
    cur.close()
    print(f"  Imported {count} functions ({total - count} already existed)")
    return count


# ---------------------------------------------------------------------------
# Step 2: Apply ordinal_mappings to re_kb.functions
# ---------------------------------------------------------------------------

def apply_ordinals(conn, dry_run: bool) -> int:
    """Update re_kb.functions with ordinal + calling_convention from public.ordinal_mappings."""
    cur = conn.cursor()

    # Check source table exists
    cur.execute(
        "SELECT EXISTS(SELECT 1 FROM information_schema.tables "
        "WHERE table_schema = 'public' AND table_name = 'ordinal_mappings')"
    )
    if not cur.fetchone()[0]:
        print("  WARNING: public.ordinal_mappings does not exist, skipping")
        cur.close()
        return 0

    cur.execute("SELECT COUNT(*) FROM public.ordinal_mappings")
    total = cur.fetchone()[0]
    print(f"  Source: {total} ordinal mappings in public.ordinal_mappings")

    if dry_run:
        print(f"  [DRY RUN] Would apply up to {total} ordinal mappings")
        cur.close()
        return 0

    # Match by function_name + binary_name + version
    cur.execute(
        """
        UPDATE re_kb.functions f
        SET
            ordinal = om.ordinal,
            calling_convention = om.calling_convention
        FROM public.ordinal_mappings om
        WHERE f.name = om.function_name
          AND f.binary_name = om.binary_name
          AND f.version = om.version
          AND (f.ordinal IS NULL OR f.ordinal != om.ordinal)
        """
    )
    count = cur.rowcount
    conn.commit()
    cur.close()
    print(f"  Applied ordinals to {count} functions")
    return count


# ---------------------------------------------------------------------------
# Step 3: Import structs from D2_Struct_*.md files
# ---------------------------------------------------------------------------

def parse_struct_file(file_path: Path) -> dict[str, Any] | None:
    """Parse a D2_Struct_*.md file into a struct record with fields."""
    content = file_path.read_text(encoding="utf-8", errors="replace")

    # Extract struct name from first heading
    title_match = re.search(r"^#\s+(.+?)$", content, re.MULTILINE)
    if not title_match:
        return None
    title = title_match.group(1).strip()

    # Extract struct name from title (e.g. "UnitAny Structure Layout" -> "UnitAny")
    name_match = re.match(r"(\w+)", title)
    struct_name = name_match.group(1) if name_match else file_path.stem

    # Determine binary name from filename or content
    binary_name = None
    if "D2Common" in content or "D2Common" in file_path.name:
        binary_name = "D2Common.dll"
    elif "D2Game" in content:
        binary_name = "D2Game.dll"
    elif "D2Client" in content:
        binary_name = "D2Client.dll"

    # Extract total size if mentioned (e.g. "0x48C bytes")
    size_match = re.search(r"(\d+|0x[0-9A-Fa-f]+)\s*bytes", content)
    size_bytes = None
    if size_match:
        val = size_match.group(1)
        size_bytes = int(val, 16) if val.startswith("0x") else int(val)

    # Extract source file if mentioned
    source_file = None
    src_match = re.search(r"[Ss]ource:?\s+(\w+\.(?:cpp|c|h))", content)
    if src_match:
        source_file = src_match.group(1)

    # Parse the main Structure Definition table
    fields = parse_struct_table(content)

    # Notes = everything after the table up to ## Metadata
    notes = title

    return {
        "name": struct_name,
        "binary_name": binary_name,
        "version": "1.13d",
        "size_bytes": size_bytes,
        "source_file": source_file,
        "notes": notes,
        "fields": fields,
    }


def parse_struct_table(content: str) -> list[dict[str, Any]]:
    """Parse markdown table rows into struct fields.

    Expects rows like: | +0x00 | 4 | dwType | uint | Description |
    """
    fields: list[dict[str, Any]] = []

    # Find table rows with offset pattern
    for match in re.finditer(
        r"\|\s*\+?(0x[0-9A-Fa-f]+)\s*\|\s*(\d+)\s*\|\s*(\w+)\s*\|\s*([^|]+?)\s*\|\s*([^|]*?)\s*\|",
        content,
    ):
        offset_str, size_str, name, data_type, description = match.groups()
        offset = int(offset_str, 16)
        size = int(size_str)

        fields.append({
            "offset_bytes": offset,
            "name": name.strip(),
            "data_type": data_type.strip(),
            "size_bytes": size,
            "notes": description.strip() or None,
        })

    return fields


def import_structs(conn, struct_dir: Path, dry_run: bool) -> int:
    """Import struct definitions from D2_Struct_*.md files."""
    struct_files = sorted(struct_dir.glob("D2_Struct_*.md"))
    if not struct_files:
        print(f"  No D2_Struct_*.md files found in {struct_dir}")
        return 0

    print(f"  Found {len(struct_files)} struct definition files")

    if dry_run:
        for f in struct_files:
            rec = parse_struct_file(f)
            if rec:
                print(f"    {rec['name']}: {len(rec['fields'])} fields")
        print(f"  [DRY RUN] Would import {len(struct_files)} structs")
        return 0

    cur = conn.cursor()
    count = 0

    for file_path in struct_files:
        rec = parse_struct_file(file_path)
        if not rec:
            print(f"  WARNING: Could not parse {file_path.name}")
            continue

        try:
            # Insert struct
            cur.execute(
                """
                INSERT INTO re_kb.structs
                    (name, binary_name, version, size_bytes, source_file, notes)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (name, binary_name, version) DO UPDATE SET
                    size_bytes = EXCLUDED.size_bytes,
                    source_file = EXCLUDED.source_file,
                    notes = EXCLUDED.notes
                RETURNING id
                """,
                (
                    rec["name"], rec["binary_name"], rec["version"],
                    rec["size_bytes"], rec["source_file"], rec["notes"],
                ),
            )
            struct_id = cur.fetchone()[0]

            # Insert fields
            field_count = 0
            for field in rec["fields"]:
                cur.execute(
                    """
                    INSERT INTO re_kb.struct_fields
                        (struct_id, offset_bytes, name, data_type, size_bytes, notes)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (struct_id, offset_bytes) DO UPDATE SET
                        name = EXCLUDED.name,
                        data_type = EXCLUDED.data_type,
                        size_bytes = EXCLUDED.size_bytes,
                        notes = EXCLUDED.notes
                    """,
                    (
                        struct_id, field["offset_bytes"], field["name"],
                        field["data_type"], field["size_bytes"], field["notes"],
                    ),
                )
                field_count += 1

            conn.commit()
            count += 1
            print(f"    {rec['name']}: {field_count} fields imported")

        except Exception as e:
            conn.rollback()
            print(f"  ERROR importing {file_path.name}: {e}", file=sys.stderr)

    cur.close()
    return count


# ---------------------------------------------------------------------------
# Step 4: Import data tables from D2_Data_Tables.md
# ---------------------------------------------------------------------------

def parse_data_tables_file(file_path: Path) -> list[dict[str, Any]]:
    """Parse D2_Data_Tables.md to extract sgptDataTables entries."""
    content = file_path.read_text(encoding="utf-8", errors="replace")
    tables: list[dict[str, Any]] = []

    # Parse the main table of offsets
    # Format: | +0xA78 | MonsterStats | 0x1A8 | Description |
    for match in re.finditer(
        r"\|\s*\+?(0x[0-9A-Fa-f]+)\s*\|\s*(\w+)\s*\|\s*(0x[0-9A-Fa-f]+|\d+)"
        r"(?:\s*\((\d+)\))?\s*\|\s*([^|]*?)\s*\|",
        content,
    ):
        offset_str, name, stride_str, stride_dec, description = match.groups()
        base_address = f"sgptDataTables+{offset_str}"

        stride_val = stride_str.strip()
        if stride_val.startswith("0x"):
            stride = int(stride_val, 16)
        else:
            stride = int(stride_val)

        # Try to extract count from description or nearby text
        record_count = None
        count_match = re.search(r"count\s+at\s+\+?(0x[0-9A-Fa-f]+)", description, re.IGNORECASE)
        count_address = None
        if count_match:
            count_address = f"sgptDataTables+{count_match.group(1)}"

        tables.append({
            "name": name.strip(),
            "base_address": base_address,
            "binary_name": "D2Common.dll",
            "version": "1.13d",
            "stride": stride,
            "record_count": record_count,
            "count_address": count_address,
            "notes": description.strip() or None,
        })

    # Also parse standalone table definitions mentioned in prose
    # e.g. "DifficultyLevels Table" with base pointer and stride
    for section_match in re.finditer(
        r"##\s+(\w[\w\s]*?)\s+(?:Table|Data)\s*\n(.*?)(?=\n##|\Z)",
        content,
        re.DOTALL,
    ):
        section_name = section_match.group(1).strip()
        section_body = section_match.group(2)

        # Skip if already captured in the main table
        if any(t["name"] == section_name for t in tables):
            continue

        base_match = re.search(
            r"(?:Base\s+pointer|base):\s*[`]?([^`\n]+)[`]?",
            section_body, re.IGNORECASE,
        )
        stride_match = re.search(
            r"[Ss]tride:\s*(0x[0-9A-Fa-f]+|\d+)",
            section_body,
        )

        if base_match and stride_match:
            stride_val = stride_match.group(1)
            stride = int(stride_val, 16) if stride_val.startswith("0x") else int(stride_val)
            tables.append({
                "name": section_name.replace(" ", ""),
                "base_address": base_match.group(1).strip(),
                "binary_name": "D2Common.dll",
                "version": "1.13d",
                "stride": stride,
                "record_count": None,
                "count_address": None,
                "notes": f"Parsed from {section_name} section",
            })

    return tables


def import_data_tables(conn, struct_dir: Path, dry_run: bool) -> int:
    """Import data table definitions from D2_Data_Tables.md."""
    dt_file = struct_dir / "D2_Data_Tables.md"
    if not dt_file.exists():
        print(f"  WARNING: {dt_file} not found, skipping")
        return 0

    tables = parse_data_tables_file(dt_file)
    print(f"  Parsed {len(tables)} data table definitions")

    if dry_run:
        for t in tables:
            print(f"    {t['name']}: base={t['base_address']} stride={t['stride']}")
        print(f"  [DRY RUN] Would import {len(tables)} data tables")
        return 0

    cur = conn.cursor()
    count = 0

    for t in tables:
        try:
            cur.execute(
                """
                INSERT INTO re_kb.data_tables
                    (name, base_address, binary_name, version, stride,
                     record_count, count_address, notes)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (name, binary_name, version) DO UPDATE SET
                    base_address = EXCLUDED.base_address,
                    stride = EXCLUDED.stride,
                    record_count = EXCLUDED.record_count,
                    count_address = EXCLUDED.count_address,
                    notes = EXCLUDED.notes
                """,
                (
                    t["name"], t["base_address"], t["binary_name"],
                    t["version"], t["stride"], t["record_count"],
                    t["count_address"], t["notes"],
                ),
            )
            count += 1
        except Exception as e:
            conn.rollback()
            print(f"  ERROR importing data table {t['name']}: {e}", file=sys.stderr)

    conn.commit()
    cur.close()
    print(f"  Imported {count} data tables")
    return count


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Migrate existing RE data into re_kb tables"
    )
    parser.add_argument(
        "--db-url", required=True,
        help="PostgreSQL connection URL (e.g. postgresql://user:PASS@localhost:5432/bsim)",
    )
    parser.add_argument(
        "--struct-dir", default="C:/tmp/d2_knowledge_vault",
        help="Path to D2 knowledge vault files (default: C:/tmp/d2_knowledge_vault)",
    )
    parser.add_argument("--skip-functions", action="store_true")
    parser.add_argument("--skip-ordinals", action="store_true")
    parser.add_argument("--skip-structs", action="store_true")
    parser.add_argument("--skip-tables", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    import psycopg2
    conn = psycopg2.connect(args.db_url)
    struct_dir = Path(args.struct_dir)

    stats: dict[str, int] = {}
    t0 = time.time()

    try:
        # Step 1: Import functions
        if not args.skip_functions:
            print("\n[Step 1/4] Importing documented_functions -> re_kb.functions")
            stats["functions"] = import_functions(conn, args.dry_run)
        else:
            print("\n[Step 1/4] Skipped (--skip-functions)")

        # Step 2: Apply ordinals
        if not args.skip_ordinals:
            print("\n[Step 2/4] Applying ordinal_mappings -> re_kb.functions")
            stats["ordinals"] = apply_ordinals(conn, args.dry_run)
        else:
            print("\n[Step 2/4] Skipped (--skip-ordinals)")

        # Step 3: Import structs
        if not args.skip_structs:
            print("\n[Step 3/4] Importing struct definitions from markdown files")
            if struct_dir.is_dir():
                stats["structs"] = import_structs(conn, struct_dir, args.dry_run)
            else:
                print(f"  WARNING: Struct directory not found: {struct_dir}")
                stats["structs"] = 0
        else:
            print("\n[Step 3/4] Skipped (--skip-structs)")

        # Step 4: Import data tables
        if not args.skip_tables:
            print("\n[Step 4/4] Importing data table definitions")
            if struct_dir.is_dir():
                stats["data_tables"] = import_data_tables(conn, struct_dir, args.dry_run)
            else:
                print(f"  WARNING: Struct directory not found: {struct_dir}")
                stats["data_tables"] = 0
        else:
            print("\n[Step 4/4] Skipped (--skip-tables)")

    finally:
        conn.close()

    elapsed = time.time() - t0
    print(f"\n{'='*60}")
    print(f"Migration complete in {elapsed:.1f}s")
    for key, val in stats.items():
        print(f"  {key}: {val}")
    print(f"{'='*60}")


if __name__ == "__main__":
    main()
