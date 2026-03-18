"""Obsidian vault file sync service using polling."""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from app.services import note_service

logger = logging.getLogger(__name__)

# Regex patterns for markdown parsing
TAG_RE = re.compile(r"(?<!\w)#([a-zA-Z][a-zA-Z0-9_]+)")
WIKILINK_RE = re.compile(r"\[\[([^\]]+)\]\]")
HEADING_RE = re.compile(r"^#\s+(.+)$", re.MULTILINE)
FRONTMATTER_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.DOTALL)


class VaultSyncService:
    """Polls an Obsidian vault directory and syncs .md files to the DB."""

    def __init__(self) -> None:
        self._task: asyncio.Task | None = None
        self._running = False
        self._vault_path: Path | None = None
        self._interval: int = 30
        self.last_sync_time: datetime | None = None
        self.files_synced: int = 0
        self.errors: int = 0

    async def start(self, vault_path: str, interval: int = 30) -> None:
        """Start the background sync loop."""
        self._vault_path = Path(vault_path)
        self._interval = interval
        self._running = True

        if not self._vault_path.exists():
            logger.warning("Vault path %s does not exist yet, will retry", vault_path)

        # Do an initial full sync
        await self.full_sync()

        # Start background polling
        self._task = asyncio.create_task(self._poll_loop())
        logger.info(
            "VaultSyncService started (path=%s, interval=%ds)",
            vault_path, interval,
        )

    async def stop(self) -> None:
        """Stop the sync loop."""
        self._running = False
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        logger.info("VaultSyncService stopped")

    async def _poll_loop(self) -> None:
        """Periodically scan the vault for changes."""
        while self._running:
            try:
                await asyncio.sleep(self._interval)
                await self.full_sync()
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("Error during vault sync cycle")
                self.errors += 1

    async def full_sync(self) -> None:
        """Scan all .md files in the vault and upsert each."""
        if self._vault_path is None or not self._vault_path.exists():
            logger.debug("Vault path not available, skipping sync")
            return

        count = 0
        for md_file in self._vault_path.rglob("*.md"):
            try:
                await self.sync_file(md_file)
                count += 1
            except Exception:
                logger.exception("Failed to sync file: %s", md_file)
                self.errors += 1

        self.files_synced = count
        self.last_sync_time = datetime.now(timezone.utc)
        logger.debug("Full sync complete: %d files processed", count)

    async def sync_file(self, file_path: Path) -> None:
        """Parse a single markdown file and upsert it as a note."""
        if self._vault_path is None:
            return

        raw = file_path.read_text(encoding="utf-8", errors="replace")

        # Parse frontmatter
        frontmatter: dict[str, Any] = {}
        content = raw
        fm_match = FRONTMATTER_RE.match(raw)
        if fm_match:
            try:
                frontmatter = yaml.safe_load(fm_match.group(1)) or {}
            except yaml.YAMLError:
                logger.debug("Invalid YAML frontmatter in %s", file_path)
            content = raw[fm_match.end():]

        # Title: first # heading, or filename
        heading_match = HEADING_RE.search(content)
        title = heading_match.group(1).strip() if heading_match else file_path.stem

        # Tags: #word patterns (exclude heading lines)
        lines_without_headings = "\n".join(
            line for line in content.split("\n")
            if not line.lstrip().startswith("# ")
        )
        tags = list(set(TAG_RE.findall(lines_without_headings)))

        # Wikilinks
        wikilinks = list(set(WIKILINK_RE.findall(content)))

        # Folder relative to vault root
        try:
            rel = file_path.parent.relative_to(self._vault_path)
            folder = str(rel) if str(rel) != "." else None
        except ValueError:
            folder = None

        # Relative file path for storage
        try:
            rel_file = str(file_path.relative_to(self._vault_path))
        except ValueError:
            rel_file = str(file_path)

        await note_service.upsert_from_file(
            file_path=rel_file,
            content=content,
            title=title,
            folder=folder,
            tags=tags,
            wikilinks=wikilinks,
            frontmatter=frontmatter,
        )


# Global singleton
vault_sync = VaultSyncService()
