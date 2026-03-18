"""AsyncPG connection pool manager with migration support."""

from __future__ import annotations

import logging
from pathlib import Path

import asyncpg

from app.config import settings

logger = logging.getLogger(__name__)

_pool: asyncpg.Pool | None = None

MIGRATIONS_DIR = Path(__file__).parent / "migrations"


async def init_db() -> None:
    """Create the connection pool and run migrations if needed.

    Gracefully degrades if the database is unreachable -- the service
    will start but DB-dependent endpoints will return 503.
    """
    global _pool
    logger.info(
        "Connecting to %s:%s/%s as %s",
        settings.db_host, settings.db_port, settings.db_name, settings.db_user,
    )
    try:
        _pool = await asyncpg.create_pool(
            host=settings.db_host,
            port=settings.db_port,
            database=settings.db_name,
            user=settings.db_user,
            password=settings.db_password or None,
            min_size=2,
            max_size=10,
            command_timeout=30,
        )

        # Run migrations if the re_kb schema does not exist yet.
        async with _pool.acquire() as conn:
            schema_exists = await conn.fetchval(
                "SELECT EXISTS(SELECT 1 FROM information_schema.schemata "
                "WHERE schema_name = 're_kb')"
            )
            if not schema_exists:
                logger.info("Schema 're_kb' not found -- running migrations")
                await _run_migrations(conn)
            else:
                logger.info("Schema 're_kb' already exists -- skipping migrations")
    except Exception as exc:
        logger.warning("Database connection failed: %s -- service will start without DB", exc)
        _pool = None


async def _run_migrations(conn: asyncpg.Connection) -> None:
    """Execute numbered SQL migration files in order."""
    migration_files = sorted(MIGRATIONS_DIR.glob("*.sql"))
    for mf in migration_files:
        logger.info("Running migration: %s", mf.name)
        sql = mf.read_text(encoding="utf-8")
        await conn.execute(sql)
    logger.info("Migrations complete (%d files)", len(migration_files))


async def close_db() -> None:
    """Gracefully close the connection pool."""
    global _pool
    if _pool is not None:
        await _pool.close()
        _pool = None
        logger.info("Database pool closed")


def get_pool() -> asyncpg.Pool:
    """Return the active connection pool (raises if not initialised)."""
    if _pool is None:
        raise RuntimeError("Database pool is not initialised — call init_db() first")
    return _pool


async def execute(query: str, *args) -> str:
    """Execute a query and return the status string."""
    pool = get_pool()
    return await pool.execute(query, *args)


async def fetch(query: str, *args) -> list[asyncpg.Record]:
    """Fetch multiple rows."""
    pool = get_pool()
    return await pool.fetch(query, *args)


async def fetchrow(query: str, *args) -> asyncpg.Record | None:
    """Fetch a single row."""
    pool = get_pool()
    return await pool.fetchrow(query, *args)
