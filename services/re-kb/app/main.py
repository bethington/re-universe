"""RE Knowledge Base — FastAPI application entry point."""

from __future__ import annotations

import asyncio
import logging
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.database import close_db, fetch, fetchrow, init_db, get_pool
from app.embeddings import embedding_service

logger = logging.getLogger(__name__)

# Track vault sync state at module level so /health and /stats can read it.
_vault_sync_task: asyncio.Task | None = None
_vault_last_sync: datetime | None = None


async def _vault_sync_loop() -> None:
    """Periodically scan the Obsidian vault and ingest changed notes."""
    global _vault_last_sync
    while True:
        try:
            # Actual sync logic will live in a dedicated service module.
            # For now, just record that we ran.
            _vault_last_sync = datetime.now(timezone.utc)
            logger.debug("Vault sync tick (stub)")
        except Exception:
            logger.exception("Vault sync error")
        await asyncio.sleep(settings.vault_sync_interval)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup / shutdown lifecycle."""
    global _vault_sync_task

    # --- startup ---
    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-8s %(name)s — %(message)s",
    )
    logger.info("Starting %s v%s", settings.service_name, settings.version)

    await init_db()
    await embedding_service.initialize()

    _vault_sync_task = asyncio.create_task(_vault_sync_loop())
    logger.info("Vault sync background task started (interval=%ds)", settings.vault_sync_interval)

    yield

    # --- shutdown ---
    if _vault_sync_task is not None:
        _vault_sync_task.cancel()
        try:
            await _vault_sync_task
        except asyncio.CancelledError:
            pass

    await embedding_service.close()
    await close_db()
    logger.info("%s shut down cleanly", settings.service_name)


app = FastAPI(
    title="RE Knowledge Base",
    version=settings.version,
    lifespan=lifespan,
)

# CORS — wide open for local dev
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# Import and include routers (lazy — modules created separately).
# Guard with try/except so the app starts even before route modules exist.
# ---------------------------------------------------------------------------

def _include_routers() -> None:
    """Import route modules and attach them to the app."""
    router_specs = [
        ("app.routes.notes", "/v1/notes", ["notes"]),
        ("app.routes.structs", "/v1/structs", ["structs"]),
        ("app.routes.functions", "/v1/functions", ["functions"]),
        ("app.routes.search", "/v1/search", ["search"]),
        ("app.routes.graph", "/v1/graph", ["graph"]),
        ("app.routes.doc_archive", "/v1/doc_archive", ["doc_archive"]),
    ]
    import importlib
    for module_path, prefix, tags in router_specs:
        try:
            mod = importlib.import_module(module_path)
            app.include_router(mod.router, prefix=prefix, tags=tags)
            logger.info("Registered router %s at %s", module_path, prefix)
        except (ImportError, AttributeError) as exc:
            logger.warning("Skipping router %s: %s", module_path, exc)


_include_routers()


# ---------------------------------------------------------------------------
# Top-level endpoints
# ---------------------------------------------------------------------------

@app.get("/health")
async def health():
    """Liveness / readiness probe."""
    pool_ok = False
    try:
        pool = get_pool()
        pool_ok = pool.get_size() > 0
    except RuntimeError:
        pass

    return {
        "status": "ok" if pool_ok else "degraded",
        "database": pool_ok,
        "embedding_service": embedding_service.is_ready,
        "vault_sync": _vault_sync_task is not None and not _vault_sync_task.done(),
        "vault_last_sync": _vault_last_sync.isoformat() if _vault_last_sync else None,
    }


@app.get("/stats")
async def stats():
    """Aggregate counts across all tables."""
    t0 = time.monotonic()

    note_count = 0
    function_count = 0
    struct_count = 0

    try:
        row = await fetchrow(
            "SELECT "
            "(SELECT count(*) FROM re_kb.notes) AS notes, "
            "(SELECT count(*) FROM re_kb.functions) AS functions, "
            "(SELECT count(*) FROM re_kb.structs) AS structs"
        )
        if row:
            note_count = row["notes"]
            function_count = row["functions"]
            struct_count = row["structs"]
    except Exception:
        logger.exception("Failed to fetch stats")

    return {
        "notes": note_count,
        "functions": function_count,
        "structs": struct_count,
        "vault_last_sync": _vault_last_sync.isoformat() if _vault_last_sync else None,
        "timing_ms": round((time.monotonic() - t0) * 1000, 2),
    }


@app.get("/v1/embeddings")
async def embeddings_compat(text: str):
    """Compatibility endpoint (mirrors existing :8420 interface)."""
    vec = await embedding_service.generate(text)
    return {"embedding": vec, "model": settings.embedding_model, "dimension": len(vec)}


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
        reload=False,
    )
