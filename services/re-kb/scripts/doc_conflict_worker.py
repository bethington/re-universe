#!/usr/bin/env python3
"""Background worker that drains the doc_conflict_queue.

Polls the archive's /v1/doc_archive/conflicts endpoint for pending conflicts,
asks an AI provider to judge each one, and POSTs the decision back via
/v1/doc_archive/conflicts/{id}/resolve. Implements the Q6-E async layer:
heuristics couldn't resolve a field-level conflict, so the AI picks.

Usage:
    python doc_conflict_worker.py [--once] [--archive URL] [--model MODEL]
                                  [--poll SECONDS] [--max N]

Environment:
    RE_KB_ARCHIVE_URL    archive base URL (default http://localhost:8422)
    ANTHROPIC_API_KEY    required (uses claude-haiku for cost)
    DOC_CONFLICT_MODEL   override model name (default claude-haiku-4-5-20251001)
    DOC_CONFLICT_POLL_S  poll interval when queue is empty (default 30)
    DOC_CONFLICT_MAX     max conflicts to process per drain (default 20)

Exit codes:
    0 normal stop (--once and queue drained, or SIGTERM)
    1 fatal error (config / network / API key missing)
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import time
from typing import Any

import requests

logger = logging.getLogger("doc_conflict_worker")


DEFAULT_MODEL = "claude-haiku-4-5-20251001"
DEFAULT_POLL_SECONDS = 30
DEFAULT_MAX_PER_DRAIN = 20

_stop = False


def _handle_signal(signum, frame):  # noqa: ARG001
    global _stop
    logger.info("signal %d received; stopping after current item", signum)
    _stop = True


def _build_prompt(conflict: dict) -> tuple[str, str]:
    """Build a (system, user) prompt for the AI judge.

    The system prompt locks the response shape; the user prompt frames the
    specific conflict. Field-agnostic — relies on the model to inspect the
    JSON values and pick a winner or synthesize a merge.
    """
    field = conflict["field_name"]
    existing = conflict["existing_value"]
    incoming = conflict["incoming_value"]
    func_ctx = conflict.get("function_context") or {}
    binary = conflict.get("binary_name", "?")
    version = conflict.get("version", "?")
    address = conflict.get("address", "?")
    function_name = conflict.get("function_name", "?")

    system = (
        "You are a reverse-engineering documentation arbiter. Two records "
        "describe the same function field but differ. Pick the better one or "
        "synthesize a merged value. Reply with strict JSON only — no prose, "
        "no markdown fences. Schema:\n"
        '  {"chosen": "existing" | "incoming" | "merged", '
        '"value": <picked or merged value, same shape as inputs>, '
        '"rationale": "<one short sentence>", "confidence": <0.0-1.0>}\n'
        "If chosen='existing' or 'incoming', set value to the corresponding "
        "input value verbatim. If 'merged', synthesize a value that captures "
        "the strongest information from both. Be concise; no fluff."
    )
    user = (
        f"Function: {function_name} at {address} in {binary} v{version}\n"
        f"Field in dispute: {field}\n"
        f"\n"
        f"EXISTING (value + provenance):\n"
        f"{json.dumps(existing, indent=2, default=str)[:2000]}\n"
        f"\n"
        f"INCOMING (value + provenance):\n"
        f"{json.dumps(incoming, indent=2, default=str)[:2000]}\n"
        f"\n"
        f"Function context (may be empty):\n"
        f"{json.dumps(func_ctx, indent=2, default=str)[:1500]}\n"
    )
    return system, user


def _judge_with_anthropic(
    system: str, user: str, model: str
) -> dict | None:
    """Call Claude with prompt-caching on the system prompt. Returns the
    parsed JSON decision, or None on parse / API failure."""
    try:
        from anthropic import Anthropic
    except ImportError:
        logger.error(
            "anthropic SDK not installed — pip install anthropic in the worker env"
        )
        return None

    client = Anthropic()
    try:
        resp = client.messages.create(
            model=model,
            max_tokens=512,
            system=[
                {
                    "type": "text",
                    "text": system,
                    "cache_control": {"type": "ephemeral"},
                }
            ],
            messages=[{"role": "user", "content": user}],
        )
    except Exception as exc:
        logger.warning("Claude call failed: %s", exc)
        return None

    # Concatenate text blocks
    text = "".join(
        block.text for block in resp.content if getattr(block, "type", "") == "text"
    ).strip()
    # Strip code fences just in case the model adds them despite instructions
    if text.startswith("```"):
        text = text.strip("`")
        if text.startswith("json"):
            text = text[4:]
        text = text.strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        logger.warning(
            "Claude returned non-JSON (%s); first 200 chars: %s", exc, text[:200]
        )
        return None


def _drain_once(archive_url: str, model: str, max_n: int) -> int:
    """Drain up to max_n conflicts. Returns number resolved."""
    try:
        r = requests.get(
            f"{archive_url}/v1/doc_archive/conflicts",
            params={"limit": max_n},
            timeout=15,
        )
        r.raise_for_status()
        items = r.json().get("items", [])
    except Exception as exc:
        logger.warning("failed to fetch conflicts: %s", exc)
        return 0

    if not items:
        return 0

    logger.info("draining %d conflict(s)", len(items))
    resolved = 0
    for c in items:
        if _stop:
            break
        cid = c["id"]
        system, user = _build_prompt(c)
        decision = _judge_with_anthropic(system, user, model)
        if decision is None:
            logger.warning("skipping conflict %d — no decision", cid)
            continue

        # Validate basic shape
        chosen = decision.get("chosen")
        if chosen not in ("existing", "incoming", "merged"):
            logger.warning(
                "conflict %d: invalid 'chosen' %r — skipping", cid, chosen
            )
            continue

        try:
            r = requests.post(
                f"{archive_url}/v1/doc_archive/conflicts/{cid}/resolve",
                json=decision,
                timeout=15,
            )
            r.raise_for_status()
            resolved += 1
            logger.info(
                "conflict %d resolved: chosen=%s confidence=%.2f rationale=%s",
                cid,
                chosen,
                float(decision.get("confidence", 0)),
                str(decision.get("rationale", ""))[:80],
            )
        except Exception as exc:
            logger.warning("failed to POST decision for %d: %s", cid, exc)

    return resolved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--archive",
        default=os.environ.get("RE_KB_ARCHIVE_URL", "http://localhost:8422"),
        help="archive base URL",
    )
    parser.add_argument(
        "--model",
        default=os.environ.get("DOC_CONFLICT_MODEL", DEFAULT_MODEL),
        help=f"AI model for judgments (default {DEFAULT_MODEL})",
    )
    parser.add_argument(
        "--poll",
        type=int,
        default=int(os.environ.get("DOC_CONFLICT_POLL_S", DEFAULT_POLL_SECONDS)),
        help="seconds to wait when queue is empty",
    )
    parser.add_argument(
        "--max",
        type=int,
        default=int(os.environ.get("DOC_CONFLICT_MAX", DEFAULT_MAX_PER_DRAIN)),
        help="max conflicts per drain pass",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="drain once and exit (for cron / one-shot tests)",
    )
    parser.add_argument(
        "--log-level",
        default=os.environ.get("LOG_LEVEL", "INFO"),
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-7s %(name)s — %(message)s",
    )

    if not os.environ.get("ANTHROPIC_API_KEY"):
        logger.error("ANTHROPIC_API_KEY env var not set; aborting")
        return 1

    archive_url = args.archive.rstrip("/")
    logger.info(
        "doc_conflict_worker starting: archive=%s model=%s poll=%ds max=%d once=%s",
        archive_url,
        args.model,
        args.poll,
        args.max,
        args.once,
    )

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    while not _stop:
        n = _drain_once(archive_url, args.model, args.max)
        if args.once:
            logger.info("--once: drained %d, exiting", n)
            break
        if n == 0:
            # Empty queue — poll less aggressively
            for _ in range(args.poll):
                if _stop:
                    break
                time.sleep(1)

    logger.info("doc_conflict_worker stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
