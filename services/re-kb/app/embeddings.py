"""Embedding service using OpenAI text-embedding-3-small."""

from __future__ import annotations

import logging

from openai import AsyncOpenAI
from tenacity import retry, stop_after_attempt, wait_exponential

from app.config import settings

logger = logging.getLogger(__name__)


class EmbeddingService:
    """Generates vector embeddings via the OpenAI API."""

    def __init__(self) -> None:
        self._client: AsyncOpenAI | None = None
        self._model = settings.embedding_model
        self._dimension = settings.vector_dimension

    async def initialize(self) -> None:
        """Create the AsyncOpenAI client."""
        self._client = AsyncOpenAI(api_key=settings.openai_api_key)
        logger.info(
            "EmbeddingService initialised (model=%s, dim=%d)",
            self._model, self._dimension,
        )

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=0.5, min=0.5, max=4),
        reraise=True,
    )
    async def generate(self, text: str) -> list[float]:
        """Generate an embedding vector for a single text string."""
        if self._client is None:
            raise RuntimeError("EmbeddingService not initialised — call initialize()")
        resp = await self._client.embeddings.create(
            model=self._model,
            input=text,
            dimensions=self._dimension,
        )
        return resp.data[0].embedding

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=0.5, min=0.5, max=4),
        reraise=True,
    )
    async def generate_batch(self, texts: list[str]) -> list[list[float]]:
        """Generate embedding vectors for a batch of texts."""
        if self._client is None:
            raise RuntimeError("EmbeddingService not initialised — call initialize()")
        if not texts:
            return []
        resp = await self._client.embeddings.create(
            model=self._model,
            input=texts,
            dimensions=self._dimension,
        )
        # The API returns embeddings in the same order as the input list.
        return [item.embedding for item in resp.data]

    async def close(self) -> None:
        """Clean up the HTTP client."""
        if self._client is not None:
            await self._client.close()
            self._client = None
            logger.info("EmbeddingService closed")

    @property
    def is_ready(self) -> bool:
        return self._client is not None


# Global singleton
embedding_service = EmbeddingService()
