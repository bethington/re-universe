FROM python:3.12-slim

WORKDIR /app

# Install curl for healthcheck
RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY app/ ./app/

# Copy migrations into app/migrations/ (already present in app/, but ensure latest)
COPY app/migrations/ ./app/migrations/

# Copy worker scripts (doc_conflict_worker, etc.) — re-kb-conflict-worker
# uses the same image and runs python scripts/doc_conflict_worker.py
COPY scripts/ ./scripts/

EXPOSE 8422

HEALTHCHECK --interval=30s --timeout=10s --retries=3 --start-period=15s \
    CMD curl -sf http://localhost:8422/health || exit 1

CMD ["python", "-m", "app.main"]
