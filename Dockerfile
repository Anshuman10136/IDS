# ── Stage 1: Build React frontend ────────────────────────────────────────────
FROM node:20-alpine AS frontend-builder
WORKDIR /app/frontend-react
COPY frontend-react/package*.json ./
RUN npm ci --silent
COPY frontend-react/ .
RUN npm run build

# ── Stage 2: Python backend ───────────────────────────────────────────────────
FROM python:3.11-slim

# System deps for Scapy + psycopg2
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap-dev gcc libpq-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Python deps
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend source
COPY backend/ ./backend/
COPY simulate_attack.py .

# Copy built React assets
COPY --from=frontend-builder /app/frontend-react/dist ./frontend-react/dist

# Create runtime directories
RUN mkdir -p logs data reports

# Expose port
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/api/health')"

# Run as non-root (live capture disabled in container unless --privileged)
ENV SENTINEL_DEMO=1

CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
