# ==============================================================================
# OpenWare Production Multi-Stage Container Packaging
# ==============================================================================
# Stage 1: Build React 19 + Vite Dual-Deck Forensic Frontend
# Stage 2: Hardware-Virtualizing KVM/QEMU Python 3.12 Forensic Runtime
# ==============================================================================

# ------------------------------------------------------------------------------
# Stage 1: Frontend compilation
# ------------------------------------------------------------------------------
FROM node:22-alpine AS frontend-builder
WORKDIR /build/frontend

# Install dependencies with caching
COPY frontend/package*.json ./
RUN npm ci || npm install

# Copy source and compile to static dist
COPY frontend/ ./
RUN npm run build

# ------------------------------------------------------------------------------
# Stage 2: Production runtime with hardware virtualization & emulation
# ------------------------------------------------------------------------------
FROM python:3.12-slim AS runtime

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app/backend:/app \
    PORT=8000 \
    HOST=0.0.0.0 \
    MALVIM_IMAGE_DIR=/app/guest/images \
    MALVIM_VAULT_DB_PATH=/var/lib/openware/vault/vault.db \
    MALVIM_SESSIONS_DIR=/tmp/malvim/sessions \
    MALVIM_AUTH_ENABLED=true

# Install system dependencies: QEMU multi-arch, KVM utils, OCR, PCAP, SLIRP socat relay, ISO/ext4/PDF tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    qemu-system-x86 \
    qemu-system-arm \
    qemu-system-mips \
    qemu-utils \
    ovmf \
    libpcap-dev \
    tcpdump \
    socat \
    genisoimage \
    e2fsprogs \
    curl \
    tesseract-ocr \
    poppler-utils \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Configure openware service account and grant KVM access
RUN groupadd -r kvm 2>/dev/null || true && \
    useradd -r -u 1000 -g users -G kvm -m -d /app openware && \
    mkdir -p /var/lib/openware/vault /app/guest/images /tmp/malvim/sessions && \
    chown -R openware:users /app /var/lib/openware /tmp/malvim

WORKDIR /app

# Install Python backend dependencies (build toolchain installed temporarily for py-tlsh and purged)
COPY requirements.txt ./
RUN apt-get update && apt-get install -y --no-install-recommends build-essential && \
    pip install --no-cache-dir -r requirements.txt && \
    apt-get purge -y --auto-remove build-essential && \
    rm -rf /var/lib/apt/lists/*

# Copy backend, guest harness, and CLI scripts
COPY backend/ /app/backend/
COPY guest/ /app/guest/
COPY scripts/ /app/scripts/

# Copy compiled frontend from Stage 1 builder
COPY --from=frontend-builder /build/frontend/dist /app/frontend/dist

# Secure ownership for openware user
RUN chown -R openware:users /app /var/lib/openware

USER openware

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -f http://127.0.0.1:8000/health || exit 1

ENTRYPOINT ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
