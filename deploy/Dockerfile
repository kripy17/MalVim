# syntax=docker/dockerfile:1
# OpenWare (MalVim) Production Multi-Stage Appliance Dockerfile
# Stage 1: Compile React Frontend with Vite
# Stage 2: Hardened Python 3.12 Runtime with QEMU, KVM & Single-Port Nginx Gateway

# -----------------------------------------------------------------------------
# Stage 1: Build Production Frontend SPA
# -----------------------------------------------------------------------------
FROM node:20-alpine AS frontend-builder
WORKDIR /build/frontend

# Install dependencies
COPY frontend/package*.json ./
RUN npm ci

# Build production bundle
COPY frontend/ ./
RUN npm run build

# -----------------------------------------------------------------------------
# Stage 2: Production Python 3.12 Runtime with Virtualization & Reverse Proxy
# -----------------------------------------------------------------------------
FROM python:3.12-slim AS runner
LABEL maintainer="OpenWare Project <maintainers@openware.org>"
LABEL description="OpenWare Autonomous Malware Analysis Appliance"

WORKDIR /app
ENV PYTHONPATH=/app/backend:/app \
    PYTHONUNBUFFERED=1 \
    MALVIM_AUTH_ENABLED=true

# Install QEMU hypervisor, networking tools, libmagic, ISO/ext4/PDF tools, and Nginx reverse proxy
RUN apt-get update && apt-get install -y --no-install-recommends \
    qemu-system-x86 \
    qemu-utils \
    nginx \
    libmagic1 \
    curl \
    iptables \
    procps \
    socat \
    genisoimage \
    e2fsprogs \
    poppler-utils \
    && rm -rf /var/lib/apt/lists/*

# Install complete Python backend dependencies cleanly (build toolchain purged after compiling py-tlsh)
COPY requirements.txt ./
RUN apt-get update && apt-get install -y --no-install-recommends build-essential && \
    pip install --no-cache-dir -r requirements.txt && \
    apt-get purge -y --auto-remove build-essential && \
    rm -rf /var/lib/apt/lists/*

# Copy backend application source code
COPY backend/ /app/backend/
COPY guest/ /app/guest/
COPY samples/ /app/samples/
COPY deploy/entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

# Copy compiled frontend SPA and offline CyberChef Studio from Stage 1
COPY --from=frontend-builder /build/frontend/dist /app/frontend/dist
COPY --from=frontend-builder /build/frontend/public/cyberchef /app/frontend/public/cyberchef

# Configure Nginx single-port gateway
COPY deploy/nginx.conf /etc/nginx/sites-available/default
RUN rm -f /etc/nginx/sites-enabled/default && \
    ln -s /etc/nginx/sites-available/default /etc/nginx/sites-enabled/default

# Create required appliance runtime directories
RUN mkdir -p /app/data /tmp/malvim/sessions /app/guest/images

# Expose unified single HTTP port
EXPOSE 80

# Hardware virtualization healthcheck
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://127.0.0.1/api/health || exit 1

ENTRYPOINT ["/app/entrypoint.sh"]
