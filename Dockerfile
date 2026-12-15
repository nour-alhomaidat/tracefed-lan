# TrustFed-LAN agent image. Works with Docker Desktop on Windows/macOS and Docker on Linux/Kali.
ARG BASE=python:3.12-slim
FROM ${BASE}
RUN python3 -c "import numpy, cryptography" 2>/dev/null \
    || pip install --no-cache-dir numpy cryptography
RUN command -v nft >/dev/null 2>&1 \
    || (apt-get update && apt-get install -y --no-install-recommends nftables && rm -rf /var/lib/apt/lists/*)
WORKDIR /app
COPY trustfed /app/trustfed
COPY sim /app/sim
