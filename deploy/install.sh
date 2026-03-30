#!/bin/bash
set -euo pipefail

echo "=== ChronoVector Installation Script ==="

cd /opt/chronovector

echo "--- Installing system dependencies ---"
apt-get update
apt-get install -y \
    build-essential curl git pkg-config \
    libssl-dev libclang-dev \
    python3 python3-pip python3-venv \
    nodejs npm \
    nginx \
    lz4 zstd \
    prometheus-node-exporter \
    ca-certificates gnupg

echo "--- Installing Rust toolchain ---"
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
rustup target add x86_64-unknown-linux-gnu

echo "--- Installing Ollama ---"
curl -fsSL https://ollama.ai/install.sh | sh
systemctl enable ollama
systemctl start ollama
sleep 5
ollama pull llama3.2:3b

echo "--- Creating data directories ---"
mkdir -p /data/vectorstore/{hot,warm,cold}
mkdir -p /data/rawstore/{segments,index}
mkdir -p /data/alertengine/rules.d
mkdir -p /var/log/chronovector
chmod 750 /data /var/log/chronovector

echo "--- Building Rust services ---"
RUSTFLAGS="-C target-cpu=native" cargo build --release \
    -p ingestion -p vectorstore -p rawstore -p alertengine

echo "--- Installing Python services ---"
cd aiquery && python3 -m venv .venv && \
    .venv/bin/pip install -r requirements.txt && cd ..
cd api && python3 -m venv .venv && \
    .venv/bin/pip install -r requirements.txt && cd ..

echo "--- Installing systemd services ---"
cp deploy/systemd/*.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable chronovector-{ingestion,vectorstore,rawstore,alertengine,aiquery,api}
systemctl start chronovector-{vectorstore,rawstore}
sleep 3
systemctl start chronovector-ingestion
systemctl start chronovector-alertengine
systemctl start chronovector-aiquery
systemctl start chronovector-api

echo "--- Configuring Nginx ---"
cp deploy/nginx/chronovector.conf /etc/nginx/sites-available/
ln -sf /etc/nginx/sites-available/chronovector.conf /etc/nginx/sites-enabled/
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl restart nginx

echo ""
echo "ChronoVector installed successfully!"
echo "Dashboard: http://$(hostname -I | awk '{print $1}')"
echo "API:       http://$(hostname -I | awk '{print $1}')/api/v1"
