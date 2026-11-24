#!/usr/bin/env bash
# OSINT Toolkit Runner for Linux / macOS

set -e
cd "$(dirname "$0")"

echo "========================================================"
echo "Starting OSINT Toolkit (Localhost Passive Dashboard)"
echo "========================================================"

if [ -f ".venv/bin/python" ]; then
    echo "Using virtual environment .venv..."
    .venv/bin/python run.py
else
    echo "Using system Python..."
    python3 run.py
fi
