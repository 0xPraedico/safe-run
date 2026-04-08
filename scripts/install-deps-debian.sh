#!/usr/bin/env bash
set -euo pipefail

sudo apt-get update
sudo apt-get install -y \
  strace \
  clang \
  llvm \
  bpftool \
  build-essential \
  pkg-config \
  libssl-dev

echo "[safe-run] Dependencies installed."
