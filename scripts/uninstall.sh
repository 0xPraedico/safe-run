#!/usr/bin/env bash
set -euo pipefail

BIN_NAME="safe-run"
DEFAULT_PREFIX="${HOME}/.local/bin"
PREFIX="${1:-$DEFAULT_PREFIX}"
TARGET="${PREFIX}/${BIN_NAME}"
EBPF_TARGET="${PREFIX}/safe-run-ebpf.o"
EBPF_LIB="${HOME}/.local/lib/safe-run/safe-run-ebpf.o"

if [[ -f "$TARGET" ]]; then
  rm -f "$TARGET"
  echo "[safe-run] Removed ${TARGET}"
else
  echo "[safe-run] Nothing to remove at ${TARGET}"
fi

if [[ -f "$EBPF_TARGET" ]]; then
  rm -f "$EBPF_TARGET"
  echo "[safe-run] Removed ${EBPF_TARGET}"
fi
if [[ -f "$EBPF_LIB" ]]; then
  rm -f "$EBPF_LIB"
  echo "[safe-run] Removed ${EBPF_LIB}"
fi
