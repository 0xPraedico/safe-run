#!/usr/bin/env bash
set -euo pipefail

BIN_NAME="safe-run"
DEFAULT_PREFIX="${HOME}/.local/bin"
PREFIX="${1:-$DEFAULT_PREFIX}"
LIB_PREFIX="${HOME}/.local/lib/safe-run"

echo "[safe-run] Build release..."
cargo build --release

mkdir -p "$PREFIX"
cp "target/release/${BIN_NAME}" "${PREFIX}/${BIN_NAME}"
chmod +x "${PREFIX}/${BIN_NAME}"

if ./scripts/build-ebpf.sh >/dev/null 2>&1; then
  mkdir -p "$LIB_PREFIX"
  cp "ebpf/safe-run-ebpf.o" "${PREFIX}/safe-run-ebpf.o"
  cp "ebpf/safe-run-ebpf.o" "${LIB_PREFIX}/safe-run-ebpf.o"
  echo "[safe-run] Installed eBPF object to ${PREFIX}/safe-run-ebpf.o and ${LIB_PREFIX}/safe-run-ebpf.o"
else
  echo "[safe-run] eBPF object was not built automatically (optional)."
fi

echo "[safe-run] Installed to ${PREFIX}/${BIN_NAME}"
if [[ ":$PATH:" != *":$PREFIX:"* ]]; then
  echo "[safe-run] Note: add ${PREFIX} to PATH"
fi

echo "[safe-run] Quick check:"
"${PREFIX}/${BIN_NAME}" doctor || true
