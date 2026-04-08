#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EBPF_DIR="${ROOT_DIR}/ebpf"
OUT_O="${EBPF_DIR}/safe-run-ebpf.o"
VMLINUX_H="${EBPF_DIR}/vmlinux.h"
SRC="${EBPF_DIR}/safe-run-ebpf.c"

if ! command -v clang >/dev/null 2>&1; then
  echo "[safe-run] clang is required to build eBPF object."
  exit 1
fi

if ! command -v bpftool >/dev/null 2>&1; then
  echo "[safe-run] bpftool is required to generate vmlinux.h."
  exit 1
fi

if ! bpftool version >/dev/null 2>&1; then
  echo "[safe-run] bpftool is installed but not usable on this kernel."
  echo "[safe-run] On Ubuntu/WSL, install matching linux-tools for your kernel."
  exit 1
fi

if [[ ! -f /sys/kernel/btf/vmlinux ]]; then
  echo "[safe-run] /sys/kernel/btf/vmlinux is missing; BTF is required."
  exit 1
fi

echo "[safe-run] Generating vmlinux.h..."
bpftool btf dump file /sys/kernel/btf/vmlinux format c > "${VMLINUX_H}"

echo "[safe-run] Building eBPF object..."
clang \
  -O2 \
  -g \
  -target bpf \
  -D__TARGET_ARCH_x86 \
  -I"${EBPF_DIR}" \
  -c "${SRC}" \
  -o "${OUT_O}"

echo "[safe-run] eBPF object generated at ${OUT_O}"
