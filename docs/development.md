# Development Guide

## Prerequisites

Minimum:

- Rust stable toolchain
- Linux environment
- `strace`

For eBPF pipeline work:

- `clang`
- `llvm`
- `bpftool`
- kernel BTF support (`/sys/kernel/btf/vmlinux`)

Use helper script on Debian/Ubuntu:

```bash
./scripts/install-deps-debian.sh
```

## Build and test

```bash
cargo build
cargo test
```

Optional make targets:

```bash
make build
make test
make release
make build-ebpf
make doctor
```

## eBPF object build

```bash
./scripts/build-ebpf.sh
```

Output:

- `ebpf/safe-run-ebpf.o`

## Local sanity checks

Recommended before pushing:

```bash
cargo fmt
cargo build
cargo test
safe-run doctor
```

## Testing strategy

Unit tests cover:

- ecosystem detection
- strace parsing
- eBPF wire conversion and mapping
- core rule behavior and scoring
- inspect pattern detection

Future work should add:

- end-to-end fixture tests for backend parity and report equivalence
- integration tests for packaging and artifact discovery paths
