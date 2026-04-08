# safe-run

**Run untrusted repositories with less risk.**

`safe-run` is a Linux-first CLI that executes unknown project commands in a guarded environment, monitors runtime behavior, and returns a clear risk verdict.

Detailed documentation lives in [`docs/`](./docs/README.md).

Primary product goal:

> Run unknown GitHub projects without exposing your real secrets.

---

## Why safe-run exists

Cloning and running random repositories is common in development workflows, but it can expose local secrets and credentials.

`safe-run` helps by:

- Running commands with a fake `HOME`
- Scrubbing sensitive environment variables
- Planting realistic honeyfiles (fake secrets) for behavioral detection
- Monitoring process, file, and network behavior
- Producing findings, risk score, and verdict (`OK`, `WARNING`, `HIGH RISK`, `DANGEROUS`)

---

## What this tool is (and is not)

### It is

- A secure execution wrapper
- A behavior monitor (`strace` backend today, optional eBPF path)
- A heuristic rules engine
- A practical CLI for day-to-day developer usage

### It is not

- A full antivirus
- A perfect sandbox with kernel-grade isolation guarantees
- A cloud security platform or SIEM

---

## Quick Start

### 1) Install prerequisites (Debian/Ubuntu)

```bash
./scripts/install-deps-debian.sh
```

### 2) Install `safe-run`

```bash
./scripts/install.sh
```

This installs the binary to `~/.local/bin/safe-run` by default.
When possible, it also builds and installs `safe-run-ebpf.o` automatically.

### 3) Check local readiness

```bash
safe-run doctor
```

### 4) Run your first protected command

```bash
safe-run npm install
```

---

## CLI Usage

### Protected execution

```bash
safe-run <command...>
safe-run run -- <command...>
```

Examples:

```bash
safe-run npm install
safe-run run -- cargo run
safe-run run -- python app.py
```

### Smart helper modes

```bash
safe-run --install
safe-run --start
```

- `--install`: infers likely install/build command from the repository type
- `--start`: infers likely run/dev command from the repository type

### Static inspection mode

```bash
safe-run inspect
safe-run inspect --json
```

### Local diagnostics

```bash
safe-run doctor
safe-run doctor --json
```

---

## Main Flags

- `--json` — machine-readable output
- `--verbose` — show more runtime evidence/events
- `--timeout <seconds>` — command timeout (default: `180`)
- `--quiet` — minimal human output
- `--backend <auto|strace|ebpf>` — monitoring backend selection

---

## Monitoring Backends

### `strace` backend (default practical path)

- Works today with minimal setup
- Traces selected syscalls and maps them to normalized events

### eBPF backend (`aya`)

```bash
safe-run --backend ebpf npm install
safe-run --backend auto npm install
```

Notes:

- `auto` tries eBPF first, then falls back to `strace`
- `ebpf` requires a valid eBPF object file
- Configure object path with `SAFE_RUN_EBPF_OBJECT`
- Default path: `./ebpf/safe-run-ebpf.o`
- You can build the object explicitly with `./scripts/build-ebpf.sh`

---

## Ecosystem Detection

`safe-run` detects and applies heuristics for:

- Node (`package.json`, lockfiles)
- Python (`requirements.txt`, `pyproject.toml`, `setup.py`)
- Rust (`Cargo.toml`)
- Go (`go.mod`)

---

## Detection Scope

Rules cover signals such as:

- Sensitive file access (`.ssh`, `.aws`, `.env`, credentials, private keys)
- Suspicious command execution (`curl`, `wget`, shell-inline commands, etc.)
- Outbound network connections
- Persistence-oriented writes (`.bashrc`, cron, system paths)
- Suspicious permission changes (`chmod` patterns)
- Obfuscation indicators (`base64 -d`, shell pipes, eval-like behavior)
- Correlation rules (e.g., secret access followed by network activity)

---

## Risk Scoring and Verdicts

Scoring is additive and correlation-aware.

Default verdict thresholds:

- `0–24` → `OK`
- `25–59` → `WARNING`
- `60–99` → `HIGH RISK`
- `100+` → `DANGEROUS`

---

## JSON Output

When `--json` is enabled, reports include structured fields such as:

- command
- ecosystem
- score
- verdict
- events
- findings
- summary

This is suitable for CI checks, scripting, and downstream integrations.

---

## Project Structure (high level)

```text
src/
  cli.rs
  app.rs
  commands/
  ecosystem/
  sandbox/
  monitor/
  rules/
  inspect/
  report/
  core/
```

---

## Development

```bash
cargo build
cargo test
make doctor
```

Helpful targets:

```bash
make build
make test
make release
make build-ebpf
make install
make uninstall
```

---

## Release and Packaging

- CI workflow builds/tests Rust code and builds the eBPF object on Ubuntu.
- Release workflow produces a `safe-run-linux-amd64.tar.gz` archive containing:
  - `safe-run`
  - `safe-run-ebpf.o`

This enables straightforward distribution with both monitoring backends available out of the box.

---

## Limitations

- Heuristic detection (not full semantic malware analysis)
- Linux-first by design
- Behavior reduction, not absolute safety guarantees
- eBPF support requires additional system setup

---

## Roadmap

- Harden eBPF syscall coverage and process-tree filtering
- Configurable policy files
- Better process-tree correlation
- Optional NDJSON/SIEM-friendly output modes
- More end-to-end integration tests with benign and malicious fixtures

---

## Uninstall

```bash
./scripts/uninstall.sh
```

