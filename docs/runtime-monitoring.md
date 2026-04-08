# Runtime Monitoring

This document explains how `safe-run` observes command behavior at runtime.

## Guarded execution model

Before launching a command, `safe-run`:

1. Creates a temporary workspace
2. Creates a fake HOME directory
3. Scrubs sensitive environment variables
4. Writes realistic honeyfiles into fake HOME
5. Starts monitored execution with selected backend

## Honeyfiles

Examples created in fake HOME:

- `.env`
- `.ssh/id_rsa`
- `.aws/credentials`
- `.git-credentials`
- `.config/gcloud/application_default_credentials.json`
- `wallet.json`
- `.npmrc`

These are fake by design, used as canaries for suspicious access patterns.

## Backend: strace

`strace` backend traces selected syscalls and parses lines into normalized events.

Tracked syscall families include:

- file opens (`open`, `openat`)
- process execution (`execve`)
- network connects (`connect`, optional `sendto`)
- filesystem mutation (`rename`, `unlink`, `mkdir`)
- permission change (`chmod`)

## Backend: eBPF (aya)

eBPF backend loads an object file and consumes events from ring buffer map `EVENTS`.

Key pieces:

- wire format: `src/monitor/ebpf_wire.rs`
- backend loader + ring reader: `src/monitor/ebpf.rs`
- backend orchestration: `src/monitor/backend.rs`

### Object discovery order

1. `SAFE_RUN_EBPF_OBJECT`
2. `./ebpf/safe-run-ebpf.o`
3. `/usr/local/lib/safe-run/safe-run-ebpf.o`
4. `/usr/lib/safe-run/safe-run-ebpf.o`
5. sibling to executable (`safe-run-ebpf.o`)

### Fallback behavior

When `--backend auto` is used:

- `safe-run` tries eBPF first
- if unavailable/failing, it falls back to `strace` with an explicit reason in summary

## Event normalization

Both backends map to common `Event` records to keep rules backend-agnostic.

Common metadata includes:

- timestamp
- pid / ppid
- uid / comm / source (when available)
- normalized event kind
- backend raw context

## Process supervision and cleanup

- timeout is enforced
- process tree termination is attempted on timeout
- report includes `timed_out` and exit code fields
