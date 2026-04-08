# Architecture

`safe-run` is designed as a Linux-first CLI product with clear module boundaries.

## High-level flow

1. Parse CLI arguments (`src/cli.rs`)
2. Resolve execution intent (`src/app.rs`)
3. Prepare guarded runtime (fake HOME, env scrubbing, honeyfiles)
4. Run monitored command with selected backend (`strace`, `ebpf`, or `auto`)
5. Normalize runtime events into a shared event model
6. Evaluate rules and scoring engine
7. Render terminal or JSON report

## Core modules

- `src/commands/`
  - `run.rs`: protected execution path
  - `inspect.rs`: static project inspection
  - `doctor.rs`: environment and dependency diagnostics
- `src/ecosystem/`
  - ecosystem detection and install/start inference
- `src/sandbox/`
  - environment scrubbing, honeyfiles, process supervision
- `src/monitor/`
  - `strace.rs`: syscall trace backend
  - `ebpf.rs`: aya-based backend (ring buffer)
  - `parser.rs`: strace line parser
  - `ebpf_wire.rs`: binary wire format for eBPF events
  - `backend.rs`: backend selection and fallback orchestration
- `src/rules/`
  - detection rules, score aggregation, verdict computation
- `src/report/`
  - human-readable terminal output and JSON output
- `src/core/`
  - shared types and errors

## Design principles

- Shared event model across backends
- Backend-agnostic rules engine
- Practical defaults over complex policy systems
- Honest security posture (risk reduction, not perfect containment)
- UX first: simple commands and actionable output

## Data contracts

### Event model

All runtime signals are normalized into `Event` with metadata:

- `timestamp`
- `pid`, `ppid`
- `uid`, `comm`, `source` (when available)
- `EventKind` payload
- raw backend context (`raw`)

### Finding model

A finding includes:

- title
- severity
- score contribution
- explanation
- evidence events

This keeps reports explainable and machine-consumable.
