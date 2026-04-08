# CLI Reference

## Core commands

### Protected execution

```bash
safe-run <command...>
safe-run run -- <command...>
```

Runs the command in guarded mode with:

- fake HOME
- scrubbed environment variables
- honeyfiles
- runtime monitoring
- rule-based risk report

### Smart helper modes

```bash
safe-run --install
safe-run --start
```

Inference is ecosystem-dependent:

- Node: lockfile-aware package manager selection, `npm run dev`/`npm start`
- Python: `requirements.txt` / `main.py` / `app.py` heuristics
- Rust: `cargo build`, `cargo run`
- Go: `go build ./...`, `go run .`

### Static inspection

```bash
safe-run inspect
safe-run inspect --json
```

Performs lightweight static heuristics for risky scripts/patterns without execution.

### Environment diagnostics

```bash
safe-run doctor
safe-run doctor --json
```

Validates runtime prerequisites and reports recommended backend.

## Global flags

- `--json`: JSON report output
- `--verbose`: show detailed event stream
- `--timeout <seconds>`: command timeout (default `180`)
- `--quiet`: compact human output
- `--backend <auto|strace|ebpf>`:
  - `auto`: try eBPF, fallback to strace
  - `strace`: force strace backend
  - `ebpf`: force eBPF backend

## Exit behavior

- Returns meaningful command status when possible
- Terminates process tree on timeout
- Includes timeout status in report payload
