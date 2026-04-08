# safe-run Documentation

Detailed technical documentation for `safe-run`.

## Start Here

- [`cli-reference.md`](./cli-reference.md) — commands, flags, and expected behavior
- [`architecture.md`](./architecture.md) — system design and module boundaries
- [`runtime-monitoring.md`](./runtime-monitoring.md) — sandbox, strace/eBPF backends, event pipeline
- [`rules-and-scoring.md`](./rules-and-scoring.md) — findings, scoring model, verdict thresholds
- [`development.md`](./development.md) — local setup, testing, and contribution workflow
- [`packaging-and-release.md`](./packaging-and-release.md) — CI, release artifacts, and distribution

## Scope

This docs folder describes:

- What `safe-run` does in production-like usage
- Why key design choices were made
- How to extend and maintain the project safely

It intentionally avoids over-claiming guarantees. `safe-run` reduces risk and increases visibility; it is not perfect isolation.
