# Rules and Scoring

`safe-run` uses a heuristic rules engine for explainable risk scoring.

## Rule families

Current minimum rule set:

1. Sensitive file access
2. Suspicious command execution
3. Outbound network activity
4. Secret access followed by outbound network in short time window
5. Persistence-oriented writes
6. Suspicious chmod / executable permission changes
7. Obfuscation indicators (shell pipelines, base64, eval-like usage)
8. Multi-signal escalation

## Findings

Each finding contains:

- title
- severity (`Info`, `Low`, `Medium`, `High`, `Critical`)
- score contribution
- explanation
- evidence events

## Score model (default)

Typical scoring buckets:

- sensitive access: medium/high impact
- suspicious exec: moderate/high impact
- outbound connection: moderate impact
- persistence write: high impact
- suspicious chmod: moderate impact
- obfuscation: high impact
- correlation bonuses: high/critical impact

## Verdict thresholds

- `0–24`: `OK`
- `25–59`: `WARNING`
- `60–99`: `HIGH RISK`
- `100+`: `DANGEROUS`

## Why heuristic scoring

This model is intentional:

- practical and explainable
- easier to tune than opaque ML decisions
- suitable for developer workflows where quick signal quality matters

It is not intended as a formal malware classification engine.

## Tuning guidance

When tuning rules, prioritize:

- false-positive reduction on common install/dev workflows
- high confidence on secret access + outbound network correlations
- preserving explainability in reports
