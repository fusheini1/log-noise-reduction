# Log Noise Reduction Pipeline — Roadmap

## v1.0.0 (Released)

Shipped the complete pipeline: reader → normalizer → template_engine → grouper
→ scorer → reporter, the production CLI (with `log_parser.py` backward-compatible
wrapper), formal benchmark evaluation with regression gates, CI/CD
(GitHub Actions enforcing lint, format, typecheck, and the regression gate),
comprehensive documentation (README, ARCHITECTURE, DATA_MODEL, OPERATIONS,
SECURITY, ACCEPTANCE, CONTRIBUTING), MIT licensing, packaging via
`pyproject.toml` with a verified console script, and a performance hardening
pass (100k events in ~28 s, linear scaling).

## v1.1 — Planned Enhancements

### 1. Container deployment

- Add Dockerfile (stdlib-only, so minimal base image).
- Add docker-compose example for scheduled job execution.
- Priority: High
- Rationale: Operationalizes the "Production Deployment" guidance in docs/OPERATIONS.md.

### 2. SIEM streaming output

- Add `--jsonl-output` mode to stream grouped clusters as JSON Lines.
- Priority: Medium
- Rationale: Enables direct SIEM/alerting integration without a JSON intermediary.

### 3. Scoring tuning guide

- Create docs/TUNING_GUIDE.md with worked examples of adjusting thresholds against the labeled benchmark.
- Priority: High
- Rationale: Turns the benchmark into an operator-facing calibration tool.

## Backlog (Not Scheduled)

- Per-service regression gating in the benchmark gate.
- Markdown link checker for docs.
- CHANGELOG.md and release automation.
