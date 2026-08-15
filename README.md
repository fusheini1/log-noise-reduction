# Log Noise Reduction Pipeline
Built by **Fusheini Abdul-Mumin** — [GitHub](https://github.com/Fusheini Abdul-Mumin) | [LinkedIn](https://linkedin.com/in/fusheini-abdul-mumin/) | [Email](mailto:abdulmuminfusheini@gmail.com)


## About this project

High-throughput authentication logs are dominated by routine noise, which obscures genuine security threats and strains downstream analytics pipelines. During my work in cloud security operations at ikom Data Solutions, I engineered a Python-based parsing pipeline to address this exact bottleneck. By applying regex-based template extraction, the system normalizes raw log lines, clusters equivalent events by their structural signature, and drastically reduces false-positive alert volumes.

This repository contains a standalone, privacy-safe reconstruction of that production pipeline. It is designed to benchmark log compression, stream processing, and noise-reduction algorithms using synthetic, GCP-style authentication data.


## Overview

Operational and security logs suffer from a severe signal-to-noise imbalance. Routine events (health checks, token refreshes, and benign authentication failures) generate massive volume, obscuring critical anomalies like credential stuffing or lateral movement. 

This pipeline addresses that bottleneck through a deterministic, multi-stage processing architecture:

1. **Ingestion & Normalization:** Parses raw text, JSONL, or gzipped streams, masking high-cardinality variables (IPs, UUIDs, timestamps) into typed placeholders.
2. **Template Extraction:** Collapses equivalent log lines into structural signatures using strict regex matching with an adaptive heuristic fallback.
3. **Statistical Clustering:** Groups events by signature and computes aggregate metrics (frequency, distinct principals, temporal spread).
4. **Explainable Triage:** Applies a deterministic noise-scoring algorithm to output actionable recommendations (`suppress`, `review`, `alert`) without relying on opaque machine learning black boxes.

Engineered for minimal overhead, the runtime relies entirely on the **Python 3.11 standard library** with zero third-party dependencies. This makes it highly suitable for lightweight edge deployment, air-gapped security environments, or integration into resource-constrained telemetry pipelines.



## Architecture

```
raw logs ──► reader ──► fields + normalizer ──► template_engine ──► grouper ──► scorer ──► reporter
(.log/.jsonl/.gz/stdin)   (RawEvent)            (NormalizedEvent)   (signature)   (EventCluster)   (GroupedEventsOutput)
```

Each stage is a pure function: `reader` produces `RawEvent`s, the normalizer
produces `NormalizedEvent`s, the template engine assigns a masked template and
SHA-256 signature, the grouper aggregates into `EventCluster`s with full
statistics, the scorer assigns `noise_score`/`recommended_action`/`reasons`/
`tags`, and the reporter serializes grouped events JSON, a Markdown report,
and a metrics dictionary. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
for the full diagram and module responsibilities.

## Features

- **Text, JSONL, gzip, and stdin input**, including GCP-style nested
  `protoPayload` events and syslog-style `[TS] [SEV] [service]` lines.
- **Explainable templates**: strict pattern matching with an adaptive
  masked-similarity fallback; high-cardinality values (UUIDs, IPs, emails,
  tokens, timestamps) are replaced with typed placeholders.
- **Statistical grouping**: counts, first/last seen, distinct
  principals/IPs/request IDs, capped samples, and top-value field summaries.
- **Explainable scoring**: every cluster gets a 0–1 `noise_score` plus
  `reasons` and `tags`; known noise (health checks, token refresh, routine
  logins) is suppressed, attack patterns (password spray, multi-IP failures,
  rare criticals, admin anomalies) are alerted, and the critical-severity
  safety rule prevents suppression of critical clusters.
- **Privacy-safe output**: debug and cluster sample output never includes
  raw messages or sensitive fields unless explicitly opted in.
- **Deterministic mode**: identical inputs produce byte-identical outputs.
- **Streaming**: bounded-memory processing of huge inputs via `--limit`.
- **CI-ready evaluation**: a committed regression baseline, a formal
  benchmark with a hard failure gate (exit 4), and a GitHub Actions workflow.

## Installation

```bash
# Development install (adds pytest, ruff, mypy)
python -m pip install -e ".[dev]"

# Runtime only (no dependencies)
python -m pip install .
```

Python ≥ 3.11 is required. If `make` is unavailable (e.g. Windows), run the
`python ...` commands shown in the `Makefile` directly.

## Quickstart

```bash
# Run the pipeline on the bundled sample data
make run
# or:
python -m log_noise_reduction.cli --input sample_auth.log --output grouped_events.json --deterministic
# or the backward-compatible wrapper:
python log_parser.py --input sample_auth.log --output grouped_events.json --deterministic
```

Inspect the output:

```bash
python -c "import json; d=json.load(open('grouped_events.json')); print(d['summary']); [print(c['recommended_action'], c['count'], c['template']) for c in d['clusters'][:5]]"
```

You should see health-check and token-refresh clusters recommended for
`suppress`, routine logins as `review`/`suppress`, and the password-spray and
admin clusters as `alert`.

## CLI Reference

```
python -m log_noise_reduction.cli [options]   # or: python log_parser.py
```

| Option | Description | Default |
| --- | --- | --- |
| `--input PATH` | Input file(s); repeatable; `-` for stdin; supports `.log`, `.jsonl`, `.ndjson`, `.gz` | stdin |
| `--output PATH` | Grouped events JSON output path | required |
| `--config PATH` | Path to JSON config | `config/default.json` |
| `--format {auto,text,jsonl}` | Input format override | `auto` |
| `--report PATH` | Write a Markdown report | None |
| `--metrics PATH` | Write a metrics JSON file | None |
| `--malformed-output PATH` | Write malformed lines as JSONL (line_number, source_file, raw, errors) | None |
| `--min-cluster-size N` | Clusters below N are kept but tagged `rare` | 1 |
| `--time-window SECONDS` | Temporal grouping window (accepted; not yet implemented) | 300 |
| `--template-mode {strict,adaptive,hybrid}` | Override `templates.mode` | from config |
| `--deterministic` | Pin `generated_at` to `1970-01-01T00:00:00Z`; stable sorting | off |
| `--log-level {DEBUG,INFO,WARNING,ERROR}` | Stderr logging verbosity (never logs raw content at INFO) | `INFO` |
| `--version` / `--help` | Print version / help | None |

Exit codes: `0` success · `1` input error · `2` configuration error ·
`3` processing error. (The benchmark adds `4` = regression detected.)

## Configuration Reference

`config/default.json` is validated by `log_noise_reduction/config.py` and
`config/schema.json`:

| Section | Key defaults | Notes |
| --- | --- | --- |
| `input` | `{}` | Permissive; tightened when the input section is implemented. |
| `normalization.category_classification` | `enabled: true`, keyword priority table | Category classification from message/event_type/action/... |
| `templates` | `mode: "hybrid"`, `similarity_threshold: 0.95` | Strict → adaptive fallback. |
| `grouping` | `keys: [signature, category, severity, service]`, `include_outcome: true`, `max_samples_per_cluster: 3`, `max_field_summary_values: 5` | Grouping key set and caps. |
| `scoring` | `suppress_threshold: 0.8`, `review_threshold: 0.4`, `alert_threshold: 0.2`, `high_count_threshold: 10`, `distinct_user_threshold: 5`, `distinct_ip_threshold: 3` | Action thresholds and indicator bounds. |
| `redaction` | `{}` | Permissive; future redaction rules. |
| `output` | `indent: 2`, `sort_keys: true`, `include_samples: true`, `max_samples_per_cluster: 3` | JSON output formatting. |

## Output Schema

The grouped events JSON has this shape:

```json
{
  "pipeline_version": "1.0.0",
  "generated_at": "1970-01-01T00:00:00Z",
  "summary": {
    "input_files": [], "total_lines": 0, "parsed_events": 0,
    "malformed_events": 0, "ignored_events": 0, "cluster_count": 0,
    "suppressed_events": 0, "review_events": 0, "alert_events": 0,
    "reduction_rate": 0.0
  },
  "clusters": []
}
```

Each cluster carries `cluster_id`, `signature`, `template`, `category`,
`severity`, `outcome`, `service`, `count`, `first_seen`, `last_seen`,
`distinct_principals`, `distinct_ips`, `distinct_request_ids`,
`sample_events`, `field_summary`, `noise_score`, `recommended_action`,
`reasons`, and `tags`. Clusters are sorted count-descending, then
`first_seen` ascending, then signature ascending. See
[`docs/DATA_MODEL.md`](docs/DATA_MODEL.md) for the full model.

## Template Extraction

1. **Mask**: high-cardinality values become typed placeholders
   (`{email}`, `{ip}`, `{uuid}`, `{token}`, `{timestamp}`, ...) via
   `mask_variables` in `log_noise_reduction/masking.py`.
2. **Strict**: the masked message is matched against
   `TEMPLATE_DEFINITIONS` (`log_noise_reduction/templates.py`).
3. **Adaptive**: fall back to token-fragment clustering when no pattern
   matches, using `templates.similarity_threshold`.
4. **Sign**: `make_signature(template, category, severity, service)` hashes
   the canonical JSON with SHA-256; same behavior ⇒ same signature.

## Noise Scoring

The scorer (`log_noise_reduction/scorer.py`) assigns every cluster a
`noise_score` (0 = high signal, 1 = pure noise) and maps it to an action:
`noise_score ≥ 0.8 → suppress`, `≥ 0.4 → review`, else `alert`. Indicators:

- **Noise:** high-frequency health checks (1.0), service-account token
  refreshes (0.95), routine successful logins (0.9).
- **Alert (override):** password spray (`auth.failure` with ≥ 5 distinct
  principals), multi-IP failures (≥ 3 distinct IPs), rare critical templates,
  rare admin logins.
- **Safety:** critical-severity clusters are never suppressed; alert
  indicators always beat noise indicators.

## Benchmark

Two evaluation tools complement the pipeline:

```bash
# Lightweight diagnostic (quick checks, metrics to stdout/JSON)
python scripts/evaluate_scoring.py --count 500 --seed 1337

# Formal orchestrator for CI/CD (results JSON + regression gate)
make benchmark                      # 2000 events, --fail-on-regression
make eval                           # compare against the committed baseline
make baseline                       # (re)generate data/benchmark/baseline_metrics.json
python scripts/run_benchmark.py --count 200 --seed 7 --verbose
```

The regression gate exits **4** when global `accuracy` or `alert_f1` drops
more than 0.05 below `data/benchmark/baseline_metrics.json`. The GitHub
Actions workflow (`.github/workflows/ci.yml`) runs lint, typecheck, the full
suite, and this gate on every push. `scripts/generate_synthetic_logs.py`
produces the deterministic labeled dataset, and
`scripts/benchmark_performance.py` measures throughput scaling.

## Testing

```bash
python -m pytest -q                 # default suite (excludes slow)
python -m pytest -m slow -q         # slow/benchmark tests only
make test-all                       # everything, including slow
python -m pytest tests/test_end_to_end.py -q
```

The suite (480+ tests) covers every stage plus end-to-end runs of the
production CLI against the bundled sample data.

## Development

```bash
make lint          # python -m ruff check .
make typecheck     # python -m mypy log_noise_reduction tests
make format        # python -m ruff format .
make format-check  # python -m ruff format --check . (CI)
```

- **Code style is enforced by ruff**: both linting (`ruff check`) and
  formatting (`ruff format`). Run `make format` before committing; CI checks
  both `ruff check .` and `ruff format --check .` on every push.
- Style: ruff (E/W/F/I/UP/B/C4/SIM) with `line-length = 100`; mypy strict on
  `log_noise_reduction`, relaxed on `tests`.
- Every public function carries type hints and a docstring; see
  `CONTRIBUTING.md` for the full contributor guide.
- Adding behavior? Follow the pattern: implement in
  `log_noise_reduction/`, add tests in `tests/`, exercise via the smoke
  script (`scripts/smoke_template_pipeline.py`) and/or CLI, and update the
  docs (`docs/OPERATIONS.md`), then run the full gates.
- The sample data (`sample_auth.log`, `data/sample_auth.jsonl`) is the
  end-to-end contract; update `tests/test_end_to_end.py` alongside it.

## Operational Recommendations

- **Pin `--deterministic`** in scheduled runs so outputs are diffable.
- **Use `--malformed-output`** in production to capture lines the reader
  rejects instead of losing them.
- **Start with `review`-heavy thresholds**; tune `scoring.suppress_threshold`
  up before trusting automatic suppression at scale.
- **Keep the benchmark honest**: regenerate the baseline with
  `make baseline` only when scoring intentionally improves, and gate
  deployments on `--fail-on-regression`.
- **Protect sensitive logs**: debug output (`--events-output`) is
  privacy-safe by default; never use `--debug-include-message` on production
  data.
- **Watch template drift** — if cluster counts balloon, high-cardinality
  values are leaking through `mask_variables`; add mask patterns.

## Limitations

- **JSON Lines are strict**: one JSON object per line; multi-line JSON
  reassembly is not supported.
- **Temporal grouping** (`--time-window`) is accepted but not yet
  implemented (a warning is logged for non-default values).
- **Config sections `input` and `redaction` are permissive placeholders**:
  their schemas are tightened as the features land.
- **Text parsing is key=value-oriented**: arbitrary free-form log formats
  rely on the adaptive template fallback and may need custom patterns.
- **Evaluation uses synthetic data** — real-world noise distributions will
  differ; validate thresholds against your own labeled sample.

Approved post-v1.0 enhancements (container deployment, SIEM streaming
output, scoring tuning guide, and backlog items) are tracked in
[`ROADMAP.md`](ROADMAP.md); they are planned, not yet implemented.

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md): stages, modules, data flow,
  extension points.
- [`docs/DATA_MODEL.md`](docs/DATA_MODEL.md): models, signatures, output
  schema.
- [`docs/OPERATIONS.md`](docs/OPERATIONS.md): config reference, scripts,
  CLI, troubleshooting.
- [`data/README.md`](data/README.md): the bundled sample data.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
