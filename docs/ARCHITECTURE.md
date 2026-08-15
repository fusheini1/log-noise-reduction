# Architecture

## Pipeline overview

The Log Noise Reduction Pipeline turns a high-volume, noisy log stream into a
small set of explainable clusters with an action recommendation
(`suppress` / `review` / `alert`). Each stage is a pure, testable function
that consumes the previous stage's output:

```
                        ┌──────────────────────────────────────────────┐
   raw logs ──────────► │  reader        RawEvent (line_number, raw,    │
   (.log/.jsonl/.gz/   │                fields, parsed, errors)         │
    stdin)             └──────────────────────────────────────────────┘
                                        │
                                        ▼
                        ┌──────────────────────────────────────────────┐
                        │  fields + normalizer                         │
                        │  parse leading tokens (ts/severity/service), │
                        │  key=value + JSON + GCP protoPayload,        │
                        │  classify category, normalize severity/ts    │
                        │  ──► NormalizedEvent                          │
                        └──────────────────────────────────────────────┘
                                        │
                                        ▼
                        ┌──────────────────────────────────────────────┐
                        │  template_engine                             │
                        │  mask variables → template; SHA-256 signature │
                        │  (strict / adaptive / hybrid modes)          │
                        └──────────────────────────────────────────────┘
                                        │
                                        ▼
                        ┌──────────────────────────────────────────────┐
                        │  grouper                                     │
                        │  group by signature+category+severity+service │
                        │  (+outcome) ──► EventCluster (counts, first/  │
                        │  last_seen, distinct counts, samples, field   │
                        │  summary)                                     │
                        └──────────────────────────────────────────────┘
                                        │
                                        ▼
                        ┌──────────────────────────────────────────────┐
                        │  scorer                                      │
                        │  noise_score 0..1, recommended_action,       │
                        │  reasons, tags (health/token/login known-    │
                        │  noise; spray/multi-IP/rare-critical/admin   │
                        │  alerts; critical-safety rule)               │
                        └──────────────────────────────────────────────┘
                                        │
                                        ▼
                        ┌──────────────────────────────────────────────┐
                        │  reporter                                    │
                        │  GroupedEventsOutput JSON, Markdown report,   │
                        │  metrics dict (suppressed/alert/review,       │
                        │  reduction_rate)                              │
                        └──────────────────────────────────────────────┘
```

## Module responsibilities

| Module | Responsibility |
| --- | --- |
| `log_noise_reduction/reader.py` | Read lines from plain text, JSONL/NDJSON, `.gz`, or stdin; produce `RawEvent` with `parsed`/`errors` set. |
| `log_noise_reduction/fields.py` | Field extraction: leading `[TS] [SEV] [service]` tokens, `key=value` pairs, JSON objects, and nested GCP `protoPayload`; field-name normalization (`callerIp` → `ip`). |
| `log_noise_reduction/masking.py` | Shared masking/redaction: `mask_variables` replaces UUIDs, emails, IPs, tokens, JWTs, URLs, timestamps with typed placeholders; `redact_*` obscures sensitive values for samples. |
| `log_noise_reduction/normalizer.py` | `normalize_event` → `NormalizedEvent`; category classification via keyword priority table (`normalization.category_classification`); timestamp/severity normalization. |
| `log_noise_reduction/templates.py` | `TemplateDefinition` + the built-in `TEMPLATE_DEFINITIONS` (login success/failure, token refresh, health, admin, MFA, ...). |
| `log_noise_reduction/template_engine.py` | `extract_template_and_signature`: strict (pattern match), adaptive (masked similarity), or hybrid (strict first, adaptive fallback); `make_signature` = SHA-256 over canonical JSON of template, category, severity, service. |
| `log_noise_reduction/grouper.py` | `group_events` → `EventCluster` list: counts, `first_seen`/`last_seen`, distinct principals/IPs/request-ids, capped samples, top-`N` field summaries; deterministic sorting. |
| `log_noise_reduction/scorer.py` | `score_clusters`: explainable noise scoring with action thresholds, noise/alert indicators, and the critical-severity safety rule. |
| `log_noise_reduction/reporter.py` | `build_pipeline_summary`, `build_grouped_output`, `write_json_output`, `write_markdown_report`, `build_metrics_dict`. |
| `log_noise_reduction/config.py` | `load_config`, `merge_with_defaults`, `validate_config` (raises `ConfigError`). |
| `log_noise_reduction/pipeline.py` | `run_pipeline`: stage orchestration for the production CLI (logging, error handling, exit codes). |
| `log_noise_reduction/cli.py` | Production argparse CLI + `log_parser.py` backward-compatible wrapper. |
| `log_noise_reduction/models.py` | `RawEvent`, `NormalizedEvent`, `EventCluster`, `PipelineSummary`, `GroupedEventsOutput`. |
| `log_noise_reduction/utils.py` | Shared helpers such as `parse_timestamp` (ISO 8601 and Unix epoch). |

### Scripts (developer tooling)

| Script | Purpose |
| --- | --- |
| `scripts/smoke_template_pipeline.py` | Developer/diagnostic smoke test: `--limit`, `--sample`, `--top`, `--min-count`, `--events-output`, `--clusters-output`, `--metrics`, `--report`, `--benchmark`, `--debug-include-message`. |
| `scripts/generate_synthetic_logs.py` | Deterministic labeled dataset generator (noise/alert patterns incl. service-specific ones) + `labels.json` metadata. |
| `scripts/evaluate_scoring.py` | Lightweight scoring diagnostic: global/per-service/per-category metrics, `--baseline`, `--fail-on-regression`, `--json`, `--compact`. |
| `scripts/run_benchmark.py` | Formal benchmark orchestrator for CI: results JSON, verbose per-scenario analysis, regression gate (exit 4). |
| `scripts/benchmark_performance.py` | Throughput scaling across dataset sizes (`--clusters`, `--json`). |

## Data flow (raw log → grouped output)

1. **Read**: each input line becomes a `RawEvent`. Malformed lines are kept
   (`parsed=False`) and surfaced via `--malformed-output` or the smoke script,
   never dropped silently.
2. **Normalize**: leading timestamp/severity/service tokens are parsed first,
   then structured fields are extracted (key=value, JSON, GCP). The message is
   classified into a category and fields are normalized into the
   `NormalizedEvent` vocabulary (principal, ip, method, request_id, ...).
3. **Templatize**: `mask_variables` turns high-cardinality values into typed
   placeholders (`{email}`, `{ip}`, `{uuid}`), the resulting message is matched
   against `TEMPLATE_DEFINITIONS` (strict) or clustered adaptively by masked
   similarity, and a SHA-256 `signature` is derived so identical behaviors
   collapse onto one cluster.
4. **Group**: events sharing signature (+ category/severity/service, and
   outcome when configured) are aggregated into `EventCluster`s with
   deterministic statistics.
5. **Score**: each cluster receives `noise_score`, `recommended_action`,
   `reasons`, and `tags`. Alert indicators override noise indicators; the
   critical-severity safety rule guarantees critical clusters are never
   suppressed.
6. **Report**: clusters are sorted (count desc, first_seen asc, signature),
   summarized (`reduction_rate = suppressed / total`), and emitted as grouped
   events JSON, an optional Markdown report, and a metrics dictionary.

## Extension points

- **New templates**: add a `TemplateDefinition` to
  `log_noise_reduction/templates.py`; strict matching and adaptive fallback
  pick it up automatically.
- **New config sections**: `config/schema.json` keeps `input` and `redaction`
  permissive (`additionalProperties: true`) so future sections can be added
  without breaking existing configs; tighten them in the same pattern as
  `grouping`/`scoring`/`output` when implemented.
- **New noise/alert rules**: extend `scorer.py` indicators; the evaluation
  suite (`evaluate_scoring.py` / `run_benchmark.py`) will measure the effect
  against the labeled dataset.
- **New input formats**: extend `reader.py` format hints and the
  `fields.py` extractors; the smoke script exercises reader → normalizer →
  template_engine directly.
- **Temporal grouping** — the CLI accepts `--time-window` and the grouper
  config is ready; the temporal window itself is logged as not-yet-implemented
  (see OPERATIONS.md).

## Key design properties

- **Privacy-safe by default**: debug/cluster sample output never includes raw
  messages or sensitive fields unless a debug flag is explicitly enabled
  (`--debug-include-message`).
- **Deterministic** — `--deterministic` pins `generated_at` to
  `1970-01-01T00:00:00Z` and all sorting/IDs are stable, so identical inputs
  produce byte-identical outputs.
- **Streaming**: the reader yields events lazily and `--limit` never
  materializes the bounded window; huge gzip files can be processed in
  bounded memory.
- **Standard library only** — no runtime dependencies; Python ≥ 3.11.
