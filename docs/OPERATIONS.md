# Operations

## Configuration

Configuration is JSON, loaded from `config/default.json` (or a user-supplied
file). Missing sections are filled with safe defaults; invalid configuration
raises `ConfigError`. See `log_noise_reduction/config.py` for the loader.

### Editor validation: `config/schema.json`

`config/schema.json` is a JSON Schema (draft 2020-12) for editor/IDE
validation only. It is **not** the runtime validator: `log_noise_reduction/
config.py` remains authoritative and enforces the same constraints (plus
fail-fast defaults) at load time. To use it in VS Code, add to
`.vscode/settings.json`:

```json
{
    "json.schemas": [
        {"fileMatch": ["config/*.json"], "url": "./config/schema.json"}
    ]
}
```

### Top-level sections

The configuration is split into seven top-level sections. Every section is
optional: missing sections are filled with safe defaults and unknown top-level
keys are preserved. Status legend: [Implemented] · [Planned] (lands with a
later step).

| Section | Status | Configures |
| --- | --- | --- |
| `input` | [Planned] | Where log events come from (files, stdin, format hints, encoding); the reader already supports these via CLI arguments, not yet via config |
| `normalization` | [Implemented] (partial) | Event normalization: `category_classification` is implemented; timestamp / severity / outcome / masking knobs are planned |
| `templates` | [Implemented] | Template extraction engine mode (`strict` / `adaptive` / `hybrid`) |
| `grouping` | [Planned] | How normalized events cluster into `EventCluster`s, and cluster sizing limits (Step 4) |
| `scoring` | [Planned] | Noise scoring: weights and thresholds that produce `noise_score`, `recommended_action`, `reasons`, and `tags` on clusters |
| `redaction` | [Planned] | Field-level redaction of sample output (the `redact_email` / `redact_ip` / `redact_token` helpers exist; config wiring is planned) |
| `output` | [Planned] | Reporting: report format, paths, and which events are suppressed / alerted (`PipelineSummary`, `GroupedEventsOutput`) |

### `input` [Planned]

Planned. Will map reader behavior onto configuration: input paths, `-` for
stdin, format hints (`text` / `jsonl` / `auto`), and encoding. The reader
(`log_noise_reduction/reader.py`) already implements these behaviors; the
section will expose them declaratively.

### `normalization` [Implemented] (partial)

The implemented key is `category_classification` (documented below). Future
normalizer settings (timestamp source/format overrides, severity alias tables,
and the variable-masking placeholder vocabulary) will live alongside it in
this section.

### `templates` [Implemented]

Configured via `templates.mode`:

- `"strict"`: explicit regex template definitions only; non-matching messages
  get the stable `unknown` template
- `"adaptive"`: templates built by masking high-cardinality values in the
  normalized message (no template explosion for repeated distinct values)
- `"hybrid"` (default): explicit definitions first, adaptive fallback

`templates.similarity_threshold` (default `0.95`) is validated to be a number
in `[0.0, 1.0]` and is reserved for the grouper's conservative similar-template
merge check in a later step. Mode strings are normalized (whitespace trimmed,
lowercased) at load; invalid modes or thresholds fail fast with `ConfigError`
— they never silently fall back.

Template definitions live in `log_noise_reduction/templates.py` (ordered, first
match wins) and the engine in `log_noise_reduction/template_engine.py`, which
also provides `make_signature` (template + category + severity + service) and
`should_merge_templates` for conservative similar-template merging.

### `grouping` [Implemented]

Configured via `log_noise_reduction/grouper.py` (`group_events`):

- `keys`: which fields define a cluster (default: `["signature", "category",
  "severity", "service"]`; the grouper groups by signature, which already
  encodes those fields).
- `include_outcome` (default `true`): keep e.g. success and failure of the
  same template in separate clusters.
- `max_samples_per_cluster` (default `3`): how many privacy-safe sample
  events each cluster keeps (timestamp, severity, category, principal, ip,
  message, template; no raw data).
- `max_field_summary_values` (default `5`): top-value count limit per
  summarized field (`reason`, `method`, `status`, `outcome`).

Clusters compute `count`, `first_seen`/`last_seen` (UTC timestamps, `None`
when absent), distinct principal/IP/request-id counts, and are sorted by
count descending, then first_seen ascending (`None` last), then signature.
`cluster_id` is a deterministic prefix of the signature. `noise_score` /
`recommended_action` / `reasons` / `tags` are left at neutral defaults
(`0.0` / `"review"` / `[]`) until Step 6 scoring.

### `scoring` [Implemented]

Configured via `log_noise_reduction/scorer.py` (`score_clusters`):

- `suppress_threshold` (default `0.8`): `noise_score >=` → `suppress`
- `review_threshold` (default `0.4`): `noise_score >=` → `review`; below it → `alert`
- `alert_threshold` (default `0.2`): reserved for threshold tuning (action
  below `review_threshold` is `alert`)
- `high_count_threshold` (default `10`): a cluster needs ≥ this many events
  to be considered high-frequency noise
- `distinct_user_threshold` (default `5`): password-spray detection:
  `auth.failure` with ≥ N distinct principals → forced `alert`
  (`multiple_users_failed_from_same_ip`, score 0.0)
- `distinct_ip_threshold` (default `3`): multi-IP failure detection:
  `auth.failure` with ≥ N distinct IPs → forced `review`
  (`same_user_multiple_ips`, score 0.1)

Other indicators: `rare_critical_template` (critical severity with count <
`high_count_threshold` → forced `alert`, score 0.0), `rare_admin_login`
(`auth.admin` low count → forced `review`, score 0.2),
`known_health_check` (1.0), `service_account_token_refresh` (0.95),
`routine_successful_login` (0.9). Alert indicators always beat noise
indicators, and critical-severity clusters are never suppressed (the safety
rule demotes `suppress` to `review`). Unclassified clusters stay at 0.5 →
`review`. Tags: `benign`/`routine` for suppressed, `suspicious`/`attack_pattern`
for alerted, `suspicious` for reviewed. Thresholds must be in `[0.0, 1.0]`;
count thresholds must be positive integers; invalid values raise `ConfigError`.

### `redaction` [Planned]

Planned. The redaction helpers (`redact_email`, `redact_ip`, `redact_token`) are
implemented in `log_noise_reduction/normalizer.py`; this section will decide
which fields are redacted and how, before sample output is emitted.

### `output` [Implemented]

Configured via `log_noise_reduction/reporter.py`:

- `indent` (default `2`): JSON indentation for the grouped-events output
- `sort_keys` (default `true`): deterministic JSON key ordering
- `include_samples` (default `true`): whether cluster `sample_events` are
  written (`false` empties them for leaner output)
- `max_samples_per_cluster` (default `3`): sample cap (applied by the
  grouper; validated here too)

The reporter builds `GroupedEventsOutput` (via `build_pipeline_summary` +
`build_grouped_output`), writes it as UTF-8 JSON with `indent=2`
(`write_json_output`, deterministic when asked), renders a Markdown report
(`write_markdown_report`: summary table, top clusters by count, suppressed /
review / alert counts, reduction rate, top reasons), and exposes a flat
`build_metrics_dict` (total/parsed/malformed events, cluster_count,
suppressed/review/alert events, reduction_rate). Clusters are always sorted by
count descending → first_seen ascending → signature; `generated_at` is pinned
to `1970-01-01T00:00:00Z` in deterministic mode.

### `normalization.category_classification` [Implemented]

Controls how events are classified into the controlled category vocabulary
(`auth.success`, `auth.failure`, `auth.mfa`, `auth.token`, `auth.session`,
`auth.admin`, `auth.account_change`, `system.health`, `system.error`,
`unknown`, ...).

```json
{
    "normalization": {
        "category_classification": {
            "enabled": true,
            "fallback_category": "unknown",
            "priority": ["auth.mfa", "auth.token"],
            "keywords": {
                "auth.mfa": ["mfa", "totp", "2fa"]
            },
            "keyword_sources": ["message", "action", "outcome"]
        }
    }
}
```

#### Keys

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | When `false`, classification falls back to the built-in logic (which is identical to the shipped defaults). |
| `fallback_category` | string | `"unknown"` | Category returned when no rule matches. |
| `priority` | list of strings | built-in order | Deterministic order in which categories are checked. Earlier categories win. If missing or empty, the built-in default order is used. Categories present in `keywords` but absent from `priority` are appended (in keyword-table order), so they are never silently dropped. |
| `keywords` | object: category → list of strings | built-in table | Keywords per category. Matching is case-insensitive; underscores and dots are normalized to spaces (`invalid_password` matches `invalid password`); keywords match on word boundaries, so `admin` does not match `administrator`. |
| `keyword_sources` | list of strings | `["message", "event_type", "action", "outcome", "method", "reason", "status", "service"]` | Canonical fields searched for keywords. `message` is always searched (listing it is optional). High-cardinality identity fields (`principal`, `ip`, `request_id`, `session_id`) are never searched by default, so a user email or IP containing a keyword cannot drive classification. |

#### Semantics

- Classification is deterministic: the same input plus the same config always
  yields the same category. If multiple categories match, the highest-priority
  one wins; if none match, `fallback_category` is returned.
- User `keywords` **extend** the built-in defaults per category — a category's
  list is the union of its default keywords and the configured ones (no
  duplicates). Configured keywords can also introduce brand-new categories,
  which are then checked at the end of the priority order unless listed
  explicitly.
- `enabled: false`, a missing section, or `config=None` all use the built-in
  defaults. Classification never reads configuration from disk itself; the
  caller passes the (merged, validated) config into
  `classify_category(message, fields, config)` / `normalize_event(raw, config)`.

#### Validation

`validate_config()` rejects the section with `ConfigError` when any of these
hold:

- `enabled` is not a boolean
- `fallback_category` is not a string
- `priority` is not a list of strings
- `keywords` is not a JSON object, or any keyword value is not a list of strings
- `keyword_sources` is not a list of strings
- the section itself is not a JSON object

The same checks run inside `classify_category`, so invalid inline config dicts
fail loudly rather than silently misclassifying events.

#### Example: fail-open review queue

Treat any unrecognized login outcome as a review item instead of `unknown`:

```json
{
    "normalization": {
        "category_classification": {
            "fallback_category": "review",
            "keywords": {
                "auth.failure": ["account_locked", "bad_otp"]
            }
        }
    }
}
```

### Developer smoke script

`scripts/smoke_template_pipeline.py` runs the reader → normalizer → template
engine path over `config/default.json` (or a custom config) and writes a JSON
summary. With `--events-output <path>` it also writes an optional per-event
JSONL debug file (`-` for stdout).

- The per-event debug output is **privacy-safe by default**: only low-cardinality
  metadata is emitted (`line_number`, `source_file`, `parsed`, `category`,
  `severity`, `service`, `outcome`, `template`, `signature`, `template_mode`,
  `error`). Raw text, messages, principals, IPs, request IDs, tokens, and other
  sensitive fields are never written.
- The debug output is **not** the final grouped events output: that schema
  (`GroupedEventsOutput` / `EventCluster`) lands with the grouping step.
- `config/schema.json` is expanded as config sections are implemented; today it
  covers `templates`, `normalization.category_classification`, `grouping`,
  `scoring`, and `output` strictly and `input`/`redaction` permissively.

#### Deep debugging: `--debug-include-message`

By default the per-event JSONL is privacy-safe. When you need to see the raw
normalized content, opt in explicitly:

```bash
python scripts/smoke_template_pipeline.py --events-output out/events_raw.jsonl --debug-include-message
```

This adds the normalized `message` string and the extracted `fields` dict to
each record and prints a warning to stderr. **Do not use on production logs**:
the output then contains whatever high-cardinality values the events carry.

#### Throughput: `--benchmark`

To measure reader → normalizer → template engine throughput on a synthetic
dataset (60% successful logins, 20% `invalid_password` failures, 10% token
refreshes, 10% health checks), run:

```bash
python scripts/smoke_template_pipeline.py --benchmark
```

Default size is 10,000 events; override with the `SMOKE_BENCHMARK_SIZE`
environment variable (e.g. `SMOKE_BENCHMARK_SIZE=500` for fast runs). It
ignores `--input`/`--output`/`--events-output` and prints a JSON report to
stdout: `total_events`, `elapsed_seconds`, `events_per_second`,
`unique_templates`, `unique_signatures`, `unique_clusters`. The benchmark now
measures the **full** path (reader → normalizer → template_engine → grouper;
grouping time is included in `elapsed_seconds`, and `unique_clusters` counts
the resulting clusters). A high unique-template/cluster count at scale
indicates template explosion worth investigating.

#### Bounded runs: `--limit`

To process only the first N events of a large input (including the per-event
debug output), pass `--limit N`:

```bash
python scripts/smoke_template_pipeline.py --input huge.jsonl --limit 1000
```

The summary gains a `skipped_events` counter (0 when the limit is not
reached). Only the bounded window (at most N events) is held in memory; the
rest of the input is streamed through and counted, never stored, so
`--limit` stays cheap even on huge gzip files. `--limit 0` or a negative
limit is an argument error (exit 2). The flag is ignored by `--benchmark`,
which generates its own exact-size dataset.

#### Representative samples: `--sample`

To eyeball what each template looks like with real values, print one
representative event per unique template to stdout:

```bash
python scripts/smoke_template_pipeline.py --sample --output out/summary.json
```

`--sample` prints a readable block per template (category, signature,
template, count, and a few sample fields like `principal` / `ip` / `method`
when present) and requires `--output` so the JSON summary goes to a file and
stdout stays clean. It combines naturally with `--limit` (sample only the
first N events) and `--events-output`. Add `--top` to rank the blocks by
event count descending (ties broken by template ascending) for quick triage
of the noisiest templates:

```bash
python scripts/smoke_template_pipeline.py --sample --top --output out/summary.json
```

Without `--top`, blocks keep first-encountered order; `--top` without
`--sample` prints a warning to stderr and is ignored.

To show only the noisiest templates, filter by minimum event count:

```bash
python scripts/smoke_template_pipeline.py --sample --min-count 100 --output out/summary.json
```

`--min-count N` hides templates with fewer than N events (default 1 = show
all), works with or without `--top`, prints `No templates matched
--min-count N.` when nothing qualifies, and errors (exit 2) if N < 1. Like
`--top`, it is ignored with a stderr warning when `--sample` is absent.

The smoke summary JSON structure is locked by
`tests/test_smoke_summary_schema.py` against the `SMOKE_SUMMARY_SCHEMA`
constant in the script — key presence, types, and invariants
(`unique_templates == len(template_counts)`, counts ≥ 0) are enforced by
tests without an external JSON Schema library.

#### Cluster dump: `--clusters-output`

To run grouping and dump the `EventCluster` objects for inspection:

```bash
python scripts/smoke_template_pipeline.py --clusters-output out/clusters.json
```

This runs `grouper.group_events()` **and `scorer.score_clusters()`** on the
processed events and writes a pretty JSON array of clusters (all
`EventCluster` fields, now with real `noise_score`, `recommended_action`,
`reasons`, and `tags`). The summary gains `clusters_output` (the path, or
`null`), `cluster_count`, and `scored_clusters: true`. It is a simple
diagnostic dump — not the Step 7 reporter. Works with `--limit` (only
limited events are grouped) and `--events-output`.

#### Reporter preview: `--metrics` and `--report`

To preview the reporter output before the full CLI exists:

```bash
python scripts/smoke_template_pipeline.py --metrics
python scripts/smoke_template_pipeline.py --report out/report.md
```

Both flags imply the full pipeline (grouping **and** scoring). `--metrics`
builds the reporter's `PipelineSummary`/`GroupedEventsOutput` and prints the
`build_metrics_dict()` result (total/parsed/malformed events, `cluster_count`,
suppressed/review/alert event sums, `reduction_rate`) as pretty JSON to
stdout; the summary file is still written when `--output` is given (or to
the default `out/smoke_template_summary.json`). `--report PATH` writes a
human-readable Markdown report via `reporter.write_markdown_report()`
(title, summary table, top clusters, action counts, reduction rate, top
reasons) and adds `report_output` to the summary JSON. Both can be combined
with `--clusters-output`; grouping and scoring run exactly once.

### Scoring validation: `scripts/evaluate_scoring.py`

A lightweight (non-Step-10) check that the scorer behaves: runs the full
pipeline over labeled synthetic auth logs and compares each cluster's
`recommended_action` against the majority label of its events:

```bash
python scripts/evaluate_scoring.py                                      # 1000 events, seed 1337
python scripts/evaluate_scoring.py --input data/benchmark/labeled_events.jsonl
python scripts/evaluate_scoring.py --count 2000 --seed 7 --output out/eval.json
```

Label mapping: `noise` → `suppress`; `alert` → `alert` or `review`.
Confusion metrics per cluster: TP/TN/FP/FN, `accuracy`, `noise_recall`
(TN/(TN+FP)), `alert_recall` (TP/(TP+FN)), plus precision and F1 for each
class: `noise_precision` (TN/(TN+FN)), `alert_precision` (TP/(TP+FP)),
`noise_f1` and `alert_f1` (harmonic means). Zero denominators yield 0.0.

The metrics are also broken down **per service** and **per category**: the
JSON output has a `per_service` key (each service, taken from the cluster's
`service` field, mapped to the same metric set: `total_clusters`, `accuracy`,
`noise_recall`, `alert_recall`, `noise_precision`, `alert_precision`,
`noise_f1`, `alert_f1`) and a `per_category` key (same metrics keyed by
`category`, e.g. `auth.failure`, `system.health`). The human-readable summary
prints both as aligned tables (`=== PER-SERVICE METRICS ===` and
`=== PER-CATEGORY METRICS ===`), sorted by `alert_f1` **ascending** so the
worst-performing components surface at the top for triage (missing/non-numeric
`alert_f1` is treated as worst). This makes it easy to spot components or
categories where the scorer over-alerts or misses alerts even when global
numbers look fine. The per-service and per-category counts each roll up
exactly to the global confusion counts.

`--per-service-output PATH` writes just the per-service metrics (the
`per_service` mapping) to its own JSON file, and `--per-category-output PATH`
does the same for the `per_category` mapping (e.g. for dashboards):

```bash
python scripts/evaluate_scoring.py --count 2000 --seed 7 --per-service-output out/per_service.json
python scripts/evaluate_scoring.py --count 2000 --seed 7 --per-category-output out/per_category.json
```

`--json` prints ONLY the full metrics dictionary as pretty-printed JSON to
stdout (no summary, tables, or `wrote ...` status lines), ideal for piping
into `jq` or other shell tools. Add `--compact` to emit the dict as a single
line instead of pretty-printed (file outputs stay pretty-printed regardless).
File outputs still happen normally in `--json` mode; only stdout is restricted
to the JSON dict.

`--baseline PATH` loads a previous metrics JSON and prints a
`=== BASELINE COMPARISON ===` table with `Accuracy`, `Alert F1`, and
`Noise F1` deltas (current − baseline) so CI runs can spot scoring
regressions at a glance. A missing baseline file is a processing error
(exit 3). Add `--fail-on-regression` to turn a drop of more than 0.05 in
`accuracy` or `alert_f1` into a hard failure: the script prints
`REGRESSION DETECTED: Exiting with code 4.` to stderr and exits **4**
(a regression warning is always printed to stderr when detected, even without
the flag).

CI helpers: the Makefile ships `baseline` and `eval` targets:

```bash
make baseline   # save data/benchmark/baseline_metrics.json (count 500, seed 1337)
make eval       # compare against the committed baseline
python scripts/evaluate_scoring.py --count 500 --seed 1337 \
    --baseline data/benchmark/baseline_metrics.json --fail-on-regression
```

The summary prints to stdout; `--output` writes the same metrics as JSON, and
with `--input` the metrics default to `evaluation_metrics.json` next to the
input file (`--no-output` disables that, and generated data never writes a
file unless `--output` is given). Deterministic for a given seed.

### Formal benchmark: `scripts/run_benchmark.py`

`run_benchmark.py` is the **formal** orchestrator for CI/CD and regression
gates; `evaluate_scoring.py` above is the **lightweight diagnostic** tool for
quick interactive checks. The benchmark reuses the same pipeline, metric math,
and regression thresholds, but writes structured results to a file, supports a
verbose per-scenario analysis, and can fail the build when scoring regresses.

```bash
python scripts/run_benchmark.py                                     # 2000 events, seed 1337
python scripts/run_benchmark.py --count 200 --seed 7 --verbose      # per-scenario breakdown
python scripts/run_benchmark.py --fail-on-regression                # hard gate vs baseline
make benchmark                                                     # same as the last command
```

Options: `--count` (2000), `--seed` (1337), `--output`
(`data/benchmark/benchmark_results.json`), `--baseline`
(`data/benchmark/baseline_metrics.json`), `--fail-on-regression`, `--verbose`.

How to interpret the results:

- The JSON result contains `count`, `seed`, the full `metrics` object (global
  plus `per_service`/`per_category`), the `baseline` used (or `null`), and
  `regression`/`regression_keys`.
- The regression guard compares the global `accuracy` and `alert_f1` against
  the baseline; if either drops **more than 0.05**, a warning is printed to
  stderr, and with `--fail-on-regression` the script exits **4**. The committed
  baseline (`data/benchmark/baseline_metrics.json`, count 500 / seed 1337) is
  what `make eval` and the CI workflow compare against.
- `--verbose` prints a per-scenario table (grouped by `category / label`, with
  suppress/review/alert and correct counts) plus per-cluster detail for alert
  clusters (service, category, action, count, distinct principals/IPs,
  reasons) so spray vs multi-IP vs admin patterns are visible.
- A missing baseline file warns and skips the comparison (still exit 0); an
  explicit unreadable baseline or an invalid `--count < 1` is an error.

Exit codes: `0` success, `1` input/generation error, `2` configuration error,
`3` processing error, `4` regression detected.

`make test-all` runs the full test suite including the slow 2000-event
benchmark test (`pytest -o addopts=''`); the default `pytest` run excludes
slow tests via `addopts = -m "not slow"` in `pytest.ini`. The GitHub Actions
workflow (`.github/workflows/ci.yml`) runs ruff, mypy, the full suite, and the
scoring regression gate on every push/PR.

### Synthetic data: `scripts/generate_synthetic_logs.py`

Generates deterministic, labeled authentication log data for testing and
benchmarking:

```bash
python scripts/generate_synthetic_logs.py                                   # data/benchmark/labeled_events.jsonl
python scripts/generate_synthetic_logs.py --count 2000 --seed 1337
python scripts/generate_synthetic_logs.py --format text --no-labels
```

- `--output` (default `data/benchmark/labeled_events.jsonl`), `--count`
  (2000), `--seed` (1337, deterministic output), `--format` (`jsonl` or
  `text`), `--labels`/`--no-labels`, `--labels-output` (default
  `data/benchmark/labels.json`).
- Event mix: high-volume noise patterns (successful logins, service-account
  token refreshes, health checks, expired-token failures, MFA challenges) and
  alert patterns (password spray from one IP, one user from many IPs, unusual
  admin logins, critical auth errors, lockout spikes).
- Service-specific patterns exercise service-aware clustering (the
  `service` field feeds the template signature): health checks spread across
  `api-gateway`/`backend`/`cache`, token refreshes across
  `billing-service`/`storage-service`/`worker-service` (all `noise`), a
  password spray targeting `sshd`, and correlated failures of a few users
  across `web`/`api`/`mobile` (all `alert`). The noise:alert weight ratio is
  ~88:12.
- Uses `example.com` emails and RFC 5737 IP ranges (`192.0.2.*`,
  `198.51.100.*`, `203.0.113.*`); the labels metadata file records
  `total_events` / `noise_events` / `alert_events` / `seed` with a
  deterministic `generation_timestamp`.
-The `label` field per event (`noise`/`alert`) is the ground truth for
future scoring accuracy evaluation. `tests/test_synthetic_roundtrip.py` runs
a generated dataset through the full pipeline (reader → normalizer →
template_engine → grouper) and asserts cluster invariants (counts sum to the
event total, noise collapses to few clusters, alert patterns stay distinct,
all clusters have valid signature/template/count).

#### Scaling check: `scripts/benchmark_performance.py`

To verify the parsing + template extraction path scales linearly (no hidden
O(N^2) bottlenecks) before grouping lands, run the scaling benchmark:

```bash
python scripts/benchmark_performance.py                 # 1k / 10k / 50k
python scripts/benchmark_performance.py 500 2000 8000   # custom sizes
PERF_BENCHMARK_SIZES="100,500" python scripts/benchmark_performance.py
```

It uses the same synthetic mix as the smoke benchmark (60% success, 20%
failure, 10% token refresh, 10% health check), streams each dataset through
reader → normalizer → template_engine, and prints a Markdown table with
`Events`, `Time (s)`, `Events/sec`, `Templates`, and peak memory in MB
(`tracemalloc`). Roughly constant `Events/sec` across sizes indicates linear
scaling; a falling rate suggests a bottleneck to investigate.

Add `--clusters` to also run `grouper.group_events()` inside the timed
window and add a `Clusters` column — grouping cost is then included in
`Events/sec`, so you can verify grouping scales linearly too:

```bash
PERF_BENCHMARK_SIZES="100,500" python scripts/benchmark_performance.py --clusters
```

### Production CLI

The production command-line interface wires the full pipeline together
(reader → normalizer → template_engine → grouper → scorer → reporter):

```bash
python -m log_noise_reduction.cli --input data/sample_auth.jsonl --output out/grouped_events.json
python log_parser.py --input sample_auth.log --output grouped_events.json   # backward-compatible wrapper
```

Options:

- `--input PATH`: input log file (plain text, `.jsonl`/`.ndjson`, or `.gz`).
  Repeatable for multiple files; `--input -` reads stdin; defaults to stdin
  when omitted.
- `--output PATH`: **required**; grouped events JSON output.
- `--config PATH`: JSON config (default `config/default.json`).
- `--format {auto,text,jsonl}`: input format override (default `auto`).
- `--report PATH`: write a human-readable Markdown report.
- `--metrics PATH`: write the metrics dictionary as JSON.
- `--malformed-output PATH`: write unparsed lines as JSON Lines
  (`line_number`, `source_file`, `raw`, `errors`).
- `--min-cluster-size N`: clusters below N are still included but tagged
  `rare` (default 1).
- `--time-window SECONDS`: accepted for compatibility; temporal grouping is
  not yet implemented (a warning is logged when a non-default value is given).
- `--template-mode {strict,adaptive,hybrid}`: override the config's
  `templates.mode`.
- `--deterministic`: pins `generated_at` to `1970-01-01T00:00:00Z` and
  keeps output stable for tests.
- `--log-level {DEBUG,INFO,WARNING,ERROR}`: logging verbosity (default
  `INFO`); logs go to stderr and never include raw log content at INFO level.
- `--version` / `--help`.

Exit codes: `0` success, `1` input error, `2` configuration error,
`3` processing error.

Examples:

```bash
# Full run with every optional artifact
python -m log_noise_reduction.cli \
  --input a.jsonl --input b.jsonl.gz \
  --output out/grouped_events.json \
  --report out/report.md --metrics out/metrics.json \
  --malformed-output out/malformed.jsonl --deterministic

# Stream stdin, strict template mode
cat data/sample_auth.jsonl | python -m log_noise_reduction.cli \
  --input - --template-mode strict --output out/grouped_events.json
```

The CLI is covered by `tests/test_cli.py` (15 tests) and the orchestration
by `tests/test_pipeline.py` (7 tests).

## Troubleshooting

**`ConfigError` / exit 2 on startup.** The config failed validation. Check
`config/default.json` against `config/schema.json`; the error message names
the offending key. Common causes: a non-boolean `include_outcome`, a
threshold outside `[0, 1]`, or a non-positive count limit.

**Exit 1: "input file not found".** The `--input` path does not exist or is
unreadable. On Windows with Git Bash, beware `/tmp` path mangling; use
project-relative or `C:/...` paths, or pipe via stdin (`--input -`).

**Exit 3: "processing error".** An unexpected exception occurred mid-pipeline.
Re-run with `--log-level DEBUG` for a traceback; file an issue with the
reproducing input (a small `--limit` run plus `--events-output`).

**Exit 4: "REGRESSION DETECTED".** The benchmark (`--fail-on-regression`)
found `accuracy` or `alert_f1` more than 0.05 below the committed baseline.
Check `data/benchmark/baseline_metrics.json` vs the run: a deliberately small
`--count` (e.g. 200) will regress against the count-500 baseline by design —
use the same `--count`/`--seed` as the baseline, or regenerate the baseline
with `make baseline` if the scorer was intentionally improved.

**Everything collapses into one cluster (or clusters merge).** Events share a
signature when template + category + severity + service match. High-cardinality
values must be masked by `mask_variables`; if a real value (e.g. a hostname)
slips through, add a mask pattern in `log_noise_reduction/masking.py`. A
missing `service`/`severity` default (`unknown`/`info`) also merges events.

**Text logs normalize to `severity: info`.** Plain-text lines must carry a
leading severity token (`WARNING`, `CRITICAL`, ...) for the leading-token
parser to pick it up; JSON `severity` fields always win. Syslog-style service
tags (`[sshd]`, `nginx:`) are supported and feed the `service` field.

**`--json` output is polluted by status lines.** The smoke script's `--json`
/ `--metrics` prints are separated from status lines; in `evaluate_scoring.py`
`--json` prints only the metrics dict, and `--compact` makes it single-line.
If a script wraps these, consume stdout only (status goes to stderr or is
suppressed).

**A flagged regression or changed cluster count after adding sample lines.**
The sample-data and benchmark tests assert specific counts (e.g. health checks
≥ 12 for suppression). Update `sample_auth.log`, the assertions in
`tests/test_end_to_end.py`, and re-run `make baseline` if scoring metrics
shifted.

**`make` is not available (e.g. Windows).** Every Makefile target's exact
command is shown next to it; run the `python ...` commands directly. `make
benchmark`, `make eval`, and `make baseline` are the ones most useful to
replicate manually.

**Tests skip slow benchmarks (`1 deselected`).** Default `pytest` excludes
`slow` tests via `pytest.ini` (`addopts = -m "not slow"`). Run
`python -m pytest -m slow -q` or `python -m pytest -o addopts='' -q`
(`make test-all`) to include them.

**Privacy concerns about debug output.** `--events-output` is privacy-safe by
default (no raw/message/fields); add `--debug-include-message` only on
non-production data — it writes raw messages and fields and prints a warning
to stderr.

## Production Deployment

**1. Run as a cron job / scheduled task.** The CLI is stateless and
deterministic (`--deterministic` makes outputs diffable). A typical schedule:

```bash
# every 5 minutes, bounded to the latest logs
python -m log_noise_reduction.cli --input /var/log/auth/*.gz --output /srv/lnr/out.json \
  --report /srv/lnr/report.md --metrics /srv/lnr/metrics.json --malformed-output /srv/lnr/malformed.jsonl --deterministic
```

**2. Integrate with SIEM / alerting.** Consume the grouped events JSON (or the
`--metrics` file) from a SIEM: alert on clusters with
`recommended_action == "alert"`, page on `critical` severity, and use the
Markdown report for human review. `--json`/`--metrics` output is
machine-readable for ingestion; the metrics dict (suppressed/alert/review
counts, `reduction_rate`) feeds dashboards.

**3. Tune scoring thresholds per environment.** Start with the defaults, then
adjust `scoring.suppress_threshold` / `review_threshold` in `config/default.json`
(or a per-environment config passed with `--config`). Raise the suppress
threshold if you see false suppressions; lower it if noise is drowning alerts.
Validate every change against the labeled benchmark before shipping.

**4. Monitor pipeline health and output quality.** Watch `malformed_events`
(spikes mean the reader is rejecting a new format), `reduction_rate` (collapse
is working), `cluster_count` (a balloon indicates template drift), and the
benchmark's `accuracy`/`alert_f1` over time. Log `--log-level INFO` stage
transitions to your log aggregator.

**5. Rotate baseline metrics as scoring rules evolve.** `make baseline`
regenerates `data/benchmark/baseline_metrics.json`; re-run it only when scoring
intentionally improves (e.g. new indicators), then commit the new baseline.
Treat the committed baseline as a reviewable artifact, not a silent
overwrite.

**6. Handle log rotation and large inputs.** The reader streams lazily and
`--limit` bounds memory, so point it at rotated `.gz` files (globbed via
multiple `--input` flags) or a directory of shards. For very large historical
files, process in bounded windows with `--limit` and merge the outputs, or
run the perf script first to size your capacity (see Performance
Characteristics below).

**7. Alert on regression-gate failures.** In CI/CD, run
`make benchmark` (exit 0) and `make eval`; both fail the build on regression
(exit 4). Wire a notification (e.g. GitHub Actions on failed `Scoring
regression gate` step, or a cron that runs `run_benchmark.py
--fail-on-regression` and pages on exit 4) so a scoring regression is caught
before it ships.

## Performance Characteristics

Measured with `scripts/benchmark_performance.py --clusters` (full pipeline
incl. grouping) on Python 3.14, during Step 12 hardening:

```
| Events  | Time (s) | Events/sec | Templates | Clusters | Peak mem (MB) |
| 1,000   | 0.30     | 3,285      | 4         | 4        | 3             |
| 10,000  | 2.84     | 3,523      | 4         | 4        | 33            |
| 50,000  | 14.17    | 3,529      | 4         | 4        | 164           |
| 100,000 | 28.31    | 3,532      | 4         | 4        | 326           |
```

- **Throughput is flat (~3,500 events/sec) from 1k to 100k events** — no
  O(N²) bottleneck; the path scales linearly with input size.
- **Peak memory grows linearly** (~3.3 MB per 1,000 events), dominated by the
  in-memory list of normalized events used for grouping.
- **100,000 events complete in ~28 s** (well under the 60 s budget).
- Methodology: `elapsed` is measured without tracemalloc (its per-allocation
  hooks inflate timing ~2×); peak memory is captured by a second traced pass
  over the same data, so both columns are honest.
- Step 12 optimization: category classification compiles one word-boundary
  alternation regex per category (cached by config-section identity) instead
  of one regex per keyword per event, and the quoted-string mask check uses a
  fast membership test — this roughly 3.5× the throughput of the previous
  keyword-by-keyword scanning.

