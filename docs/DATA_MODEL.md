# Data Model

All models live in `log_noise_reduction/models.py` as frozen-free dataclasses
with `__future__.annotations`; they are the shared vocabulary of the pipeline.

## `RawEvent` — one input line

| Field | Type | Meaning |
| --- | --- | --- |
| `line_number` | `int` | 1-based line number in the source file. |
| `source_file` | `str` | Path of the file the line came from. |
| `raw` | `str` | The original line text (kept for `--malformed-output`). |
| `parsed` | `bool` | Whether the reader could parse the line. |
| `fields` | `dict[str, Any]` | Raw extracted fields (before normalization). |
| `errors` | `list[str]` | Parse/validation error messages. |

## `NormalizedEvent` — after fields + normalizer

| Field | Type | Meaning |
| --- | --- | --- |
| `timestamp` | `str \| None` | Normalized UTC timestamp (ISO 8601), `None` when absent/unparsable. |
| `severity` | `str` | Lowercased severity (`info`, `warning`, `critical`, ...), default `info`. |
| `service` | `str` | Service/component name, default `unknown`. |
| `category` | `str` | Classified category (`auth.success`, `auth.failure`, `system.health`, ...), default `unknown`. |
| `action` | `str` | Action verb, default `unknown`. |
| `outcome` | `str` | Outcome (`success`, `failure`, ...), default `unknown`. |
| `principal` | `str \| None` | User/principal email or name. |
| `ip` | `str \| None` | Caller IP. |
| `method` | `str \| None` | Auth method (`password`, `jwt`, `totp`, ...). |
| `request_id` | `str \| None` | Request identifier. |
| `message` | `str` | The message body used for template matching. |
| `fields` | `dict[str, Any]` | Extracted common + extra fields (privacy-sensitive; not emitted to debug output by default). |
| `template` | `str` | Assigned template (set by `template_engine.extract_template_and_signature`). |
| `signature` | `str` | 64-char SHA-256 signature (set by the template engine). |
| `raw_event` | `RawEvent` | Back-reference to the originating raw line. |

## `EventCluster` — a group of equivalent events

| Field | Type | Meaning |
| --- | --- | --- |
| `cluster_id` | `str` | Stable identifier derived from the signature (a short prefix). |
| `signature` | `str` | The shared template signature. |
| `template` | `str` | The (masked) template string. |
| `category` / `severity` / `outcome` / `service` | `str` | Grouping context, each with a sane default. |
| `count` | `int` | Number of member events. |
| `first_seen` / `last_seen` | `str \| None` | Min/max normalized UTC timestamps; `None` when no member has one. |
| `distinct_principals` / `distinct_ips` / `distinct_request_ids` | `int` | Unique non-empty values. |
| `sample_events` | `list[dict]` | Up to `grouping.max_samples_per_cluster` (default 3) privacy-safe sample dicts (timestamp, severity, category, principal, ip, message, template). |
| `field_summary` | `dict` | Top values per common field (`reason`, `method`, `status`, ...), capped at `grouping.max_field_summary_values` (default 5). |
| `noise_score` | `float` | 0.0 (high signal) – 1.0 (pure noise); set by the scorer. |
| `recommended_action` | `str` | `suppress` / `review` / `alert`. |
| `reasons` | `list[str]` | Explainability tags for the decision. |
| `tags` | `list[str]` | Categorization tags (`benign`, `routine`, `suspicious`, `attack_pattern`, `rare`, ...). |

## `PipelineSummary` and `GroupedEventsOutput`

`PipelineSummary` aggregates a run: `pipeline_version`, `generated_at`,
`input_files`, `total_lines`, `parsed_events`, `malformed_events`,
`ignored_events`, `cluster_count`, `suppressed_events`, `review_events`,
`alert_events`, and `reduction_rate` (`suppressed / total`, 0.0 when total is
0). `GroupedEventsOutput` wraps it: `pipeline_version`, `generated_at`, the
`summary`, and the sorted `clusters` list.

## Signature generation and template matching

1. **Masking**: `mask_variables` replaces high-cardinality values with typed
   placeholders: `{email}`, `{ip}`, `{uuid}`, `{request_id}`, `{token}`,
   `{timestamp}`, `{number}`, `{jwt}`, `{path}`, `{hex}`, `{url}`, ...
2. **Strict matching**: the masked message is matched against
   `TEMPLATE_DEFINITIONS` (`templates.py`); an exact pattern match wins.
3. **Adaptive fallback**: messages are tokenized into fragments and clustered
   by similarity (`templates.similarity_threshold`, default 0.95); the
   representative fragment template is chosen.
4. **Hybrid mode** (default): strict first, adaptive fallback; `unknown` when
   neither applies.
5. **Signature**: `make_signature(template, category, severity, service)`
   hashes the canonical JSON of those four values with SHA-256. The same
   logical behavior always yields the same signature; changing category,
   severity, or service changes it (which is why service tags produce
   service-specific clusters).

## Output JSON schema

The grouped events output (written by the CLI / reporter) has this shape:

```json
{
  "pipeline_version": "1.0.0",
  "generated_at": "1970-01-01T00:00:00Z",
  "summary": {
    "input_files": [],
    "total_lines": 0,
    "parsed_events": 0,
    "malformed_events": 0,
    "ignored_events": 0,
    "cluster_count": 0,
    "suppressed_events": 0,
    "review_events": 0,
    "alert_events": 0,
    "reduction_rate": 0.0
  },
  "clusters": []
}
```

`clusters` entries serialize every `EventCluster` field (`cluster_id`,
`signature`, `template`, `category`, `severity`, `outcome`, `service`,
`count`, `first_seen`, `last_seen`, `distinct_principals`, `distinct_ips`,
`distinct_request_ids`, `sample_events`, `field_summary`, `noise_score`,
`recommended_action`, `reasons`, `tags`). The file is UTF-8, `indent=2`
(`output.indent`), `sort_keys` per `output.sort_keys`, and samples are
included only when `output.include_samples` is true. `output.max_samples_per_cluster`
defaults to 3, matching the grouper's own cap.

Clusters are always sorted count-descending, then `first_seen` ascending
(`None` last), then signature ascending, so the output is deterministic for
the same input.
