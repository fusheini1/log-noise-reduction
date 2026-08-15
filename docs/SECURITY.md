# Security

This document records the security review performed during final hardening
and describes the project's security posture, the mitigations
already in place, and the residual considerations operators should know.

## Reviewed attack surface

### 1. Path traversal in file input/output paths

The CLI accepts arbitrary input and output paths (`--input`, `--output`,
`--report`, `--metrics`, `--malformed-output`). These are ordinary file paths
opened by the process — there is no HTTP layer, no archive extraction, and no
URL handling. Paths are used only as filesystem paths, so `../` traversal is
equivalent to opening the path the user asked for; the process holds no
privileges beyond the invoking user's. **Verdict:** no traversal vector beyond
standard file access; operators should run the pipeline with least-privilege
credentials (see OPERATIONS.md).

### 2. Injection risks in regex patterns (ReDoS)

All regular expressions are static, developer-reviewed constants in
`masking.py`, `fields.py`, and `normalizer.py`. User-controlled input (log
content) is only ever the *subject* of `re.search`/`re.sub`, never compiled
into a pattern. The classification keyword patterns are built from
configuration, but keywords are developer/operator-controlled config values,
not raw log data, and are embedded with `re.escape`. The alternation patterns
are linear in length. **Verdict:** no untrusted-pattern ReDoS vector. The
per-category alternation regexes run against messages joined with field values;
worst-case behavior is linear in input length.

### 3. Sensitive data leakage in logs, error messages, or output

Mitigations in place:

- **Privacy-safe debug output by default** — the smoke script's
  `--events-output` JSONL contains only allowed diagnostic fields; `raw`,
  `message`, `fields`, `principal`, `user`, `email`, `ip`, `callerIp`,
  `request_id`, `session_id`, `token`, `authorization`, and `protoPayload`
  are excluded unless `--debug-include-message` is explicitly set (which
  prints a warning to stderr and is documented for non-production use).
- **CLI logging** — pipeline logs to stderr and never includes raw log
  content at INFO level.
- **Masking/redaction helpers** — `mask_variables` replaces emails, IPs,
  tokens, JWTs, UUIDs, and other high-cardinality values with typed
  placeholders in templates; `redact_email`/`redact_ip`/`redact_token`
  obscure values for sample output.
- **Bounded output** — `sample_events` are capped
  (`grouping.max_samples_per_cluster`, default 3) and `field_summary` is
  capped (`max_field_summary_values`, default 5), limiting data egress.

**Residual consideration (known trade-off):** cluster sample events in the
grouped output intentionally include `message`, `principal`, and `ip` for
diagnostic value when `output.include_samples` is true (the default). Deployments
that must not emit PII at all should set `output.include_samples: false` (or
enable redaction config when it lands). The sample schema is documented in
`docs/DATA_MODEL.md`.

### 4. Unsafe deserialization (JSON parsing)

Only the standard library `json` module is used (`json.loads`, `json.dumps`).
There is no `pickle`, `yaml`, or `eval`-based loading anywhere in the runtime
or scripts. Malformed JSON lines become `RawEvent(parsed=False)` with error
messages and are handled by the pipeline's malformed-line path. **Verdict:** no
unsafe deserialization.

### 5. Unbounded memory allocation risks

- **Streaming reader** — `reader.read_events` yields events lazily; the CLI
  and the smoke script's `--limit` process bounded windows without
  materializing the input (verified by the streaming-limit tests).
- **Bounded aggregates** — cluster samples and field summaries are capped;
  grouping is a single pass over events with dict-based aggregation
  (O(events), not O(events²)).
- **Benchmark** — the formal benchmark generates up to `--count` events in
  memory (documented); the perf script's peak memory grows linearly with
  input size (3 MB @ 1k → 326 MB @ 100k, verified in Part 2 of the final
  hardening step). For very large inputs use the streaming CLI rather than
  the in-memory benchmark.

## No dangerous constructs

- No `eval()` / `exec()` / `compile()` of untrusted input.
- No shell command construction from input (`subprocess` is not used by the
  runtime pipeline; scripts call functions directly).
- No network access in the runtime pipeline (pure local processing).

## Recommendations for operators

1. Run the pipeline with a least-privilege service account that can only read
   its log sources and write its output directory.
2. Set `output.include_samples: false` (or enable redaction) for PII-bearing
   sources; treat grouped output as potentially sensitive by default.
3. Never use `--debug-include-message` outside controlled, non-production
   environments.
4. Review `config/default.json` before deploying; keep thresholds
   conservative (`review` over `suppress`) until validated on your own data.

## Reporting

Security concerns should be reported privately (see CONTRIBUTING.md); the
project treats raw-log leakage in any output path as a bug.
