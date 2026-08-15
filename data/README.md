# Sample Data

Synthetic, anonymized authentication log data used to exercise the pipeline
end-to-end. All users use `example.com` domains and all IPs use the RFC 5737
documentation ranges (`192.0.2.*`, `198.51.100.*`, `203.0.113.*`). **No real
user data or infrastructure details are present.**

## Files

### `sample_auth.log` (also at the repo root as `sample_auth.log`)

37 plain-text `key=value` log lines in the style:

```
TIMESTAMP SEVERITY auth.login success user=alice@example.com ip=203.0.113.10 method=password request_id=<uuid>
```

Patterns represented:

- Routine successful user logins (6 events, including one with a Unix epoch
  timestamp).
- Service-account token refreshes (4 events).
- Health checks (12 events, enough to exceed the scoring
  `high_count_threshold` of 10 and be suppressed).
- Repeated invalid-password failures for one user (3 events for `carol`).
- Password-spray failures: 6 distinct users failing from one IP
  (`198.51.100.23`), which triggers the `multiple_users_failed_from_same_ip`
  alert.
- MFA challenges (2 events).
- One rare `CRITICAL` admin login.
- Syslog-style service-tagged lines demonstrating the leading-token parser:
  `[sshd]` failed password (auth.failure), `nginx:` health probe
  (system.health), and `CRITICAL [vault]` token revocation failure
  (auth.token). Each lands in its own service-specific cluster because the
  service tag feeds the signature.
- One ISO timestamp with a timezone offset (`2026-01-15T09:30:00+02:00`).
- One malformed line (`BAD LINE missing timestamp and structure`).

### `sample_auth.jsonl`

12 JSON Lines events, including GCP-style nested `protoPayload` events
(login success/failure, token refresh, admin login, MFA), simple health
checks, one event with a missing timestamp, and one broken JSON line.

## Running the pipeline against the sample data

```bash
# Production CLI
python -m log_noise_reduction.cli --input sample_auth.log --output grouped_events.json --deterministic

# Backward-compatible wrapper (same behavior)
python log_parser.py --input sample_auth.log --output grouped_events.json --deterministic

# Makefile target
make run
```

The end-to-end behavior of the sample data is locked by
`tests/test_end_to_end.py` (13 tests): output structure, cluster presence,
malformed-line counting (from the JSONL file), spray alerted / health
suppressed, deterministic stability, the wrapper, reduction-rate bounds,
count-descending cluster ordering, and service-specific clustering for the
syslog-style lines.

## Benchmark files (`data/benchmark/`)

- `baseline_metrics.json` — committed scoring baseline (count 500, seed
  1337) used by `make eval` and the CI regression gate.
- `labels.json`: committed labels metadata written by
  `scripts/generate_synthetic_logs.py`.
- `labeled_events.jsonl` and `benchmark_results.json` are regenerated
  artifacts (gitignored) produced by the generator, `--dataset`, and
  `scripts/run_benchmark.py`.
