"""Generate synthetic authentication log data for testing and benchmarking.

Produces a deterministic JSONL dataset mixing high-volume noise patterns
(successful logins, token refreshes, health checks, expired-token failures,
MFA challenges) with alert patterns (password spray, multi-IP failures,
unusual admin logins, critical auth errors, lockout spikes), plus a labels
metadata file for future scoring/accuracy evaluation.

Service-specific patterns: health checks spread across multiple services
(``api-gateway``/``backend``/``cache``), token refreshes across services
(``billing-service``/``storage-service``/``worker-service``), a password
spray targeting ``sshd``, and correlated failures of a few users across
multiple services (``web``/``api``/``mobile``). The explicit ``service``
field feeds the template signature, so the labeled dataset exercises
service-specific clustering.

Usage:
    python scripts/generate_synthetic_logs.py
    python scripts/generate_synthetic_logs.py --output data/benchmark/labeled_events.jsonl
    python scripts/generate_synthetic_logs.py --count 2000 --seed 1337

Exit codes:
    0 = success
    3 = processing error
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = PROJECT_ROOT / "data" / "benchmark" / "labeled_events.jsonl"
DEFAULT_LABELS_OUTPUT = PROJECT_ROOT / "data" / "benchmark" / "labels.json"

EXIT_OK = 0
EXIT_PROCESSING_ERROR = 3

#: Deterministic timestamp used in the labels metadata so output is stable.
DETERMINISTIC_GENERATION_TS = "1970-01-01T00:00:00Z"

RFC5737_IPS = ("192.0.2.", "198.51.100.", "203.0.113.")


def _ts(offset_minutes: int) -> str:
    return (
        (datetime(2026, 2, 1, tzinfo=UTC) + timedelta(minutes=offset_minutes))
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _ip(rng: random.Random, idx: int) -> str:
    return f"{RFC5737_IPS[idx % 3]}{rng.randint(1, 254)}"


def _req_id(rng: random.Random) -> str:
    """Deterministic UUID derived from the seeded RNG."""
    return str(uuid.UUID(int=rng.getrandbits(128)))


def _noise_login(rng: random.Random, i: int) -> dict[str, Any]:
    return {
        "timestamp": _ts(i),
        "severity": "INFO",
        "service": "auth-service",
        "event_type": "login",
        "outcome": "success",
        "principalEmail": f"user{i % 500}@example.com",
        "callerIp": _ip(rng, i),
        "method": "password",
        "request_id": _req_id(rng),
        "reason": None,
    }


def _noise_token_refresh(rng: random.Random, i: int) -> dict[str, Any]:
    return {
        "timestamp": _ts(i),
        "severity": "INFO",
        "service": "auth-service",
        "event_type": "token_refresh",
        "outcome": "success",
        "principalEmail": f"svc-{i % 10}@example.com",
        "callerIp": _ip(rng, i + 1),
        "method": "jwt",
        "request_id": _req_id(rng),
        "reason": None,
    }


def _noise_health_check(rng: random.Random, i: int) -> dict[str, Any]:
    return {
        "timestamp": _ts(i),
        "severity": "INFO",
        "service": "health-check",
        "event_type": "health",
        "outcome": "success",
        "principalEmail": "health-probe@example.com",
        "callerIp": _ip(rng, i + 2),
        "method": "internal",
        "request_id": _req_id(rng),
        "reason": None,
    }


def _noise_expired_token(rng: random.Random, i: int) -> dict[str, Any]:
    return {
        "timestamp": _ts(i),
        "severity": "WARNING",
        "service": "auth-service",
        "event_type": "token_refresh",
        "outcome": "failure",
        "principalEmail": f"svc-{i % 10}@example.com",
        "callerIp": _ip(rng, i + 3),
        "method": "jwt",
        "request_id": _req_id(rng),
        "reason": "expired_token",
    }


def _noise_mfa_challenge(rng: random.Random, i: int) -> dict[str, Any]:
    return {
        "timestamp": _ts(i),
        "severity": "INFO",
        "service": "auth-service",
        "event_type": "mfa_challenge",
        "outcome": "success",
        "principalEmail": f"user{i % 500}@example.com",
        "callerIp": _ip(rng, i + 4),
        "method": "totp",
        "request_id": _req_id(rng),
        "reason": None,
    }


#: Services cycled by the multi-service noise/alert patterns so the dataset
#: exercises service-specific clustering (the service feeds the signature).
HEALTH_SERVICES = ("api-gateway", "backend", "cache")
TOKEN_SERVICES = ("billing-service", "storage-service", "worker-service")
CORRELATED_SERVICES = ("web", "api", "mobile")


def _noise_health_multi(rng: random.Random, i: int) -> dict[str, Any]:
    """High-volume health checks spread across multiple services."""
    return {
        "timestamp": _ts(i),
        "severity": "INFO",
        "service": HEALTH_SERVICES[i % len(HEALTH_SERVICES)],
        "event_type": "health",
        "outcome": "success",
        "principalEmail": "health-probe@example.com",
        "callerIp": _ip(rng, i + 8),
        "method": "internal",
        "request_id": _req_id(rng),
        "reason": None,
    }


def _noise_token_refresh_multi(rng: random.Random, i: int) -> dict[str, Any]:
    """Routine token refreshes from service accounts across services."""
    return {
        "timestamp": _ts(i),
        "severity": "INFO",
        "service": TOKEN_SERVICES[i % len(TOKEN_SERVICES)],
        "event_type": "token_refresh",
        "outcome": "success",
        "principalEmail": f"svc-{i % 10}@example.com",
        "callerIp": _ip(rng, i + 9),
        "method": "jwt",
        "request_id": _req_id(rng),
        "reason": None,
    }


def _alert_password_spray(rng: random.Random, i: int) -> dict[str, Any]:
    return {
        "timestamp": _ts(i),
        "severity": "ERROR",
        "service": "auth-service",
        "event_type": "login",
        "outcome": "failure",
        "principalEmail": f"spray{i % 100}@example.com",
        "callerIp": "203.0.113.99",
        "method": "password",
        "request_id": _req_id(rng),
        "reason": "invalid_password",
    }


def _alert_multi_ip(rng: random.Random, i: int) -> dict[str, Any]:
    return {
        "timestamp": _ts(i),
        "severity": "WARNING",
        "service": "auth-service",
        "event_type": "login",
        "outcome": "failure",
        "principalEmail": f"target{i % 5}@example.com",
        "callerIp": _ip(rng, i + 5),
        "method": "password",
        "request_id": _req_id(rng),
        "reason": "invalid_password",
    }


def _alert_admin_login(rng: random.Random, i: int) -> dict[str, Any]:
    return {
        "timestamp": _ts(i),
        "severity": "CRITICAL",
        "service": "admin-service",
        "event_type": "admin_login",
        "outcome": "success",
        "principalEmail": f"admin{i % 3}@example.com",
        "callerIp": "198.51.100.7",
        "method": "saml",
        "request_id": _req_id(rng),
        "reason": None,
    }


def _alert_critical_auth_error(rng: random.Random, i: int) -> dict[str, Any]:
    return {
        "timestamp": _ts(i),
        "severity": "CRITICAL",
        "service": "auth-service",
        "event_type": "system_error",
        "outcome": "failure",
        "principalEmail": None,
        "callerIp": _ip(rng, i + 6),
        "method": "internal",
        "request_id": _req_id(rng),
        "reason": "authentication_backend_unreachable",
    }


def _alert_lockout_spike(rng: random.Random, i: int) -> dict[str, Any]:
    return {
        "timestamp": _ts(i),
        "severity": "ERROR",
        "service": "auth-service",
        "event_type": "account_lockout",
        "outcome": "failure",
        "principalEmail": f"locked{i % 20}@example.com",
        "callerIp": _ip(rng, i + 7),
        "method": "password",
        "request_id": _req_id(rng),
        "reason": "account_locked",
    }


def _alert_spray_sshd(rng: random.Random, i: int) -> dict[str, Any]:
    """Password spray targeting a specific service (``sshd``)."""
    return {
        "timestamp": _ts(i),
        "severity": "WARNING",
        "service": "sshd",
        "event_type": "login",
        "outcome": "failure",
        "principalEmail": f"ssh-user{i % 100}@example.com",
        "callerIp": "192.0.2.99",
        "method": "password",
        "request_id": _req_id(rng),
        "reason": "invalid_password",
    }


def _alert_multi_service(rng: random.Random, i: int) -> dict[str, Any]:
    """Correlated failures: a few users failing across multiple services."""
    return {
        "timestamp": _ts(i),
        "severity": "WARNING",
        "service": CORRELATED_SERVICES[i % len(CORRELATED_SERVICES)],
        "event_type": "login",
        "outcome": "failure",
        "principalEmail": f"correlated{i % 3}@example.com",
        "callerIp": _ip(rng, i + 10),
        "method": "password",
        "request_id": _req_id(rng),
        "reason": "invalid_password",
    }


#: (label, weight, generator). Weights: noise 108, alert 14 (~88% noise).
#: The multi-service patterns (health/token) and service-specific alerts
#: (sshd spray, correlated multi-service failures) carry explicit ``service``
#: values so the dataset exercises service-specific clustering.
PATTERNS: list[tuple[str, int, Any]] = [
    ("noise", 40, _noise_login),
    ("noise", 15, _noise_token_refresh),
    ("noise", 15, _noise_health_check),
    ("noise", 10, _noise_health_multi),
    ("noise", 10, _noise_expired_token),
    ("noise", 8, _noise_token_refresh_multi),
    ("noise", 10, _noise_mfa_challenge),
    ("alert", 3, _alert_password_spray),
    ("alert", 2, _alert_multi_ip),
    ("alert", 2, _alert_spray_sshd),
    ("alert", 2, _alert_multi_service),
    ("alert", 1, _alert_admin_login),
    ("alert", 2, _alert_critical_auth_error),
    ("alert", 2, _alert_lockout_spike),
]


def _generate_events(count: int, seed: int) -> tuple[list[dict[str, Any]], int, int]:
    rng = random.Random(seed)
    weights = [weight for _label, weight, _gen in PATTERNS]
    events: list[dict[str, Any]] = []
    noise_count = 0
    alert_count = 0
    for i in range(count):
        label, _weight, generator = rng.choices(PATTERNS, weights=weights, k=1)[0]
        event = generator(rng, i)
        event["label"] = label
        events.append(event)
        if label == "noise":
            noise_count += 1
        else:
            alert_count += 1
    return events, noise_count, alert_count


def _text_line(event: dict[str, Any]) -> str:
    """Render one event as a plain-text log line (key=value)."""
    parts = [event["timestamp"] + "Z" if event["timestamp"].endswith("Z") else event["timestamp"]]
    parts.append(event["severity"])
    parts.append(event["service"])
    parts.append(event["event_type"])
    parts.append("outcome=" + str(event["outcome"]))
    parts.append("user=" + str(event.get("principalEmail") or "-"))
    parts.append("ip=" + str(event.get("callerIp") or "-"))
    parts.append("method=" + str(event.get("method") or "-"))
    parts.append("request_id=" + str(event.get("request_id") or "-"))
    if event.get("reason"):
        parts.append("reason=" + str(event["reason"]))
    return " ".join(parts)


def _write_events(path: Path, events: list[dict[str, Any]], output_format: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        for event in events:
            if output_format == "text":
                fh.write(_text_line(event) + "\n")
            else:
                fh.write(json.dumps(event, sort_keys=True) + "\n")
    os.replace(tmp, path)


def _write_labels(
    path: Path,
    total: int,
    noise_count: int,
    alert_count: int,
    seed: int,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    labels = {
        "total_events": total,
        "noise_events": noise_count,
        "alert_events": alert_count,
        "seed": seed,
        "generation_timestamp": DETERMINISTIC_GENERATION_TS,
    }
    path.write_text(json.dumps(labels, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Generate synthetic authentication log data (JSONL) with noise/"
            "alert labels for testing and benchmarking."
        )
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT),
        help=f"Output JSONL path (default: {DEFAULT_OUTPUT}).",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=2000,
        help="Number of events to generate (default: 2000).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=1337,
        help="Random seed for deterministic generation (default: 1337).",
    )
    parser.add_argument(
        "--format",
        default="jsonl",
        choices=["jsonl", "text"],
        help="Output format (default: jsonl).",
    )
    parser.add_argument(
        "--labels",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Include the 'label' field in each event (default: true).",
    )
    parser.add_argument(
        "--labels-output",
        default=str(DEFAULT_LABELS_OUTPUT),
        help=f"Labels metadata JSON path (default: {DEFAULT_LABELS_OUTPUT}).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Generate the synthetic dataset; returns the process exit code."""
    args = _parse_args(argv)
    try:
        if args.count <= 0:
            raise ValueError(f"--count must be positive, got {args.count}")
        events, noise_count, alert_count = _generate_events(args.count, args.seed)
        if not args.labels:
            events = [{k: v for k, v in event.items() if k != "label"} for event in events]
        output_path = Path(args.output)
        _write_events(output_path, events, args.format)
        labels_path = Path(args.labels_output)
        _write_labels(
            labels_path,
            len(events),
            noise_count,
            alert_count,
            args.seed,
        )
    except (OSError, ValueError) as exc:
        print(f"processing error: {exc}", file=sys.stderr)
        return EXIT_PROCESSING_ERROR

    print(f"wrote {output_path} (format={args.format})")
    print(f"total events: {len(events)}")
    print(f"noise events: {noise_count}")
    print(f"alert events: {alert_count}")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
