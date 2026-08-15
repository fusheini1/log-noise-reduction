"""Tests for the synthetic log generator (``scripts/generate_synthetic_logs.py``)."""

import importlib.util
import json
import re
from pathlib import Path
from typing import Any, cast

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = PROJECT_ROOT / "scripts" / "generate_synthetic_logs.py"

_spec = importlib.util.spec_from_file_location("generate_synthetic_logs", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)

REQUIRED_FIELDS = {
    "timestamp",
    "severity",
    "service",
    "event_type",
    "outcome",
    "principalEmail",
    "callerIp",
    "method",
    "request_id",
}

RFC5737_RE = re.compile(r"^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$")


def _generate(
    tmp_path: Path,
    count: int = 100,
    seed: int = 1337,
    labels: bool = True,
) -> tuple[Path, Path]:
    events_path = tmp_path / "events.jsonl"
    labels_path = tmp_path / "labels.json"
    argv = [
        "--output",
        str(events_path),
        "--count",
        str(count),
        "--seed",
        str(seed),
        "--labels-output",
        str(labels_path),
    ]
    if not labels:
        argv.append("--no-labels")
    code = gen.main(argv)
    assert code == gen.EXIT_OK
    return events_path, labels_path


def _load_events(path: Path) -> list[dict[str, Any]]:
    return [
        cast(dict[str, Any], json.loads(line))
        for line in path.read_text(encoding="utf-8").strip().splitlines()
    ]


def test_runs_successfully_with_default_settings(tmp_path: Path) -> None:
    code = gen.main(["--output", str(tmp_path / "e.jsonl")])
    assert code == gen.EXIT_OK
    assert (tmp_path / "e.jsonl").is_file()


def test_output_file_is_valid_jsonl(tmp_path: Path) -> None:
    events_path, _ = _generate(tmp_path)
    lines = events_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) > 0
    for line in lines:
        json.loads(line)


def test_each_line_is_valid_json(tmp_path: Path) -> None:
    events_path, _ = _generate(tmp_path)
    for event in _load_events(events_path):
        assert isinstance(event, dict)


def test_events_have_required_fields(tmp_path: Path) -> None:
    events_path, _ = _generate(tmp_path)
    for event in _load_events(events_path):
        assert REQUIRED_FIELDS.issubset(event)


def test_deterministic_output_for_same_seed(tmp_path: Path) -> None:
    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    dir_a.mkdir()
    dir_b.mkdir()
    path_a, _ = _generate(dir_a, count=50, seed=42)
    path_b, _ = _generate(dir_b, count=50, seed=42)
    assert path_a.read_text(encoding="utf-8") == path_b.read_text(encoding="utf-8")


def test_different_seeds_produce_different_output(tmp_path: Path) -> None:
    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    dir_a.mkdir()
    dir_b.mkdir()
    path_a, _ = _generate(dir_a, count=50, seed=1)
    path_b, _ = _generate(dir_b, count=50, seed=2)
    assert path_a.read_text(encoding="utf-8") != path_b.read_text(encoding="utf-8")


def test_count_parameter_is_respected(tmp_path: Path) -> None:
    events_path, _ = _generate(tmp_path, count=37, seed=3)
    assert len(_load_events(events_path)) == 37


def test_labels_present_when_enabled(tmp_path: Path) -> None:
    events_path, _ = _generate(tmp_path, count=100, labels=True)
    assert all("label" in event for event in _load_events(events_path))


def test_labels_absent_when_disabled(tmp_path: Path) -> None:
    events_path, _ = _generate(tmp_path, count=100, labels=False)
    assert all("label" not in event for event in _load_events(events_path))


def test_noise_and_alert_labels_both_present(tmp_path: Path) -> None:
    events_path, _ = _generate(tmp_path, count=2000, seed=1337)
    labels = {event["label"] for event in _load_events(events_path)}
    assert "noise" in labels
    assert "alert" in labels


def test_labels_metadata_file_created_and_valid(tmp_path: Path) -> None:
    events_path, labels_path = _generate(tmp_path, count=150, seed=7)
    labels = cast(dict[str, Any], json.loads(labels_path.read_text(encoding="utf-8")))
    assert labels["total_events"] == 150
    assert labels["noise_events"] + labels["alert_events"] == 150
    assert labels["seed"] == 7
    assert "generation_timestamp" in labels
    events = _load_events(events_path)
    noise = sum(1 for e in events if e["label"] == "noise")
    assert labels["noise_events"] == noise


def test_ips_use_rfc5737_ranges(tmp_path: Path) -> None:
    events_path, _ = _generate(tmp_path, count=500, seed=11)
    for event in _load_events(events_path):
        assert RFC5737_RE.match(event["callerIp"])


def test_emails_use_example_domain(tmp_path: Path) -> None:
    events_path, _ = _generate(tmp_path, count=500, seed=12)
    for event in _load_events(events_path):
        if event.get("principalEmail"):
            assert event["principalEmail"].endswith("@example.com")


def test_labels_metadata_exactly_matches_dataset(tmp_path: Path) -> None:
    """Strict consistency: labels.json must exactly match the JSONL content."""
    count = 321
    seed = 42
    events_path, labels_path = _generate(tmp_path, count=count, seed=seed)
    labels = cast(dict[str, Any], json.loads(labels_path.read_text(encoding="utf-8")))
    events = _load_events(events_path)

    actual_noise = sum(1 for e in events if e["label"] == "noise")
    actual_alert = sum(1 for e in events if e["label"] == "alert")

    assert labels["total_events"] == count == len(events)
    assert labels["noise_events"] == actual_noise
    assert labels["alert_events"] == actual_alert
    assert actual_noise + actual_alert == count
    assert labels["seed"] == seed


#: Services introduced by the Step 9.8 service-specific patterns.
SERVICE_NOISE_SERVICES = {
    "api-gateway",
    "backend",
    "cache",
    "billing-service",
    "storage-service",
    "worker-service",
}
SERVICE_ALERT_SERVICES = {"sshd", "web", "api", "mobile"}


def test_new_service_patterns_are_present(tmp_path: Path) -> None:
    events_path, _ = _generate(tmp_path, count=1000, seed=1337)
    services = {e["service"] for e in _load_events(events_path)}
    for expected in SERVICE_NOISE_SERVICES | SERVICE_ALERT_SERVICES:
        assert expected in services


def test_service_specific_noise_patterns_labeled_noise(tmp_path: Path) -> None:
    events_path, _ = _generate(tmp_path, count=2000, seed=1337)
    events = _load_events(events_path)
    tagged = [e for e in events if e["service"] in SERVICE_NOISE_SERVICES]
    assert tagged
    assert all(e["label"] == "noise" for e in tagged)


def test_service_specific_alert_patterns_labeled_alert(tmp_path: Path) -> None:
    events_path, _ = _generate(tmp_path, count=2000, seed=1337)
    events = _load_events(events_path)
    tagged = [e for e in events if e["service"] in SERVICE_ALERT_SERVICES]
    assert tagged
    assert all(e["label"] == "alert" for e in tagged)


def test_labels_metadata_matches_service_level_counts(tmp_path: Path) -> None:
    events_path, labels_path = _generate(tmp_path, count=1000, seed=1337)
    labels = cast(dict[str, Any], json.loads(labels_path.read_text(encoding="utf-8")))
    events = _load_events(events_path)
    actual_noise = sum(1 for e in events if e["label"] == "noise")
    actual_alert = sum(1 for e in events if e["label"] == "alert")
    assert labels["total_events"] == len(events)
    assert labels["noise_events"] == actual_noise
    assert labels["alert_events"] == actual_alert
    assert labels["noise_events"] + labels["alert_events"] == len(events)


def test_at_least_two_distinct_service_values(tmp_path: Path) -> None:
    events_path, _ = _generate(tmp_path, count=100, seed=1)
    services = {e["service"] for e in _load_events(events_path)}
    assert len(services) >= 2
