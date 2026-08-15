"""Tests for configuration loading, validation, and merging."""

import json

import pytest

from log_noise_reduction.config import (
    DEFAULT_CONFIG,
    ConfigError,
    load_config,
    merge_with_defaults,
    validate_config,
)

REQUIRED_SECTIONS = {
    "input",
    "normalization",
    "templates",
    "grouping",
    "scoring",
    "redaction",
    "output",
}


def test_default_config_has_all_sections() -> None:
    assert set(DEFAULT_CONFIG) == REQUIRED_SECTIONS


def test_load_config_valid_json(tmp_path) -> None:
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"input": {"path": "app.log"}}), encoding="utf-8")
    config = load_config(path)
    assert config == {"input": {"path": "app.log"}}


def test_load_config_missing_file(tmp_path) -> None:
    path = tmp_path / "missing.json"
    with pytest.raises(ConfigError):
        load_config(path)


def test_load_config_invalid_json(tmp_path) -> None:
    path = tmp_path / "bad.json"
    path.write_text("{ this is not json", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(path)


def test_load_config_non_object(tmp_path) -> None:
    path = tmp_path / "list.json"
    path.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(path)


def test_validate_config_fills_missing_keys() -> None:
    validated = validate_config({"scoring": {"threshold": 0.5}})
    assert set(validated) == REQUIRED_SECTIONS
    assert validated["scoring"] == {"threshold": 0.5}
    assert validated["input"] == {}


def test_validate_config_rejects_bad_section_type() -> None:
    with pytest.raises(ConfigError):
        validate_config({"input": "not-a-dict"})


def test_merge_with_defaults_empty() -> None:
    # ``normalization`` (category classification), ``templates``, ``grouping``,
    # ``scoring``, and ``output`` ship non-empty defaults; every other section
    # defaults to an empty object.
    merged = merge_with_defaults({})
    assert set(merged) == REQUIRED_SECTIONS
    for section in REQUIRED_SECTIONS - {
        "normalization",
        "templates",
        "grouping",
        "scoring",
        "output",
    }:
        assert merged[section] == {}
    assert merged["normalization"] == DEFAULT_CONFIG["normalization"]
    assert merged["templates"] == DEFAULT_CONFIG["templates"]
    assert merged["grouping"] == DEFAULT_CONFIG["grouping"]
    assert merged["scoring"] == DEFAULT_CONFIG["scoring"]
    assert merged["output"] == DEFAULT_CONFIG["output"]


def test_merge_with_defaults_keeps_user_values() -> None:
    user = {"input": {"paths": ["a.log"]}, "scoring": {"custom": 0.9}}
    merged = merge_with_defaults(user)
    assert merged["input"] == {"paths": ["a.log"]}
    # User keys are preserved on top of the scoring defaults.
    assert merged["scoring"]["custom"] == 0.9
    assert (
        merged["scoring"]["suppress_threshold"] == DEFAULT_CONFIG["scoring"]["suppress_threshold"]
    )
    assert merged["templates"] == DEFAULT_CONFIG["templates"]


def test_merge_with_defaults_preserves_unknown_keys() -> None:
    merged = merge_with_defaults({"custom": {"x": 1}})
    assert merged["custom"] == {"x": 1}


def test_merge_with_defaults_does_not_mutate_input() -> None:
    user = {"input": {"paths": ["a.log"]}}
    merged = merge_with_defaults(user)
    merged["input"]["paths"].append("b.log")
    assert user["input"] == {"paths": ["a.log"]}


def test_default_config_has_category_classification_defaults() -> None:
    cc = DEFAULT_CONFIG["normalization"]["category_classification"]
    assert cc["enabled"] is True
    assert cc["fallback_category"] == "unknown"
    assert isinstance(cc["priority"], list) and cc["priority"]
    assert isinstance(cc["keywords"], dict)
    assert "auth.failure" in cc["keywords"]
    assert "message" in cc["keyword_sources"]


def test_load_config_valid_category_classification(tmp_path) -> None:
    path = tmp_path / "config.json"
    path.write_text(
        json.dumps(
            {
                "normalization": {
                    "category_classification": {
                        "enabled": False,
                        "fallback_category": "review",
                        "priority": ["auth.failure"],
                        "keywords": {"auth.failure": ["denied"]},
                        "keyword_sources": ["message"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    config = load_config(path)
    validated = validate_config(config)
    cc = validated["normalization"]["category_classification"]
    assert cc["enabled"] is False
    assert cc["fallback_category"] == "review"
    assert cc["priority"] == ["auth.failure"]


def test_missing_category_classification_validation_ok() -> None:
    validated = validate_config({"normalization": {}})
    assert validated["normalization"] == {}


@pytest.mark.parametrize(
    "section",
    [
        "not-a-dict",
        {"enabled": "yes"},
        {"fallback_category": 5},
        {"priority": "auth.failure"},
        {"priority": ["auth.failure", 7]},
        {"keywords": []},
        {"keywords": {"auth.failure": "denied"}},
        {"keywords": {"auth.failure": ["denied", 3]}},
        {"keyword_sources": "message"},
        {"keyword_sources": ["message", 5]},
    ],
)
def test_validate_config_rejects_invalid_category_classification(section) -> None:
    with pytest.raises(ConfigError):
        validate_config({"normalization": {"category_classification": section}})


def test_default_config_contains_templates_mode() -> None:
    assert DEFAULT_CONFIG["templates"]["mode"] == "hybrid"
    assert DEFAULT_CONFIG["templates"]["similarity_threshold"] == 0.95


@pytest.mark.parametrize("mode", ["strict", "adaptive", "hybrid"])
def test_validate_config_accepts_template_modes(mode) -> None:
    validated = validate_config({"templates": {"mode": mode}})
    assert validated["templates"]["mode"] == mode


def test_validate_config_normalizes_template_mode() -> None:
    validated = validate_config({"templates": {"mode": "  Hybrid \n"}})
    assert validated["templates"]["mode"] == "hybrid"


def test_validate_config_defaults_missing_template_mode() -> None:
    validated = validate_config({"templates": {}})
    assert validated["templates"]["mode"] == "hybrid"
    assert validated["templates"]["similarity_threshold"] == 0.95


@pytest.mark.parametrize("mode", ["bogus", "hybridx", "strict-extra", ""])
def test_validate_config_rejects_invalid_template_mode(mode) -> None:
    with pytest.raises(ConfigError):
        validate_config({"templates": {"mode": mode}})


def test_validate_config_rejects_non_string_template_mode() -> None:
    with pytest.raises(ConfigError):
        validate_config({"templates": {"mode": 5}})


def test_validate_config_accepts_similarity_threshold() -> None:
    validated = validate_config({"templates": {"similarity_threshold": 0.95}})
    assert validated["templates"]["similarity_threshold"] == 0.95


def test_validate_config_accepts_threshold_boundaries() -> None:
    low = validate_config({"templates": {"similarity_threshold": 0.0}})
    high = validate_config({"templates": {"similarity_threshold": 1.0}})
    assert low["templates"]["similarity_threshold"] == 0.0
    assert high["templates"]["similarity_threshold"] == 1.0


@pytest.mark.parametrize("threshold", [-0.1, 1.5, float("nan"), float("inf")])
def test_validate_config_rejects_out_of_range_threshold(threshold) -> None:
    with pytest.raises(ConfigError):
        validate_config({"templates": {"similarity_threshold": threshold}})


@pytest.mark.parametrize("threshold", ["high", True, None, [0.5]])
def test_validate_config_rejects_non_numeric_threshold(threshold) -> None:
    with pytest.raises(ConfigError):
        validate_config({"templates": {"similarity_threshold": threshold}})


def test_default_config_has_grouping_defaults() -> None:
    grouping = DEFAULT_CONFIG["grouping"]
    assert grouping["keys"] == ["signature", "category", "severity", "service"]
    assert grouping["include_outcome"] is True
    assert grouping["max_samples_per_cluster"] == 3
    assert grouping["max_field_summary_values"] == 5


def test_validate_config_accepts_valid_grouping() -> None:
    grouping = {
        "keys": ["signature"],
        "include_outcome": False,
        "max_samples_per_cluster": 5,
        "max_field_summary_values": 3,
    }
    validated = validate_config({"grouping": grouping})
    assert validated["grouping"] == grouping


def test_validate_config_accepts_partial_grouping() -> None:
    validated = validate_config({"grouping": {"include_outcome": False}})
    assert validated["grouping"]["include_outcome"] is False


@pytest.mark.parametrize(
    "section",
    [
        "not-a-dict",
        {"keys": "signature"},
        {"keys": ["signature", 3]},
        {"include_outcome": "yes"},
        {"max_samples_per_cluster": 0},
        {"max_samples_per_cluster": -1},
        {"max_samples_per_cluster": True},
        {"max_samples_per_cluster": "3"},
        {"max_field_summary_values": 0},
        {"max_field_summary_values": 1.5},
    ],
)
def test_validate_config_rejects_invalid_grouping(section) -> None:
    with pytest.raises(ConfigError):
        validate_config({"grouping": section})


def test_default_config_has_scoring_defaults() -> None:
    scoring = DEFAULT_CONFIG["scoring"]
    assert scoring["suppress_threshold"] == 0.8
    assert scoring["review_threshold"] == 0.4
    assert scoring["alert_threshold"] == 0.2
    assert scoring["high_count_threshold"] == 10
    assert scoring["distinct_user_threshold"] == 5
    assert scoring["distinct_ip_threshold"] == 3


def test_validate_config_accepts_valid_scoring() -> None:
    scoring = {
        "suppress_threshold": 0.9,
        "review_threshold": 0.5,
        "alert_threshold": 0.1,
        "high_count_threshold": 20,
        "distinct_user_threshold": 3,
        "distinct_ip_threshold": 2,
    }
    validated = validate_config({"scoring": scoring})
    assert validated["scoring"] == scoring


@pytest.mark.parametrize(
    "section",
    [
        "not-a-dict",
        {"suppress_threshold": "high"},
        {"suppress_threshold": True},
        {"suppress_threshold": -0.1},
        {"suppress_threshold": 1.5},
        {"review_threshold": "x"},
        {"review_threshold": 2.0},
        {"alert_threshold": "x"},
        {"alert_threshold": -1.0},
        {"high_count_threshold": 0},
        {"high_count_threshold": -5},
        {"high_count_threshold": True},
        {"high_count_threshold": 2.5},
        {"distinct_user_threshold": 0},
        {"distinct_ip_threshold": "3"},
    ],
)
def test_validate_config_rejects_invalid_scoring(section) -> None:
    with pytest.raises(ConfigError):
        validate_config({"scoring": section})


def test_default_config_has_output_defaults() -> None:
    output = DEFAULT_CONFIG["output"]
    assert output["indent"] == 2
    assert output["sort_keys"] is True
    assert output["include_samples"] is True
    assert output["max_samples_per_cluster"] == 3


def test_validate_config_accepts_valid_output() -> None:
    output = {
        "indent": 4,
        "sort_keys": False,
        "include_samples": False,
        "max_samples_per_cluster": 5,
    }
    validated = validate_config({"output": output})
    assert validated["output"] == output


@pytest.mark.parametrize(
    "section",
    [
        "not-a-dict",
        {"indent": 0},
        {"indent": -2},
        {"indent": True},
        {"indent": "2"},
        {"sort_keys": "yes"},
        {"sort_keys": 1},
        {"include_samples": "yes"},
        {"include_samples": 0},
        {"max_samples_per_cluster": 0},
        {"max_samples_per_cluster": 2.5},
    ],
)
def test_validate_config_rejects_invalid_output(section) -> None:
    with pytest.raises(ConfigError):
        validate_config({"output": section})
