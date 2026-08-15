"""Tests for ``config/schema.json``.

The schema is for editor/IDE validation only; the authoritative runtime
validator remains ``log_noise_reduction/config.py``. These tests keep the
schema and the runtime validation from drifting.
"""

import json
from pathlib import Path
from typing import Any, cast

from log_noise_reduction.config import ALLOWED_TEMPLATE_MODES

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = PROJECT_ROOT / "config" / "schema.json"
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "default.json"

DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

PERMISSIVE_SECTIONS = ("input", "redaction")


def _schema() -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))


def test_schema_file_exists() -> None:
    assert SCHEMA_PATH.is_file()


def test_schema_is_valid_json() -> None:
    data = _schema()
    assert isinstance(data, dict)


def test_schema_declares_draft_2020_12() -> None:
    assert _schema()["$schema"] == DRAFT_2020_12


def test_schema_includes_templates_mode_enum() -> None:
    mode = _schema()["properties"]["templates"]["properties"]["mode"]
    assert mode["type"] == "string"
    assert set(mode["enum"]) == {"strict", "adaptive", "hybrid"}


def test_schema_modes_match_runtime_modes() -> None:
    mode = _schema()["properties"]["templates"]["properties"]["mode"]
    assert set(mode["enum"]) == set(ALLOWED_TEMPLATE_MODES)


def test_schema_includes_similarity_threshold() -> None:
    threshold = _schema()["properties"]["templates"]["properties"]["similarity_threshold"]
    assert threshold["type"] == "number"
    assert threshold["minimum"] == 0.0
    assert threshold["maximum"] == 1.0


def test_schema_includes_category_classification() -> None:
    cc = _schema()["properties"]["normalization"]["properties"]["category_classification"]
    assert cc["type"] == "object"


def test_schema_category_classification_keys() -> None:
    props = _schema()["properties"]["normalization"]["properties"]["category_classification"][
        "properties"
    ]
    for key in ("enabled", "fallback_category", "priority", "keywords", "keyword_sources"):
        assert key in props
    assert props["enabled"]["type"] == "boolean"
    assert props["fallback_category"]["type"] == "string"
    assert props["priority"]["items"]["type"] == "string"
    assert props["keyword_sources"]["items"]["type"] == "string"
    assert props["keywords"]["additionalProperties"]["items"]["type"] == "string"


def test_schema_allows_additional_top_level_sections() -> None:
    assert _schema().get("additionalProperties", True) is True


def test_default_config_mode_allowed_by_schema() -> None:
    default = json.loads(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
    enum = _schema()["properties"]["templates"]["properties"]["mode"]["enum"]
    assert default["templates"]["mode"] in enum


def test_default_config_threshold_within_schema_bounds() -> None:
    default = json.loads(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
    threshold = default["templates"]["similarity_threshold"]
    assert 0.0 <= threshold <= 1.0


def test_schema_includes_future_sections() -> None:
    props = _schema()["properties"]
    for section in PERMISSIVE_SECTIONS:
        assert section in props


def test_future_sections_are_objects() -> None:
    props = _schema()["properties"]
    for section in PERMISSIVE_SECTIONS:
        assert props[section]["type"] == "object"


def test_future_sections_allow_additional_properties() -> None:
    props = _schema()["properties"]
    for section in PERMISSIVE_SECTIONS:
        assert props[section].get("additionalProperties", True) is True


def test_schema_validates_grouping_section() -> None:
    grouping = _schema()["properties"]["grouping"]
    props = grouping["properties"]
    assert grouping["type"] == "object"
    assert props["keys"]["type"] == "array"
    assert props["keys"]["items"]["type"] == "string"
    assert props["include_outcome"]["type"] == "boolean"
    assert props["max_samples_per_cluster"]["type"] == "integer"
    assert props["max_samples_per_cluster"]["minimum"] == 1
    assert props["max_field_summary_values"]["type"] == "integer"
    assert props["max_field_summary_values"]["minimum"] == 1


def test_default_config_grouping_satisfies_schema() -> None:
    default = json.loads(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
    grouping = default["grouping"]
    assert isinstance(grouping["keys"], list) and all(isinstance(k, str) for k in grouping["keys"])
    assert isinstance(grouping["include_outcome"], bool)
    assert grouping["max_samples_per_cluster"] >= 1
    assert grouping["max_field_summary_values"] >= 1


def test_schema_validates_scoring_section() -> None:
    scoring = _schema()["properties"]["scoring"]
    props = scoring["properties"]
    assert scoring["type"] == "object"
    for key in ("suppress_threshold", "review_threshold", "alert_threshold"):
        assert props[key]["type"] == "number"
        assert props[key]["minimum"] == 0.0
        assert props[key]["maximum"] == 1.0
    for key in ("high_count_threshold", "distinct_user_threshold", "distinct_ip_threshold"):
        assert props[key]["type"] == "integer"
        assert props[key]["minimum"] == 1


def test_default_config_scoring_satisfies_schema() -> None:
    default = json.loads(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
    scoring = default["scoring"]
    assert 0.0 <= scoring["suppress_threshold"] <= 1.0
    assert 0.0 <= scoring["review_threshold"] <= 1.0
    assert 0.0 <= scoring["alert_threshold"] <= 1.0
    for key in ("high_count_threshold", "distinct_user_threshold", "distinct_ip_threshold"):
        assert scoring[key] >= 1


def test_schema_validates_output_section() -> None:
    output = _schema()["properties"]["output"]
    props = output["properties"]
    assert output["type"] == "object"
    assert props["indent"]["type"] == "integer"
    assert props["indent"]["minimum"] == 1
    assert props["sort_keys"]["type"] == "boolean"
    assert props["include_samples"]["type"] == "boolean"
    assert props["max_samples_per_cluster"]["type"] == "integer"
    assert props["max_samples_per_cluster"]["minimum"] == 1


def test_default_config_output_satisfies_schema() -> None:
    default = json.loads(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
    output = default["output"]
    assert output["indent"] >= 1
    assert isinstance(output["sort_keys"], bool)
    assert isinstance(output["include_samples"], bool)
    assert output["max_samples_per_cluster"] >= 1


def test_templates_schema_still_valid() -> None:
    templates = _schema()["properties"]["templates"]
    assert templates["type"] == "object"
    assert templates["properties"]["mode"]["type"] == "string"
    assert set(templates["properties"]["mode"]["enum"]) == set(ALLOWED_TEMPLATE_MODES)
    assert templates["properties"]["similarity_threshold"]["type"] == "number"


def test_category_classification_schema_still_valid() -> None:
    cc = _schema()["properties"]["normalization"]["properties"]["category_classification"]
    assert cc["type"] == "object"
    assert cc["properties"]["enabled"]["type"] == "boolean"
    assert cc["properties"]["fallback_category"]["type"] == "string"
    assert cc["properties"]["priority"]["type"] == "array"
    assert cc["properties"]["keywords"]["type"] == "object"
    assert cc["properties"]["keyword_sources"]["type"] == "array"


def test_default_config_satisfies_schema_structurally() -> None:
    default = json.loads(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
    schema = _schema()
    # Lightweight structural check (no external jsonschema dependency): every
    # top-level key in default.json must be declared or allowed, and the
    # validated sections must keep their declared shapes.
    for key in default:
        assert key in schema["properties"] or schema.get("additionalProperties", True)
    templates = schema["properties"]["templates"]["properties"]
    assert default["templates"]["mode"] in templates["mode"]["enum"]
    assert templates["similarity_threshold"]["minimum"] <= (
        default["templates"]["similarity_threshold"] <= templates["similarity_threshold"]["maximum"]
    )
