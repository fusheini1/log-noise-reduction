"""Tests for ``log_noise_reduction.scorer.score_clusters``."""

from typing import Any

from log_noise_reduction.models import EventCluster
from log_noise_reduction.scorer import score_clusters

BASE_CONFIG: dict[str, Any] = {"scoring": {}}


def make_cluster(
    *,
    category: str = "auth.success",
    severity: str = "info",
    count: int = 5,
    distinct_principals: int = 1,
    distinct_ips: int = 1,
    template: str = "t",
    signature: str = "sig",
) -> EventCluster:
    return EventCluster(
        cluster_id=signature,
        signature=signature,
        template=template,
        category=category,
        severity=severity,
        count=count,
        distinct_principals=distinct_principals,
        distinct_ips=distinct_ips,
    )


def _score(cluster: EventCluster, config: dict[str, Any] = BASE_CONFIG) -> EventCluster:
    return score_clusters([cluster], config)[0]


def test_health_check_high_count_suppressed() -> None:
    cluster = _score(make_cluster(category="system.health", count=50))
    assert cluster.recommended_action == "suppress"
    assert "known_health_check" in cluster.reasons
    assert cluster.noise_score == 1.0


def test_service_account_token_refresh_suppressed() -> None:
    cluster = _score(make_cluster(category="auth.token", count=20))
    assert cluster.recommended_action == "suppress"
    assert "service_account_token_refresh" in cluster.reasons
    assert cluster.noise_score == 0.95


def test_routine_successful_login_suppressed_when_high_frequency() -> None:
    cluster = _score(make_cluster(category="auth.success", count=30))
    assert cluster.recommended_action == "suppress"
    assert "routine_successful_login" in cluster.reasons
    assert cluster.noise_score == 0.9


def test_password_spray_is_alert() -> None:
    cluster = _score(
        make_cluster(
            category="auth.failure",
            count=20,
            distinct_principals=6,
            distinct_ips=1,
        )
    )
    assert cluster.recommended_action == "alert"
    assert "multiple_users_failed_from_same_ip" in cluster.reasons
    assert cluster.noise_score == 0.0


def test_multi_ip_failure_is_review_or_alert() -> None:
    cluster = _score(
        make_cluster(
            category="auth.failure",
            count=6,
            distinct_principals=1,
            distinct_ips=4,
        )
    )
    assert cluster.recommended_action in ("review", "alert")
    assert "same_user_multiple_ips" in cluster.reasons


def test_rare_admin_login_is_review() -> None:
    cluster = _score(make_cluster(category="auth.admin", count=2))
    assert cluster.recommended_action == "review"
    assert "rare_admin_login" in cluster.reasons
    assert cluster.noise_score == 0.2


def test_rare_critical_template_never_suppressed() -> None:
    cluster = _score(make_cluster(category="system.error", severity="critical", count=1))
    assert cluster.recommended_action in ("review", "alert")
    assert "rare_critical_template" in cluster.reasons


def test_critical_safety_rule_overrides_high_noise_score() -> None:
    # A critical cluster that would otherwise be suppressed (high count) must
    # not be suppressed.
    cluster = _score(make_cluster(category="system.health", severity="critical", count=50))
    assert cluster.recommended_action in ("review", "alert")
    assert cluster.recommended_action != "suppress"


def test_noise_score_always_between_zero_and_one() -> None:
    clusters = [
        make_cluster(category="system.health", count=100),
        make_cluster(category="auth.failure", distinct_principals=10),
        make_cluster(category="auth.success", count=1),
        make_cluster(category="auth.admin", count=1),
    ]
    for cluster in score_clusters(clusters, BASE_CONFIG):
        assert 0.0 <= cluster.noise_score <= 1.0


def test_reasons_list_never_empty() -> None:
    cluster = _score(make_cluster(category="system.error", count=1))
    assert len(cluster.reasons) >= 1


def test_alert_wins_over_suppress() -> None:
    # auth.failure with many principals AND high count would be a routine
    # noise candidate; the spray indicator must win.
    cluster = _score(
        make_cluster(
            category="auth.failure",
            count=50,
            distinct_principals=10,
            distinct_ips=1,
        )
    )
    assert cluster.recommended_action == "alert"
    assert "multiple_users_failed_from_same_ip" in cluster.reasons


def test_tags_populated_correctly() -> None:
    suppressed = _score(make_cluster(category="system.health", count=50))
    assert suppressed.recommended_action == "suppress"
    assert "benign" in suppressed.tags and "routine" in suppressed.tags

    alerted = _score(make_cluster(category="auth.failure", distinct_principals=8))
    assert alerted.recommended_action == "alert"
    assert "suspicious" in alerted.tags and "attack_pattern" in alerted.tags

    reviewed = _score(make_cluster(category="auth.admin", count=1))
    assert reviewed.recommended_action == "review"
    assert "suspicious" in reviewed.tags


def test_low_frequency_success_login_is_not_suppressed() -> None:
    cluster = _score(make_cluster(category="auth.success", count=1))
    assert cluster.recommended_action != "suppress"
