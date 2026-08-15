"""Noise scoring and alert preservation.

Assigns each :class:`EventCluster` an explainable ``noise_score`` (0.0 = high
signal, 1.0 = pure noise), a ``recommended_action`` (suppress / review /
alert), ``reasons``, and ``tags``. Alert indicators always beat noise
indicators, and critical-severity clusters are never suppressed.
"""

from __future__ import annotations

from typing import Any

from .models import EventCluster

#: Scoring configuration defaults, mirrored by config.py / config/default.json.
DEFAULT_SCORING_CONFIG: dict[str, Any] = {
    "suppress_threshold": 0.8,
    "review_threshold": 0.4,
    "alert_threshold": 0.2,
    "high_count_threshold": 10,
    "distinct_user_threshold": 5,
    "distinct_ip_threshold": 3,
}

#: Indicator scores per the Step 6 spec.
NOISE_SCORES = {
    "known_health_check": 1.0,
    "service_account_token_refresh": 0.95,
    "routine_successful_login": 0.9,
}
ALERT_SCORES = {
    "multiple_users_failed_from_same_ip": 0.0,
    "same_user_multiple_ips": 0.1,
    "rare_critical_template": 0.0,
    "rare_admin_login": 0.2,
}


def _scoring_config(config: dict[str, Any]) -> dict[str, Any]:
    section = config.get("scoring")
    if not isinstance(section, dict):
        section = {}
    result = dict(DEFAULT_SCORING_CONFIG)
    for key in DEFAULT_SCORING_CONFIG:
        if key in section:
            result[key] = section[key]
    return result


def score_clusters(
    clusters: list[EventCluster],
    config: dict[str, Any],
) -> list[EventCluster]:
    """Score every cluster in place and return the same list.

    Noise indicators raise ``noise_score``; alert indicators force low scores
    and specific actions. Alert wins over review wins over suppress. Critical
    severity can never be suppressed.
    """
    settings = _scoring_config(config)
    suppress_threshold = float(settings["suppress_threshold"])
    review_threshold = float(settings["review_threshold"])
    high_count = int(settings["high_count_threshold"])
    distinct_users = int(settings["distinct_user_threshold"])
    distinct_ips = int(settings["distinct_ip_threshold"])

    for cluster in clusters:
        _score_cluster(
            cluster,
            suppress_threshold,
            review_threshold,
            high_count,
            distinct_users,
            distinct_ips,
        )
    return clusters


def _score_cluster(
    cluster: EventCluster,
    suppress_threshold: float,
    review_threshold: float,
    high_count: int,
    distinct_users: int,
    distinct_ips: int,
) -> None:
    reasons: list[str] = []
    action: str | None = None

    def _fire(reason: str, forced_action: str | None = None) -> None:
        reasons.append(reason)
        nonlocal action
        if forced_action is not None and (
            action is None or _action_rank(forced_action) > _action_rank(action)
        ):
            action = forced_action

    # --- Alert indicators (checked first so they always win) ---
    if cluster.category == "auth.failure" and cluster.distinct_principals >= distinct_users:
        _fire("multiple_users_failed_from_same_ip", "alert")
    if cluster.category == "auth.failure" and cluster.distinct_ips >= distinct_ips:
        _fire("same_user_multiple_ips", "review")
    if cluster.severity == "critical" and cluster.count < high_count:
        _fire("rare_critical_template", "alert")
    if cluster.category == "auth.admin" and cluster.count < high_count:
        _fire("rare_admin_login", "review")

    # --- Noise indicators ---
    if cluster.category == "system.health" and cluster.count >= high_count:
        _fire("known_health_check")
    if cluster.category == "auth.token" and cluster.count >= high_count:
        _fire("service_account_token_refresh")
    if cluster.category == "auth.success" and cluster.count >= high_count:
        _fire("routine_successful_login")

    if not reasons:
        reasons.append("unclassified")

    # Noise indicators raise the score toward 1.0; alert indicators push it
    # toward 0.0 and always win (min of alert scores beats any noise score).
    # Unclassified clusters (no indicator fired) stay at a neutral 0.5 ->
    # review, never suppress.
    noise_scores = [NOISE_SCORES[r] for r in reasons if r in NOISE_SCORES]
    alert_scores = [ALERT_SCORES[r] for r in reasons if r in ALERT_SCORES]
    if alert_scores:
        score = min(alert_scores)
    elif noise_scores:
        score = max(noise_scores)
    else:
        score = 0.5

    # Action: forced action wins, else threshold-based.
    if action is None:
        if score >= suppress_threshold:
            action = "suppress"
        elif score >= review_threshold:
            action = "review"
        else:
            action = "alert"

    # Critical safety rule: never suppress a critical-severity cluster.
    if cluster.severity == "critical" and action == "suppress":
        action = "review"
        score = min(score, suppress_threshold - 0.01)

    cluster.noise_score = max(0.0, min(1.0, score))
    cluster.recommended_action = action
    cluster.reasons = reasons
    cluster.tags = _tags_for(action)


def _action_rank(action: str) -> int:
    return {"suppress": 0, "review": 1, "alert": 2}[action]


def _tags_for(action: str) -> list[str]:
    if action == "suppress":
        return ["benign", "routine"]
    if action == "alert":
        return ["suspicious", "attack_pattern"]
    return ["suspicious"]
