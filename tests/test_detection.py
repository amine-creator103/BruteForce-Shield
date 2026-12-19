from datetime import UTC, datetime, timedelta

import pytest

from shield.detection import detect
from shield.models import Config, Event

START = datetime(2025, 3, 10, tzinfo=UTC)
RULES = Config(window_seconds=10, brute_force=3, password_spray=3, distributed=3)


def event(second, source=1, username="ops", success=False, host="edge"):
    timestamp = START + timedelta(seconds=second)
    return Event(timestamp, host, f"192.0.2.{source}", username, success, "password")


def test_inclusive_window_rearms_after_expiry():
    events = [event(t) for t in (0, 1, 10, 10, 11, 21, 22, 23, 24)]
    findings = detect(events, RULES)
    assert [(f.event, f.kind, f.count, f.score) for f in findings] == [
        (event(10), "brute_force", 3, 75),
        (event(23), "brute_force", 3, 75),
    ]


@pytest.mark.parametrize(
    "field,values,kind,score",
    [
        ("source", (1, 2, 3, 4), "distributed", 85),
        ("username", ("a", "b", "c", "d"), "password_spray", 80),
    ],
)
def test_distinct_counts_preserve_retries_and_suppress_duplicate_alerts(field, values, kind, score):
    # At t=11 the first failure has expired, but its retry remains active.
    events = [
        event(t, **{field: values[i]})
        for t, i in [(0, 0), (5, 0), (7, 1), (11, 2), (12, 2), (13, 3), (23, 0)]
    ]
    findings = detect(events, RULES)
    assert [(f.event, f.kind, f.count, f.score) for f in findings] == [
        (event(11, **{field: values[2]}), kind, 3, score),
    ]


def test_hosts_and_unrelated_successes_are_isolated():
    events = [
        event(0),
        event(1),
        event(2, host="other"),
        event(3, host="third", success=True),
        event(4, source=2, success=True),
        event(5, username="admin", success=True),
        event(12, success=True),
    ]
    assert detect(events, RULES) == []


def test_success_is_scored_only_using_prior_events_even_at_equal_timestamps():
    events = [
        event(0, success=True),
        event(0),
        event(0, success=True),
        event(1),
        event(2, success=True),
    ]
    findings = detect(events, Config(alert_score=100))
    assert [(f.kind, f.count, f.score) for f in findings] == [
        ("suspicious_login", 1, 35),
        ("suspicious_login", 2, 45),
    ]


@pytest.mark.parametrize(
    "failures,pair",
    [
        ([event(t) for t in range(3)], 3),
        ([event(t, username=f"account{t}") for t in range(3)], 0),
        ([event(t, source=t + 2) for t in range(3)], 0),
    ],
)
def test_success_correlates_with_each_active_pattern(failures, pair):
    login = event(3, success=True)
    finding = detect([*failures, login], RULES)[-1]
    assert (finding.event, finding.kind, finding.count, finding.score) == (
        login,
        "suspicious_login",
        pair,
        95,
    )


def test_overlapping_patterns_raise_risk_to_maximum():
    events = [
        event(0, source=2),
        event(1, source=3),
        event(2, username="a"),
        event(3, username="b"),
        event(4),
        event(5, success=True),
    ]
    findings = detect(events, RULES)
    assert [(f.kind, f.score) for f in findings] == [
        ("password_spray", 80),
        ("distributed", 85),
        ("suspicious_login", 100),
    ]
