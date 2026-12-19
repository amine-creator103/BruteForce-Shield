from dataclasses import replace
from datetime import UTC, datetime

import pytest

from shield.models import Config, Event, Finding, Report
from shield.storage import list_runs, load_run, save_run


def event():
    return Event(
        datetime(2026, 1, 2, 3, 4, 5, 678, tzinfo=UTC),
        "atlas",
        "2001:db8::1",
        "o'brien",
        False,
        "password",
    )


def test_missing_history_is_not_created(tmp_path):
    path = tmp_path / "history.db"
    assert list_runs(path) == []
    with pytest.raises(KeyError):
        load_run(path, 1)
    assert not path.exists()


def test_runs_preserve_order_duplicates_and_settings(tmp_path):
    path = tmp_path / "data" / "history.db"
    name = "log'); DROP TABLE runs; --"
    first, second = event(), event()
    success = replace(second, success=True)
    report = Report(
        [first, second, success],
        [
            Finding(second, "brute_force", 70, 2, "évidence"),
            Finding(success, "suspicious_login", 90, 2, "after failures"),
        ],
        7,
        Config(brute_force=2, alert_score=80),
    )
    older = save_run(path, name, report)
    empty = Report([], [], 0, Config())
    newer = save_run(path, name, empty)
    assert list_runs(path) == [(newer, name), (older, name)]
    assert load_run(path, newer) == empty
    loaded = load_run(path, older)
    assert loaded == report
    assert loaded.findings[0].event is loaded.events[1]
    assert loaded.events[0].success is False
    with pytest.raises(KeyError):
        load_run(path, newer + 1)


def test_inconsistent_report_rolls_back(tmp_path):
    path = tmp_path / "history.db"
    failure = event()
    bad = Finding(replace(failure, host="other"), "brute_force", 70, 5, "")
    with pytest.raises(ValueError):
        save_run(path, "partial", Report([failure], [bad], 0, Config()))
    assert list_runs(path) == []
