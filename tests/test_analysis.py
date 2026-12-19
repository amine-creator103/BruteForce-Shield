import csv
import io
import json

import pytest

from shield.__main__ import main
from shield.analysis import analyze
from shield.logs import synthetic_lines
from shield.models import Config
from shield.reports import csv_report, json_report, summary
from shield.storage import list_runs, load_run


@pytest.mark.parametrize(
    "options",
    [
        {"window_seconds": 0},
        {"window_seconds": 10**18},
        {"brute_force": 1},
        {"distributed": 2.5},
        {"password_spray": True},
        {"alert_score": 101},
        {"alert_score": 0},
    ],
)
def test_bad_config(options):
    with pytest.raises(ValueError):
        Config(**options)


def test_threshold_changes_alerts_without_losing_findings():
    lines = synthetic_lines()
    report = analyze(["irrelevant", *reversed(lines)], Config(alert_score=85))
    assert report.findings == analyze(lines).findings
    assert summary(report) == {
        "events": 91,
        "failed": 29,
        "accepted": 62,
        "skipped": 1,
        "findings": 5,
        "alerts": 3,
    }
    assert [item.score for item in report.alerts] == [95, 85, 95]


def test_csv_treats_log_fields_as_literals_and_json_preserves_text():
    line = "May 21 00:01:02 @edge sshd: Failed password for =2+3 from 192.0.2.9"
    report = analyze([line] * 5, year=2024)
    (row,) = csv.DictReader(io.StringIO(csv_report(report)))
    assert row["username"] == "'=2+3"
    assert row["host"] == "'@edge"
    assert row["timestamp"] == "2024-05-21T00:01:02+00:00"
    assert json.loads(json_report(report))["findings"][0]["username"] == "=2+3"


def test_clean_log_has_headers_and_no_findings():
    report = analyze(synthetic_lines()[:1])
    rows = list(csv.reader(io.StringIO(csv_report(report))))
    assert len(rows) == 1 and "score" in rows[0]
    assert json.loads(json_report(report))["findings"] == []


def test_cli_end_to_end(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    main(["generate", "sample.log"])
    (tmp_path / "limits.toml").write_text("alert_score = 90")
    main(
        [
            "analyze",
            "sample.log",
            "--config",
            "limits.toml",
            "--db",
            "out/store.db",
            "--csv",
            "out/findings.csv",
            "--json",
            "out/report.json",
        ]
    )
    out, err = capsys.readouterr()
    data = json.loads((tmp_path / "out/report.json").read_text())
    assert json.loads(out) == {"run_id": 1, **data["summary"]}
    assert data["summary"]["alerts"] == 2
    assert [json.loads(s) for s in err.splitlines()] == [f for f in data["findings"] if f["alert"]]
    rows = list(csv.DictReader((tmp_path / "out/findings.csv").read_text().splitlines()))
    assert [r["kind"] for r in rows] == [f["kind"] for f in data["findings"]]
    stored = load_run(tmp_path / "out/store.db", 1)
    assert stored == analyze(synthetic_lines(), Config(alert_score=90))


@pytest.mark.parametrize(
    "args",
    [
        ["generate", "input.log"],
        ["analyze", "input.log", "--csv", "input.log"],
        ["analyze", "input.log", "--json", "new", "--csv", "new"],
        ["analyze", "input.log", "--config", "bad.toml"],
        ["analyze", "input.log", "--year", "0"],
        ["analyze", "bad.toml"],
        ["analyze", "https://example.invalid/auth.log"],
    ],
)
def test_cli_invalid_inputs_do_not_modify_files(tmp_path, monkeypatch, args):
    monkeypatch.chdir(tmp_path)
    input_log = tmp_path / "input.log"
    input_log.write_text(synthetic_lines()[0])
    (tmp_path / "bad.toml").write_text("unknown_key = 2")
    with pytest.raises(SystemExit) as exc:
        main(args)
    assert exc.value.code == 2
    assert input_log.read_text() == synthetic_lines()[0]
    assert not list_runs(tmp_path / "data/shield.db")
