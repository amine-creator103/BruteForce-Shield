"""Findings exports shared by the command line and the dashboard."""

import csv
import io
import json
from dataclasses import asdict

from .models import Finding, Report

_COLUMNS = (
    "timestamp",
    "host",
    "source",
    "username",
    "method",
    "success",
    "kind",
    "score",
    "count",
    "detail",
    "alert",
)


def finding_row(item: Finding, config_score: int) -> dict:
    return {
        **asdict(item.event),
        "timestamp": item.event.timestamp.isoformat(),
        "kind": item.kind,
        "score": item.score,
        "count": item.count,
        "detail": item.detail,
        "alert": item.score >= config_score,
    }


def summary(report: Report) -> dict:
    accepted = sum(e.success for e in report.events)
    return {
        "events": len(report.events),
        "accepted": accepted,
        "failed": len(report.events) - accepted,
        "skipped": report.skipped,
        "findings": len(report.findings),
        "alerts": len(report.alerts),
    }


def json_report(report: Report) -> str:
    return (
        json.dumps(
            {
                "summary": summary(report),
                "config": asdict(report.config),
                "findings": [finding_row(f, report.config.alert_score) for f in report.findings],
            },
            indent=2,
        )
        + "\n"
    )


def _csv_cell(value):
    # Treat potential spreadsheet formulas from untrusted log text as literals.
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def csv_report(report: Report) -> str:
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(_COLUMNS)
    for item in report.findings:
        row = finding_row(item, report.config.alert_score)
        writer.writerow(_csv_cell(row[key]) for key in _COLUMNS)
    return output.getvalue()
