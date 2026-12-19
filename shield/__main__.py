"""Command-line entry point for synthetic data and local analysis."""

import argparse
import json
import os
import sqlite3
import sys
import tomllib
from pathlib import Path

from .analysis import analyze
from .logs import synthetic_lines
from .models import Config
from .reports import csv_report, finding_row, json_report, summary
from .storage import DEFAULT_DB, save_run


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="") as stream:
        stream.write(content)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m shield", description=__doc__)
    commands = parser.add_subparsers(required=True, dest="command")
    generate = commands.add_parser("generate", help="Write a synthetic SSH log")
    generate.add_argument("output", type=Path)
    scan = commands.add_parser("analyze", help="Analyze a local SSH log and save the run")
    scan.add_argument("log", type=Path)
    scan.add_argument("--year", type=int, help="UTC year for traditional syslog timestamps")
    scan.add_argument("--config", type=Path, help="TOML thresholds")
    scan.add_argument("--db", type=Path, default=DEFAULT_DB, help="SQLite history file")
    scan.add_argument("--json", type=Path, help="New JSON report file")
    scan.add_argument("--csv", type=Path, help="New findings CSV file")
    args = parser.parse_args(argv)

    try:
        if args.command == "generate":
            _write(args.output, "\n".join(synthetic_lines()) + "\n")
            return

        config = Config()
        if args.config:
            with args.config.open("rb") as file:
                config = Config(**tomllib.load(file))
        outputs = [p for p in (args.json, args.csv) if p]
        if len({p.resolve() for p in [args.db, *outputs]}) != len(outputs) + 1:
            parser.error("database and report paths must be distinct")
        for path in outputs:
            if path.exists():
                parser.error(f"output already exists: {path}")
        if not args.log.is_file():
            parser.error(f"expected a local log file: {args.log}")
        with args.log.open(encoding="utf-8", errors="replace") as stream:
            report = analyze(stream, config, args.year)
        run_id = save_run(args.db, args.log.name, report)
        if args.json:
            _write(args.json, json_report(report))
        if args.csv:
            _write(args.csv, csv_report(report))
        print(json.dumps({"run_id": run_id, **summary(report)}))
        for item in report.alerts:
            print(json.dumps(finding_row(item, config.alert_score)), file=sys.stderr)
    except (OSError, ValueError, TypeError, sqlite3.Error) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    os.umask(0o077)
    main()
