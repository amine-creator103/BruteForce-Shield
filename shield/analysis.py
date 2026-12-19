"""Analyze one independent batch without reading a log source or querying the network."""

from collections.abc import Iterable
from datetime import UTC, datetime

from .detection import detect
from .logs import parse_line
from .models import Config, Report


def analyze(lines: Iterable[str], config: Config | None = None, year: int | None = None) -> Report:
    config = config or Config()
    year = datetime.now(UTC).year if year is None else year
    if not 1 <= year <= 9999:
        raise ValueError("year must be between 1 and 9999")
    events = []
    skipped = 0
    for line in lines:
        event = parse_line(line, year)
        if event is None:
            skipped += 1
        else:
            events.append(event)
    if not events:
        raise ValueError(f"No supported SSH authentication records found ({skipped} lines skipped)")
    events.sort(key=lambda e: e.timestamp)
    return Report(events, detect(events, config), skipped, config)
