"""Shared domain types. Event times are UTC, all durations are seconds."""

from dataclasses import dataclass, fields
from datetime import datetime


@dataclass(frozen=True, slots=True)
class Event:
    timestamp: datetime
    host: str
    source: str
    username: str
    success: bool
    method: str


@dataclass(frozen=True, slots=True)
class Finding:
    event: Event
    kind: str
    score: int
    count: int
    detail: str


@dataclass(frozen=True, slots=True)
class Config:
    window_seconds: int = 300
    brute_force: int = 5
    password_spray: int = 5
    distributed: int = 4
    alert_score: int = 70

    def __post_init__(self) -> None:
        for field in fields(self):
            value = getattr(self, field.name)
            lower = 2 if field.name in ("brute_force", "password_spray", "distributed") else 1
            if type(value) is not int or value < lower:
                raise ValueError(f"{field.name} must be an integer >= {lower}")
        if self.window_seconds > 86_399_999_999_999:
            raise ValueError("window_seconds exceeds the maximum duration")
        if self.alert_score > 100:
            raise ValueError("alert_score cannot exceed 100")


@dataclass(frozen=True, slots=True)
class Report:
    events: list[Event]
    findings: list[Finding]
    skipped: int
    config: Config

    @property
    def alerts(self) -> list[Finding]:
        return [item for item in self.findings if item.score >= self.config.alert_score]
