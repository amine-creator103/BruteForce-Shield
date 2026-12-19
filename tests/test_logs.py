from datetime import UTC, datetime

import pytest

from shield.logs import parse_line, synthetic_lines
from shield.models import Event


def test_syslog_invalid_user():
    line = (
        "Feb  9 04:30:12 edge sshd[221]: Failed password for invalid user "
        "admin from ::ffff:192.0.2.10 port 45678 ssh2 [preauth]\n"
    )
    assert parse_line(line, 2024) == Event(
        datetime(2024, 2, 9, 4, 30, 12, tzinfo=UTC),
        "edge",
        "192.0.2.10",
        "admin",
        False,
        "password",
    )


def test_iso_key_login():
    line = (
        "2025-01-01T00:30:01.123+01:00 host.dev sshd-session[23]: Accepted "
        "publickey for ci-runner from 2001:db8:0::1 port 40999 ssh2: ED25519 SHA256:abc"
    )
    assert parse_line(line, 2026) == Event(
        datetime(2024, 12, 31, 23, 30, 1, 123000, tzinfo=UTC),
        "host.dev",
        "2001:db8::1",
        "ci-runner",
        True,
        "publickey",
    )


def test_keyboard_interactive():
    line = "2026-01-01T00:00:00Z edge sshd: Failed keyboard-interactive/pam for qa from 192.0.2.8"
    assert parse_line(line, 2026).method == "keyboard-interactive/pam"


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("Jan", "Bad"),
        ("Jan 31", "Feb 31"),
        ("12:00", "25:00"),
        ("sshd", "cron"),
        ("sshd:", "logger: sshd:"),
        ("for qa", "for qa from 203.0.113.9"),
        ("192.0.2.8", "192.0.2.999"),
        ("192.0.2.8", "not-an-ip"),
        ("port 22", "port 65536"),
        ("Failed", "Disconnected"),
    ],
)
def test_unrecognized_records_are_ignored(old, new):
    line = "Jan 31 12:00:00 edge sshd: Failed password for qa from 192.0.2.8 port 22 ssh2"
    assert parse_line(line.replace(old, new), 2026) is None


def test_demo_is_repeatable_and_sorted():
    lines = synthetic_lines()
    assert lines == synthetic_lines()
    events = [parse_line(line, 2026) for line in lines]
    assert all(events)
    assert {event.success for event in events} == {False, True}
    assert events == sorted(events, key=lambda event: event.timestamp)
