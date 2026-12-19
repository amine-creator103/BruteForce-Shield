"""Read local OpenSSH records and generate a repeatable, offline demo."""

import re
from datetime import UTC, datetime, timedelta
from ipaddress import IPv6Address, ip_address

from .models import Event

_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
_RECORD = re.compile(
    r"(?P<time>[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d|"
    r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)"
    r" +(?P<host>\S+) +sshd(?:-session)?(?:\[\d+\])?: +"
    r"(?P<result>Accepted|Failed) (?P<method>[\w./-]+) for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>[0-9A-Fa-f:.]+)"
    r"(?: port (?P<port>\d{1,5}))?(?: ssh\d(?:[: ].*)?| \[preauth\])?",
    re.ASCII,
)


def parse_line(line: str, year: int) -> Event | None:
    """Normalize a single authentication record to UTC. Yearless logs use the supplied year."""
    match = _RECORD.fullmatch(line.strip())
    if not match or (match["port"] and not 1 <= int(match["port"]) <= 65535):
        return None

    stamp = match["time"]
    try:
        if stamp[0].isalpha():
            month, day, clock = stamp.split()
            timestamp = datetime(
                year, _MONTHS.index(month) + 1, int(day), *map(int, clock.split(":")), tzinfo=UTC
            )
        else:
            timestamp = datetime.fromisoformat(stamp)
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=UTC)
            timestamp = timestamp.astimezone(UTC)

        address = ip_address(match["ip"])
        if isinstance(address, IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
    except (ValueError, OverflowError):
        return None

    return Event(
        timestamp=timestamp,
        host=match["host"],
        source=str(address),
        username=match["user"],
        success=match["result"] == "Accepted",
        method=match["method"],
    )


def synthetic_lines() -> list[str]:
    """One hour of fictional SSH activity using documentation-only addresses."""
    start = datetime(2026, 1, 12, 9, tzinfo=UTC)
    lines = []

    def add(seconds, user, source, success=False, host="bastion-01", method="password"):
        stamp = start + timedelta(seconds=seconds)
        result = "Accepted" if success else "Failed"
        i = len(lines)
        lines.append(
            f"{stamp.isoformat()} {host} sshd[{2100 + i}]: {result} {method} "
            f"for {user} from {source} port {41000 + i} ssh2"
        )

    users = ("mira", "sam", "ci", "nora", "deploy", "backup")
    for minute in range(60):
        i = minute % len(users)
        host = "worker-02" if i % 2 else "bastion-01"
        add(minute * 60, users[i], f"192.0.2.{i + 1}", True, host, "publickey")

    for i in range(12):
        add(600 + 9 * i, "root", "198.51.100.27")
    add(714, "root", "198.51.100.27", True)

    for i, user in enumerate((*users, "admin", "test", "guest")):
        add(1680 + 21 * i, user, "203.0.113.42", host="worker-02")

    for i in range(8):
        add(2760 + 25 * i, "ops", f"198.51.100.{100 + i}")
    add(2960, "ops", "198.51.100.107", True)
    return sorted(lines)
