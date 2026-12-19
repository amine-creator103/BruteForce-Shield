"""Host-scoped SSH detections over an inclusive event-time window."""

from collections import Counter, defaultdict, deque
from collections.abc import Iterable
from datetime import timedelta

from .models import Config, Event, Finding

_Index = dict[tuple[str, str], Counter[str]]


def _remove(index: _Index, key: tuple[str, str], member: str) -> None:
    counts = index[key]
    counts[member] -= 1
    if not counts[member]:
        del counts[member]
    if not counts:
        del index[key]


def _login(event: Event, pair: int, users: int, sources: int, config: Config) -> Finding | None:
    """Score direct retries at 25 + 10 each (max 75), one active rule at 95, multiple at 100."""
    patterns = []
    if pair >= config.brute_force:
        patterns.append("brute force on this account from this source")
    if users >= config.password_spray:
        patterns.append("spraying from this source")
    if sources >= config.distributed:
        patterns.append("distributed failures against this account")
    if not pair and not patterns:
        return None

    score = min(75, 25 + 10 * pair)
    detail = "Accepted login without a prior failure for this source and account."
    if pair:
        attempts = "one failed attempt" if pair == 1 else f"{pair} failed attempts"
        detail = f"Accepted login after {attempts} for this source and account."
    if patterns:
        score = 95 if len(patterns) == 1 else 100
        detail += " The login coincides with " + " and ".join(patterns) + "."
    return Finding(event, "suspicious_login", score, pair, detail)


def detect(events: Iterable[Event], config: Config) -> list[Finding]:
    """Emit each failure rule on upward crossing and assess each subsequent success.

    Input is in chronological order with ties in log order. Both indexes store
    multiplicities so expiring one retry does not drop a still-active member.
    Each failure enters and leaves the window once. Alert filtering is separate.
    """
    window = timedelta(seconds=config.window_seconds)
    failures: deque[Event] = deque()
    by_source: _Index = defaultdict(Counter)
    by_user: _Index = defaultdict(Counter)
    findings = []

    for event in events:
        while failures and event.timestamp - failures[0].timestamp > window:
            old = failures.popleft()
            _remove(by_source, (old.host, old.source), old.username)
            _remove(by_user, (old.host, old.username), old.source)

        source = (event.host, event.source)
        user = (event.host, event.username)
        if event.success:
            users = by_source.get(source, {})
            pair = users.get(event.username, 0)
            login = _login(event, pair, len(users), len(by_user.get(user, {})), config)
            if login:
                findings.append(login)
            continue

        failures.append(event)
        by_source[source][event.username] += 1
        by_user[user][event.source] += 1
        pair = by_source[source][event.username]
        if pair == config.brute_force:
            findings.append(
                Finding(
                    event,
                    "brute_force",
                    75,
                    pair,
                    f"{pair} failures for the same account from one source.",
                )
            )

        # Only a new source/account pair can increase a distinct count.
        if pair == 1:
            users_count = len(by_source[source])
            sources_count = len(by_user[user])
            if users_count == config.password_spray:
                findings.append(
                    Finding(
                        event,
                        "password_spray",
                        80,
                        users_count,
                        f"One source failed against {users_count} distinct accounts.",
                    )
                )
            if sources_count == config.distributed:
                findings.append(
                    Finding(
                        event,
                        "distributed",
                        85,
                        sources_count,
                        f"{sources_count} distinct sources failed against one account.",
                    )
                )
    return findings
