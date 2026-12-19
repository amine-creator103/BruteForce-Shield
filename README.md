# BruteForce-Shield

Analyze local OpenSSH logs for repeated failures, password spraying, distributed attempts and suspicious successful logins. The Python CLI and Streamlit dashboard share one detector. All analysis, alerts and history stay on the machine running the application.

The platform never connects to an SSH server, tries credentials or blocks accounts. The demo generates text records in memory using fictional users and documentation IP ranges.

## Try it locally

Use Python 3.11–3.13. Run commands from the repository root so Streamlit loads its loopback binding and disabled usage reporting.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
streamlit run dashboard.py
```

Open [127.0.0.1:8501](http://127.0.0.1:8501). The demo contains 91 records and produces five alerts at the default thresholds. Choose **Local file** to inspect a plain-text log up to 20 MB. Adjust thresholds, filter findings and select a row to see its evidence. Search the authentication log by account, host or IP.

**Save run** stores a snapshot for **History**. **Export** downloads the entire analysis regardless of table filters. The dashboard has no access controls. Keep it on loopback and use a trusted local computer.

## Command line

The CLI uses only the Python standard library. Generate a sample or substitute a local file you are authorized to read.

```bash
python -m shield generate data/demo.log
python -m shield analyze data/demo.log --config config.example.toml \
  --json reports/demo.json --csv reports/demo.csv 2> alerts.jsonl
```

- Each successful analysis appends one independent run to `data/shield.db`. Use `--db PATH` to choose another SQLite file. Only the default database appears in the dashboard.
- Standard output contains a JSON summary and run ID. Standard error carries one JSON object per alert on success, or a diagnostic on failure. Check the exit status before consuming the alert stream.
- JSON includes the summary, configuration and every finding. CSV includes one row per finding and escapes spreadsheet formula prefixes. Generated logs and requested reports require new filenames. The shell redirection above replaces an existing alerts file.
- SQLite contains normalized events, findings, filenames and settings. Reports can contain account names, hostnames and IPs. Restrict access and remove old data according to your retention needs. There is no automatic expiration.

## Input and time

The parser accepts `Accepted` and `Failed` messages from `sshd` and `sshd-session`, including invalid-user failures, public keys and IPv4 or IPv6 sources.

```text
Jan 12 09:10:00 edge sshd[42]: Failed password for invalid user ops from 192.0.2.8 port 41000 ssh2
2026-01-12T09:11:00+00:00 edge sshd[43]: Accepted publickey for ci from 2001:db8::7 port 42000 ssh2
```

Offsets are converted to UTC. Timestamps without an offset are treated as UTC. Yearless syslog records use the current UTC year or `--year 2026`. Split yearless logs at calendar boundaries. Unrecognized lines count as skipped. A batch with no supported records fails without creating a run.

## Detection and alerting

Copy [config.example.toml](config.example.toml) to tune the CLI. The dashboard exposes the same defaults. Each host has independent counters. At event time *t*, the detector considers failures in the inclusive interval from *t* minus `window_seconds` through *t* (default 300 seconds).

| Rule | Trigger within the window | Default | Risk |
| --- | --- | ---: | ---: |
| Brute force | Failures for one source IP and account | 5 | 75 |
| Password spraying | Distinct accounts with failures from one IP | 5 | 80 |
| Distributed attack | Distinct IPs with failures for one account | 4 | 85 |
| Suspicious login | Accepted login after direct failures or during a matching pattern | See below | 35–100 |

A failure rule emits once when the count reaches the threshold. It rearms after the count drops below it. Successes leave recent failures in the window. Equal timestamps preserve input order.

A successful login after direct failures scores `min(75, 25 + 10 × failures)`. One active pattern for the pair, spraying IP or distributed target raises the score to 95. Multiple matching patterns score 100. A clean login produces no finding. The exported count is the triggering rule's count, or the number of direct failures for a successful login.

Findings at or above `alert_score` (default 70) become local alerts. Lower scores remain available for review. Scores are heuristics. Authentication logs cannot confirm password reuse or compromise. Shared IPs, automation and legitimate retries can produce similar patterns. Review the surrounding events before acting.

## Docker

```bash
docker build -t bruteforce-shield .
docker run --rm -p 127.0.0.1:8501:8501 \
  -v shield-data:/app/data bruteforce-shield
```

The image runs as UID 10001. The named volume retains history across container restarts. To populate that volume with a demo run, execute the CLI with networking disabled.

```bash
docker run --rm --network none -v shield-data:/app/data bruteforce-shield sh -ec '
  python -m shield generate /tmp/demo.log
  python -m shield analyze /tmp/demo.log'
```

For an existing local log, mount its directory read-only and ensure UID 10001 can read the file. The CLI accepts a container path such as `/logs/auth.log`.

## Development

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

[Parsing](shield/logs.py) feeds [batch analysis](shield/analysis.py), which stably sorts the events once. The [detector](shield/detection.py) uses a queue and two counter indexes. Each failure enters and leaves the window at most once. Sorting takes O(n log n) time and the scan takes O(n) expected time. A batch retains all parsed events in memory. [SQLite persistence](shield/storage.py) and [report serialization](shield/reports.py) use the same [domain models](shield/models.py).

GitHub Actions runs pytest on Python 3.11, 3.12 and 3.13, builds the image and checks both entry points with container networking disabled. Tests use synthetic data and temporary databases.
