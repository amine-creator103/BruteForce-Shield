"""Local Streamlit workbench. Start with streamlit run dashboard.py."""

import io
import sqlite3
from collections import Counter
from dataclasses import asdict
from datetime import UTC, datetime

import streamlit as st

from shield.analysis import analyze
from shield.logs import synthetic_lines
from shield.models import Config, Event, Report
from shield.reports import csv_report, json_report, summary
from shield.storage import DEFAULT_DB, list_runs, load_run, save_run

RULES = {
    "brute_force": "Brute force",
    "password_spray": "Password spraying",
    "distributed": "Distributed attack",
    "suspicious_login": "Suspicious login",
}
DEMO, LOCAL, HISTORY = "Synthetic demo", "Local file", "History"


def source_panel() -> tuple[str, Report, bool]:
    st.subheader(":primary[:material/shield:] BruteForce-Shield", anchor=False)
    st.caption("LOCAL SSH ANALYSIS")
    mode = st.segmented_control(
        "Source",
        [DEMO, LOCAL, HISTORY],
        default=DEMO,
        required=True,
        width="stretch",
        format_func=lambda x: "Demo" if x == DEMO else x,
    )
    if mode == HISTORY:
        runs = dict(list_runs(DEFAULT_DB))
        if not runs:
            st.info("Save an analysis to view it here.")
            st.stop()
        key = st.selectbox("Saved run", runs.keys(), format_func=lambda k: f"#{k} · {runs[k]}")
        report = load_run(DEFAULT_DB, key)
        st.divider()
        st.markdown("**Saved thresholds**")
        st.json(asdict(report.config))
        return runs[key], report, True

    year = datetime.now(UTC).year
    if mode == DEMO:
        name, lines = DEMO, synthetic_lines()
    else:
        upload = st.file_uploader("SSH authentication log", help="Plain text, up to 20 MB.")
        year = st.number_input("Year for syslog records", 1, 9999, year)
        if upload is None:
            st.info("Choose a local OpenSSH log to analyze.")
            st.stop()
        name = upload.name
        lines = io.StringIO(upload.getvalue().decode("utf-8", errors="replace"))

    st.divider()
    st.markdown("**Detection rules**")
    defaults = Config()
    window = st.number_input("Window (seconds)", min_value=1, value=defaults.window_seconds)
    brute = st.number_input("Failures per account and IP", min_value=2, value=defaults.brute_force)
    spray = st.number_input("Accounts per IP", min_value=2, value=defaults.password_spray)
    distributed = st.number_input("IPs per account", min_value=2, value=defaults.distributed)
    score = st.slider("Minimum alert score", 1, 100, defaults.alert_score)
    st.caption("Rules apply separately to each host. Only saved runs enter local history.")
    return name, analyze(lines, Config(window, brute, spray, distributed, score), year), False


def overview(name: str, report: Report, saved: bool) -> None:
    start, end = report.events[0].timestamp, report.events[-1].timestamp
    end_label = end.strftime("%H:%M:%S" if start.date() == end.date() else "%d %b %Y %H:%M:%S")
    with st.container(horizontal=True, vertical_alignment="center"):
        with st.container(gap=None):
            st.title("SSH activity", anchor=False)
            st.caption(
                f"{start:%d %b %Y · %H:%M:%S} – {end_label} UTC  ·  {report.skipped:,} skipped lines"
            )
        if not saved and st.button("Save run", icon=":material/save:"):
            key = save_run(DEFAULT_DB, name, report)
            st.toast(f"Saved run #{key} to local history.", icon=":material/check_circle:")
        with st.popover("Export", type="primary", icon=":material/download:"):
            st.caption("Full run, independent of the table filters")
            st.download_button(
                "JSON report", json_report(report), "report.json", "application/json"
            )
            st.download_button("CSV findings", csv_report(report), "findings.csv", "text/csv")

    stats = summary(report)
    labels = [
        ("Authentications", "events", "key"),
        ("Failed", "failed", "block"),
        ("Accepted", "accepted", "check_circle"),
        ("Alerts", "alerts", "notifications"),
    ]
    for column, (label, field, icon) in zip(st.columns(4), labels):
        column.metric(label, f"{stats[field]:,}", border=True, icon=f":material/{icon}:")


def timeline(events: list[Event]) -> None:
    """Bound the chart to about 60 time buckets even for long logs."""
    span = (events[-1].timestamp - events[0].timestamp).total_seconds()
    steps = (1, 5, 10, 30, 60, 120, 300, 600, 1800, 3600, 7200, 21600, 43200, 86400)
    step = next((s for s in steps if span < 60 * s), int(span / 60) + 1)
    buckets = Counter((int(e.timestamp.timestamp() // step) * step, e.success) for e in events)
    rows = [
        {
            "start": t * 1000,
            "end": (t + step) * 1000,
            "Result": "Accepted" if ok else "Failed",
            "Attempts": n,
            "UTC": datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%d %H:%M:%S"),
        }
        for (t, ok), n in buckets.items()
    ]
    st.vega_lite_chart(
        spec={
            "data": {"values": rows},
            "mark": {"type": "bar", "orient": "vertical", "binSpacing": 2},
            "encoding": {
                "x": {
                    "field": "start",
                    "type": "temporal",
                    "bin": "binned",
                    "scale": {"type": "utc"},
                    "axis": {"title": None, "tickCount": 6, "grid": False},
                },
                "x2": {"field": "end"},
                "y": {
                    "field": "Attempts",
                    "type": "quantitative",
                    "stack": "zero",
                    "axis": {"title": None, "tickMinStep": 1},
                },
                "color": {
                    "field": "Result",
                    "type": "nominal",
                    "scale": {"domain": ["Accepted", "Failed"], "range": ["#54D6BE", "#FF846F"]},
                    "legend": {"title": None, "orient": "top", "direction": "horizontal"},
                },
                "tooltip": [{"field": key} for key in ("UTC", "Result", "Attempts")],
            },
        },
        height=188,
        width="stretch",
    )


def charts(report: Report) -> None:
    main, side = st.columns([2, 1])
    with main.container(border=True):
        st.markdown("**Authentication timeline**")
        timeline(report.events)
    with side.container(border=True):
        st.markdown("**Findings by rule**")
        counts = Counter(f.kind for f in report.findings)
        for kind, label in RULES.items():
            st.progress(
                counts[kind] / max(1, len(report.findings)), text=f"{label} · {counts[kind]}"
            )


def event_row(event: Event) -> dict:
    return {
        "Time (UTC)": event.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        "Host": event.host,
        "Source IP": event.source,
        "Account": event.username,
    }


def investigate(report: Report) -> None:
    findings_tab, events_tab = st.tabs(["Findings", "Authentication log"])
    with findings_tab:
        with st.container(horizontal=True, vertical_alignment="center"):
            selected = st.multiselect(
                "Filter rules",
                RULES.values(),
                placeholder="All rules",
                label_visibility="collapsed",
            )
            alerts = st.toggle("Alerts only")
        items = [
            f
            for f in reversed(report.alerts if alerts else report.findings)
            if not selected or RULES[f.kind] in selected
        ]
        if items:
            rows = [
                {
                    "Finding": RULES[f.kind],
                    "Risk": f.score,
                    **event_row(f.event),
                    "Alert": f.score >= report.config.alert_score,
                }
                for f in items
            ]
            table = st.dataframe(
                rows,
                hide_index=True,
                selection_mode="single-row",
                on_select="rerun",
                column_config={
                    "Risk": st.column_config.ProgressColumn(
                        min_value=0, max_value=100, format="%d"
                    ),
                },
            )
            if table.selection.rows:
                st.info(items[table.selection.rows[0]].detail)
            else:
                st.caption("Select a row to inspect the evidence for its score.")
        else:
            st.info("No findings match the current rules and filters.")
    with events_tab:
        query = st.text_input("Search by host, account or IP address").strip().casefold()
        st.dataframe(
            [
                {
                    **event_row(e),
                    "Method": e.method,
                    "Result": "Accepted" if e.success else "Failed",
                }
                for e in reversed(report.events)
                if not query or any(query in v.casefold() for v in (e.host, e.source, e.username))
            ],
            hide_index=True,
        )


def main() -> None:
    st.set_page_config(page_title="BruteForce-Shield", layout="wide")
    st.html("""<style>
        .stMainBlockContainer { padding: 3rem 4% 2rem; }
        [data-testid="stSidebarContent"] hr { margin: 0.5rem 0; }
        [data-testid="stMetric"] { background: #141e2d; }
    </style>""")
    try:
        with st.sidebar:
            name, report, saved = source_panel()
        overview(name, report, saved)
        charts(report)
        investigate(report)
    except (ValueError, OSError, sqlite3.Error, KeyError) as exc:
        st.error(f"Unable to process this analysis. {exc}")


if __name__ == "__main__":
    main()
