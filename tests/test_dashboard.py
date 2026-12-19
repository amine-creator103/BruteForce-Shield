from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from shield.storage import DEFAULT_DB, list_runs

DASHBOARD = Path(__file__).resolve().parents[1] / "dashboard.py"


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    dashboard = AppTest.from_file(str(DASHBOARD), default_timeout=15).run()
    assert not dashboard.exception and not dashboard.error
    return dashboard


def test_filters_and_saved_thresholds(app):
    assert [m.value for m in app.metric] == ["91", "29", "62", "5"]
    app.slider[0].set_value(90).run()
    app.toggle[0].set_value(True).run()
    assert app.metric[-1].value == "2"
    assert list(app.dataframe[0].value["Risk"]) == [95, 95]
    app.multiselect[0].select("Brute force").run()
    assert "No findings" in app.info[0].value
    assert not DEFAULT_DB.exists()
    app.button[0].click().run()
    app.segmented_control[0].set_value("History").run()
    assert not app.exception and not app.error
    assert list_runs(DEFAULT_DB) == [(1, "Synthetic demo")]
    assert app.metric[-1].value == "2"
    assert not app.slider


def test_local_upload_and_empty_state(app):
    app.segmented_control[0].set_value("Local file").run()
    uploader = app.file_uploader[0]
    uploader.upload("auth.log", b"unrelated\n").run()
    assert "No supported" in app.error[0].value
    line = b"Apr 11 12:34:56 host sshd: Failed password for ops from 192.0.2.2\n"
    app.file_uploader[0].upload("sample.log", line * 5).run()
    assert not app.exception and not app.error
    assert app.metric[-1].value == "1"
    app.text_input[0].set_value("OPS").run()
    assert len(app.dataframe[1].value) == 5
    assert not DEFAULT_DB.exists()
