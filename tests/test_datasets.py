"""CSV exploration must not imply compatibility with a trained IDS."""
from io import BytesIO
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

from edunet.datasets import check_schema, column_summary, read_exploration_csv, unsw_model_directory
from train_models import train

ROOT = Path(__file__).resolve().parents[1]


def test_arbitrary_csv_and_encodings():
    frame = read_exploration_csv(b" Name ; Packets ; Label\ncaf\xe9;2;BENIGN\n", "latin1", ";")
    assert frame.columns.tolist() == ["name", "packets", "label"]
    assert frame.iloc[0]["name"] == "café"
    assert column_summary(frame)["Missing cells"].sum() == 0
    with pytest.raises(UnicodeError):
        read_exploration_csv(b"name\ncaf\xe9\n")
    for payload in [b"", b"dur,label\n", b"DUR, dur\n1,2\n"]:
        with pytest.raises(ValueError):
            read_exploration_csv(payload)


def test_schema_validation_preserves_raw_values():
    frame = pd.DataFrame({"dur": [1.0, np.inf], "rate": ["invalid", "10"], "label": ["Normal", "Attack"]})
    original = frame.copy(deep=True)
    ready, table = check_schema(frame, ["rate", "dur"])
    assert ready
    assert table["Feature"].tolist() == ["rate", "dur"]
    assert table["Cells replaced by zero"].sum() == 2
    assert not check_schema(frame, ["spkts"])[0]
    assert not check_schema(pd.DataFrame({"dur": [np.nan, np.inf]}), ["dur"])[0]
    pd.testing.assert_frame_equal(frame, original)


def test_profile_paths(tmp_path):
    assert unsw_model_directory(tmp_path) == tmp_path
    (tmp_path / "unsw").mkdir()
    assert unsw_model_directory(tmp_path) == tmp_path / "unsw"


def launch(monkeypatch, tmp_path, payload):
    monkeypatch.setenv("EDUNET_MODEL_DIR", str(tmp_path))
    monkeypatch.setattr(st, "file_uploader", lambda *args, **kwargs: BytesIO(payload))
    app = AppTest.from_file(ROOT / "app.py").run(timeout=30)
    app.sidebar.button(key="nav-analyzer").click().run(timeout=30)
    assert not app.exception
    return app


def test_explore_without_models_and_text_only(monkeypatch, tmp_path):
    import edunet.core as core
    def forbidden(*args, **kwargs):
        pytest.fail("Exploration must not load or call UNSW engines")
    monkeypatch.setattr(core, "load_bundle", forbidden)
    app = launch(monkeypatch, tmp_path, b"Protocol,Result\nTCP,BENIGN\nUDP,Other\n")
    assert not app.error
    assert app.metric[0].value == "2"
    assert app.dataframe[0].value.columns.tolist() == ["protocol", "result"]
    assert len(app.get("plotly_chart")) == 1
    app.selectbox(key="dataset_chart").set_value("Numeric histogram").run()
    assert not app.exception
    assert any("no numeric columns" in info.value for info in app.info)


def test_detection_requires_schema_and_confirmation(monkeypatch, tmp_path):
    rng = np.random.default_rng(5)
    frame = pd.DataFrame({"dur": rng.uniform(1, 10, 80), "rate": rng.uniform(1, 100, 80), "label": [0, 1] * 40})
    path = tmp_path / "train.csv"
    frame.to_csv(path, index=False)
    train([path], tmp_path)
    payload = [frame.to_csv(index=False).encode()]
    app = launch(monkeypatch, tmp_path, payload[0])
    # Keep uploads mutable to exercise report invalidation after a new file.
    monkeypatch.setattr(st, "file_uploader", lambda *args, **kwargs: BytesIO(payload[0]))
    app.selectbox(key="dataset_profile").set_value("UNSW-NB15").run()
    assert app.button(key="dataset_analyze").disabled
    app.checkbox(key="dataset_semantics").check().run()
    assert not app.button(key="dataset_analyze").disabled
    app.button(key="dataset_analyze").click().run(timeout=30)
    assert not app.error
    assert sum("flagged flows" in metric.label for metric in app.metric) == 3
    # Changing files clears the old report and requires confirmation again.
    payload[0] = b"Destination Port,Flow Duration,Label\n443,100,BENIGN\n"
    app.run()
    assert not app.exception
    assert app.button(key="dataset_analyze").disabled
    assert not app.checkbox(key="dataset_semantics").value
    assert not any("flagged flows" in metric.label for metric in app.metric)
    assert any("Prediction blocked" in w.value for w in app.warning)
