"""Integration checks exercise real fitting, persistence, inference, and UI paths."""
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

from edunet.core import ARTIFACTS, FEATURES, load_bundle, predict, prepare_features
from train_models import train


@pytest.fixture
def dataset(tmp_path):
    rng = np.random.default_rng(42)
    frame = pd.DataFrame(rng.uniform(1, 100, (100, len(FEATURES))), columns=FEATURES)
    frame["label"] = [0, 1] * 50
    frame.loc[0, "dur"] = np.inf
    frame.loc[1, "sbytes"] = np.nan
    path = tmp_path / "traffic.csv"
    frame.to_csv(path, index=False)
    return path, frame


def test_end_to_end(dataset, tmp_path):
    path, frame = dataset
    directory = tmp_path / "models"
    metadata = train([path], directory)
    bundle = load_bundle(directory)
    assert metadata["train_rows"] == 80
    assert metadata["test_rows"] == 20
    assert set(metadata["metrics"]) == {"rf", "dt", "iso"}
    results = predict(frame, bundle)
    assert results.shape == (100, 3)
    assert results.isin([0, 1]).all().all()
    pd.testing.assert_frame_equal(results, predict(frame[frame.columns[::-1]], bundle))
    for name in ["rf", "dt", "iso"]:
        assert np.asarray(metadata["metrics"][name]["confusion_matrix"]).sum() == 20
    # Re-training in the same output directory must remain usable.
    train([path], directory)
    pd.testing.assert_frame_equal(results, predict(frame, load_bundle(directory)))


def test_dynamic_features(dataset, tmp_path):
    _, frame = dataset
    path = tmp_path / "subset.csv"
    frame[["dur", "rate", "label"]].to_csv(path, index=False)
    train([path], tmp_path / "subset-models")
    assert load_bundle(tmp_path / "subset-models")["features"] == ["dur", "rate"]


def test_invalid_inputs(dataset, tmp_path):
    path, frame = dataset
    with pytest.raises(ValueError, match="Missing required"):
        prepare_features(frame.drop(columns="dur"), FEATURES)
    frame["dur"] = "invalid"
    with pytest.raises(ValueError, match="No finite"):
        prepare_features(frame, FEATURES)
    frame["label"] = 2
    frame.to_csv(path, index=False)
    with pytest.raises(ValueError, match="Every label"):
        train([path], tmp_path / "bad")
    with pytest.raises(FileNotFoundError, match="Missing model"):
        load_bundle(tmp_path / "missing")


def test_streamlit_pages(dataset, tmp_path, monkeypatch):
    path, _ = dataset
    directory = tmp_path / "ui-models"
    train([path], directory)
    monkeypatch.setenv("EDUNET_MODEL_DIR", str(directory))
    app = AppTest.from_file(Path(__file__).resolve().parents[1] / "app.py").run(timeout=30)
    assert not app.exception
    assert not app.error
    app.sidebar.button(key="nav-features").click().run()
    assert len(app.dataframe[0].value) == len(FEATURES)
    app.sidebar.button(key="nav-simulator").click().run()
    assert not app.exception
    assert not app.error
    assert len(app.metric) == 3
    app.slider[0].set_value(0.0).run()
    assert not app.exception
    assert app.dataframe[0].value["sload"].iloc[0] == 0


def test_missing_artifact_banner(tmp_path, monkeypatch):
    monkeypatch.setenv("EDUNET_MODEL_DIR", str(tmp_path / "empty"))
    app = AppTest.from_file(Path(__file__).resolve().parents[1] / "app.py").run(timeout=30)
    assert not app.exception
    app.sidebar.button(key="nav-analyzer").click().run()
    # Exploration remains usable without artifacts; detection reports the missing bundle.
    from io import BytesIO
    import streamlit as st
    monkeypatch.setattr(st, "file_uploader", lambda *args, **kwargs: BytesIO(b"dur,rate\n1,2\n"))
    app.run()
    app.selectbox(key="dataset_profile").set_value("UNSW-NB15").run()
    assert "Train" in app.warning[0].value


def test_analyzer_upload(dataset, tmp_path, monkeypatch):
    from io import BytesIO
    import streamlit as st

    path, _ = dataset
    directory = tmp_path / "upload-models"
    train([path], directory)
    monkeypatch.setenv("EDUNET_MODEL_DIR", str(directory))
    monkeypatch.setattr(st, "file_uploader", lambda *args, **kwargs: BytesIO(path.read_bytes()))
    app = AppTest.from_file(Path(__file__).resolve().parents[1] / "app.py").run(timeout=30)
    app.sidebar.button(key="nav-analyzer").click().run()
    assert not app.exception
    assert not app.error
    assert len(app.dataframe[0].value) == 100  # Uploaded rows remain explorable.
    app.selectbox(key="dataset_profile").set_value("UNSW-NB15").run()
    app.checkbox(key="dataset_semantics").check().run()
    app.button(key="dataset_analyze").click().run()
    assert not app.exception
    assert not app.error
    assert sum("flagged flows" in metric.label for metric in app.metric) == 3
    assert len(app.get("plotly_chart")) == 2
    assert any("Random Forest verdict" in table.value.columns for table in app.dataframe)


def test_csv_format_validation(tmp_path):
    from io import BytesIO
    from edunet.core import read_csv

    frame = read_csv(BytesIO(b" Dur ,label,note\n1,0,caf\xe9\n2,1,test\n"))
    assert frame.columns.tolist() == ["dur", "label", "note"]
    assert frame.loc[0, "note"] == "caf\u00e9"
    with pytest.raises(ValueError, match="unique"):
        read_csv(BytesIO(b"DUR, dur\n1,2\n"))
    with pytest.raises(ValueError, match="no data"):
        read_csv(BytesIO(b"dur,label\n"))


def test_incompatible_artifacts(dataset, tmp_path):
    import joblib

    path, _ = dataset
    directory = tmp_path / "incompatible"
    train([path], directory)
    joblib.dump(["dur"], directory / ARTIFACTS["features"])
    with pytest.raises(ValueError, match="feature count"):
        load_bundle(directory)


def test_decision_tree_logic_inspector(dataset, tmp_path, monkeypatch):
    """Verify real model thresholds, both unit modes, and immutable cached assets."""
    from sklearn.tree import export_text
    from app import decision_tree_rules

    path, _ = dataset
    directory = tmp_path / "logic-models"
    train([path], directory)
    bundle = load_bundle(directory)
    tree = bundle["dt"]
    before = tree.tree_.threshold.copy()
    raw_rules = decision_tree_rules(bundle)
    feature_index = tree.tree_.feature[0]
    original_threshold = (
        before[0] * bundle["scaler"].scale_[feature_index]
        + bundle["scaler"].mean_[feature_index]
    )
    assert f"{bundle['features'][feature_index]} <= {original_threshold:.8f}" in raw_rules
    assert "class: 1" in raw_rules
    assert "class: 0" in raw_rules
    assert "truncated" not in raw_rules
    assert decision_tree_rules(bundle, False) == export_text(
        tree, feature_names=bundle["features"], max_depth=tree.get_depth() + 1, decimals=8,
    )
    np.testing.assert_array_equal(tree.tree_.threshold, before)

    monkeypatch.setenv("EDUNET_MODEL_DIR", str(directory))
    app = AppTest.from_file(Path(__file__).resolve().parents[1] / "app.py").run(timeout=30)
    app.sidebar.button(key="nav-tree").click().run()
    assert not app.exception
    assert not app.error
    assert app.code[0].value == raw_rules.strip()
    app.selectbox[0].set_value("Standardized model units").run()
    assert not app.exception
    assert app.code[0].value == decision_tree_rules(bundle, False).strip()
