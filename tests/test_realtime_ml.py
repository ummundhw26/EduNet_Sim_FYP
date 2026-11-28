
"""Automated tests for EduNet-Sim real-time ML detection.

Tests:
1. Live-flow feature validation.
2. Invalid feature rejection.
3. Isolation Forest baseline training.
4. Three-engine labeled training and prediction.
5. Missing input dataset handling.
6. Incompatible saved model schema validation.

Uses synthetic flow data for software testing only.
Synthetic results are not real intrusion detection accuracy.
"""

import joblib
import numpy as np
import pandas as pd
import pytest

from edunet.live_ml import (
    FEATURES,
    SCHEMA,
    live_features,
    train_live,
    load_detector,
    predict_live,
)


@pytest.fixture
def normal_flows():
    """Create 80 distinct synthetic normal network flows."""

    rng = np.random.default_rng(42)
    n = 80

    return pd.DataFrame({
        "duration_seconds": rng.uniform(0.1, 20.0, n),
        "source_packets": rng.integers(5, 100, n),
        "destination_packets": rng.integers(5, 100, n),
        "source_ip_bytes": rng.integers(500, 20000, n),
        "destination_ip_bytes": rng.integers(500, 20000, n),
    })


@pytest.fixture
def labeled_sessions(tmp_path):
    """Create four independent synthetic capture-session CSV files."""

    rng = np.random.default_rng(42)
    paths = []

    for session in range(4):
        n_normal = 30
        n_attack = 30

        normal = pd.DataFrame({
            "duration_seconds": rng.uniform(
                1.0, 15.0, n_normal
            ),
            "source_packets": rng.integers(
                5, 100, n_normal
            ),
            "destination_packets": rng.integers(
                5, 100, n_normal
            ),
            "source_ip_bytes": rng.integers(
                500, 20000, n_normal
            ),
            "destination_ip_bytes": rng.integers(
                500, 20000, n_normal
            ),
            "label": np.zeros(n_normal, dtype=int),
        })

        attack = pd.DataFrame({
            "duration_seconds": rng.uniform(
                0.1, 2.0, n_attack
            ),
            "source_packets": rng.integers(
                1000, 5000, n_attack
            ),
            "destination_packets": rng.integers(
                1, 100, n_attack
            ),
            "source_ip_bytes": rng.integers(
                50000, 250000, n_attack
            ),
            "destination_ip_bytes": rng.integers(
                100, 5000, n_attack
            ),
            "label": np.ones(n_attack, dtype=int),
        })

        frame = pd.concat(
            [normal, attack],
            ignore_index=True
        )

        frame = frame.sample(
            frac=1,
            random_state=42 + session
        ).reset_index(drop=True)

        path = tmp_path / f"session_{session + 1}.csv"
        frame.to_csv(path, index=False)
        paths.append(path)

    return paths


def test_live_feature_validation(normal_flows):
    """Check that compatible network features are accepted."""

    result = live_features(normal_flows)

    assert isinstance(result, pd.DataFrame)
    assert result.shape == (80, len(FEATURES))
    assert result.columns.tolist() == FEATURES
    assert np.isfinite(result.to_numpy()).all()


def test_invalid_live_features(normal_flows):
    """Reject missing, negative and nonfinite values."""

    missing = normal_flows.drop(
        columns=["duration_seconds"]
    )

    with pytest.raises(ValueError, match="Missing live features"):
        live_features(missing)

    negative = normal_flows.copy()
    negative.loc[0, "source_packets"] = -10

    with pytest.raises(ValueError, match="nonnegative"):
        live_features(negative)

    
    nonfinite = normal_flows.copy()

    # Convert the integer column to float before inserting infinity.
    nonfinite["source_ip_bytes"] = (
        nonfinite["source_ip_bytes"].astype(float)
    )

    nonfinite.loc[0, "source_ip_bytes"] = np.inf

    with pytest.raises(ValueError, match="finite"):
        live_features(nonfinite)


def test_baseline_training(tmp_path, normal_flows):
    """Train and load an Isolation Forest baseline model."""

    csv_path = tmp_path / "normal_flows.csv"
    normal_flows.to_csv(csv_path, index=False)

    model_path = tmp_path / "baseline.joblib"

    metadata = train_live(
        paths=[csv_path],
        output=model_path,
        mode="baseline",
        seed=42
    )

    assert model_path.is_file()
    assert metadata["schema"] == SCHEMA
    assert metadata["mode"] == "baseline"
    assert metadata["heldout_rows"] == 0

    bundle = load_detector(model_path)

    assert "iso" in bundle["models"]
    assert "rf" not in bundle["models"]
    assert "dt" not in bundle["models"]

    predictions = predict_live(
        normal_flows.head(5),
        bundle
    )

    assert len(predictions) == 5
    assert "IF result" in predictions.columns
    assert "IF decision score" in predictions.columns


def test_labeled_training_and_prediction(
    tmp_path,
    labeled_sessions
):
    """Train RF, DT and Isolation Forest using four sessions."""

    model_path = tmp_path / "labeled_detector.joblib"

    metadata = train_live(
        paths=labeled_sessions,
        output=model_path,
        mode="labeled",
        seed=42
    )

    assert model_path.is_file()
    assert metadata["schema"] == SCHEMA
    assert metadata["mode"] == "labeled"

    assert metadata["training_rows"] > 0
    assert metadata["heldout_rows"] > 0

    bundle = load_detector(model_path)

    assert set(bundle["models"]) == {
        "rf",
        "dt",
        "iso",
    }

    test_frame = pd.read_csv(
        labeled_sessions[0]
    ).head(10)

    predictions = predict_live(
        test_frame,
        bundle
    )

    assert len(predictions) == 10

    expected_columns = [
        "RF result",
        "DT result",
        "IF result",
        "RF class-1 score",
        "DT class-1 score",
        "IF decision score",
    ]

    for column in expected_columns:
        assert column in predictions.columns

    assert predictions["RF result"].isin(
        ["Attack-like", "Normal class"]
    ).all()

    assert predictions["DT result"].isin(
        ["Attack-like", "Normal class"]
    ).all()

    assert predictions["IF result"].isin(
        ["Anomaly", "Within baseline"]
    ).all()

    for model in ("rf", "dt", "iso"):
        assert model in metadata["metrics"]

        for metric in (
            "accuracy",
            "precision",
            "recall",
            "f1",
            "fpr",
        ):
            assert metric in metadata["metrics"][model]


def test_missing_training_dataset(tmp_path):
    """Training must reject nonexistent capture CSV files."""

    missing_path = tmp_path / "missing.csv"
    output = tmp_path / "model.joblib"

    with pytest.raises(FileNotFoundError):
        train_live(
            paths=[missing_path],
            output=output,
            mode="baseline"
        )


def test_incompatible_model_schema(tmp_path, normal_flows):
    """Reject model bundles with incompatible feature schemas."""

    csv_path = tmp_path / "normal.csv"
    normal_flows.to_csv(csv_path, index=False)

    original = tmp_path / "original.joblib"

    train_live(
        paths=[csv_path],
        output=original,
        mode="baseline"
    )

    bundle = joblib.load(original)

    bundle["metadata"]["schema"] = "invalid-schema"

    incompatible = tmp_path / "incompatible.joblib"
    joblib.dump(bundle, incompatible)

    with pytest.raises(ValueError, match="Incompatible"):
        load_detector(incompatible)
