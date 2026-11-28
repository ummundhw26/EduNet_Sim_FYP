
"""EduNet-Sim real-time machine-learning compatibility module.

Provides access to the existing live-flow ML engine located in
edunet/live_ml.py.

Live-flow models use the measured network features produced by
EduNet-Sim's passive packet capture system.

Do not use the offline UNSW-NB15 model artifacts for live inference.
"""

from pathlib import Path

import pandas as pd

from edunet.live_ml import (
    SCHEMA,
    FEATURES,
    live_features,
    pipeline,
    metrics,
    train_live as _train_live,
    load_detector,
    predict_live,
)


def train_live(
    paths,
    output="models/live/live_detector.joblib",
    mode="baseline",
    seed=42,
):
    """Train a live-flow detection model.

    Args:
        paths:
            One or more independent capture-session CSV paths.

        output:
            Complete filename for the saved model bundle.

        mode:
            "baseline" trains Isolation Forest only.
            "labeled" trains RF, DT, and Isolation Forest.

        seed:
            Random seed for reproducible training.

    Returns:
        Dictionary containing model training metadata.
    """

    if isinstance(paths, pd.DataFrame):
        raise TypeError(
            "train_live expects CSV file paths, not a DataFrame. "
            "Save the captured flows to CSV before training."
        )

    if isinstance(paths, (str, Path)):
        paths = [Path(paths)]

    paths = [Path(path) for path in paths]

    if not paths:
        raise ValueError(
            "At least one capture-session CSV is required."
        )

    return _train_live(
        paths=paths,
        output=Path(output),
        mode=mode,
        seed=seed,
    )


def validate_live_flows(frame):
    """Validate live capture features before prediction."""

    return live_features(frame)


def predict_realtime(frame, model_bundle):
    """Run inference using a compatible trained live model."""

    return predict_live(frame, model_bundle)


def load_realtime_model(
    path="models/live/live_detector.joblib",
):
    """Load a trusted live-flow model bundle."""

    model_path = Path(path)

    if not model_path.is_file():
        raise FileNotFoundError(
            f"Live ML model not found: {model_path}. "
            "Train a compatible live-flow model first."
        )

    return load_detector(model_path)


__all__ = [
    "SCHEMA",
    "FEATURES",
    "live_features",
    "pipeline",
    "metrics",
    "train_live",
    "load_detector",
    "predict_live",
    "validate_live_flows",
    "predict_realtime",
    "load_realtime_model",
]
