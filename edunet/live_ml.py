"""ML models for EduNet-Sim's observed live-flow schema."""

from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn

from sklearn.ensemble import (
    IsolationForest,
    RandomForestClassifier,
)
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from sklearn.tree import DecisionTreeClassifier


SCHEMA = "edunet-observed-flow-v1"

FEATURES = [
    "duration_seconds",
    "source_packets",
    "destination_packets",
    "source_ip_bytes",
    "destination_ip_bytes",
]


def live_features(frame):
    """Validate measured inputs without filling unavailable values."""
    missing = [name for name in FEATURES if name not in frame]

    if missing:
        raise ValueError(
            "Missing live features: " + ", ".join(missing)
        )

    values = (
        frame[FEATURES]
        .apply(pd.to_numeric, errors="coerce")
        .astype(float)
    )

    if (
        not np.isfinite(values.to_numpy()).all()
        or (values < 0).any().any()
    ):
        raise ValueError(
            "Live features must be finite, nonnegative numbers. "
            "No imputation is performed."
        )

    packet_count = (
        values["source_packets"]
        + values["destination_packets"]
    )

    if (packet_count < 1).any():
        raise ValueError(
            "Each flow must contain at least one observed packet."
        )

    return values


def pipeline(engine):
    """Keep training and inference preprocessing together."""
    return make_pipeline(
        FunctionTransformer(
            np.log1p,
            feature_names_out="one-to-one",
        ),
        StandardScaler(),
        engine,
    )


def metrics(labels, predictions, scores):
    tn, fp, fn, tp = confusion_matrix(
        labels,
        predictions,
        labels=[0, 1],
    ).ravel()

    return {
        "accuracy": float(accuracy_score(labels, predictions)),
        "precision": float(
            precision_score(labels, predictions, zero_division=0)
        ),
        "recall": float(
            recall_score(labels, predictions, zero_division=0)
        ),
        "f1": float(
            f1_score(labels, predictions, zero_division=0)
        ),
        "fpr": float(fp / (fp + tn)) if fp + tn else None,
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
        "roc_auc": (
            float(roc_auc_score(labels, scores))
            if len(np.unique(labels)) == 2
            else None
        ),
    }


def train_live(paths, output, mode="baseline", seed=42):
    output = Path(output)

    if output.exists():
        raise ValueError(
            "Output already exists. Choose a new model filename."
        )

    if mode not in ("baseline", "labeled"):
        raise ValueError("Mode must be baseline or labeled.")

    paths = [Path(path).resolve() for path in paths]

    if not paths or len(set(paths)) != len(paths):
        raise ValueError("Supply distinct capture CSV paths.")

    frames = []

    for session, path in enumerate(paths):
        frame = pd.read_csv(path)
        live_features(frame)

        if frame.empty:
            raise ValueError(f"Empty capture: {path.name}")

        # Each input file must represent an independent capture session.
        frame["_session"] = session
        frames.append(frame)

    data = pd.concat(frames, ignore_index=True)
    values = live_features(data)

    if len(values) < 50:
        raise ValueError(
            "Collect at least 50 flow rows. "
            "This minimum does not establish detection quality."
        )

    models = {}
    evaluation = {}

    if mode == "baseline":
        if "label" in data:
            labels = pd.to_numeric(data["label"], errors="coerce")

            if not labels.eq(0).all():
                raise ValueError(
                    "Baseline labels, when present, must all be "
                    "0 for reviewed benign traffic."
                )

        training_values = values.drop_duplicates()

        if len(training_values) < 50:
            raise ValueError(
                "Collect at least 50 distinct flow-feature rows "
                "for the baseline."
            )

        models["iso"] = pipeline(
            IsolationForest(
                n_estimators=200,
                contamination=0.02,
                random_state=seed,
                n_jobs=2,
            )
        ).fit(training_values)

        test_rows = 0

    else:
        if "label" not in data:
            raise ValueError(
                "Labeled mode needs a label column: "
                "0=benign, 1=known attack."
            )

        labels = pd.to_numeric(data["label"], errors="coerce")

        if (
            labels.isna().any()
            or not labels.isin([0, 1]).all()
            or labels.nunique() != 2
        ):
            raise ValueError(
                "Labels must contain both 0 and 1, "
                "with no missing values."
            )

        if len(paths) < 4:
            raise ValueError(
                "Use at least four separate capture sessions. "
                "Each input CSV is one session."
            )

        splitter = GroupShuffleSplit(
            n_splits=1,
            test_size=0.25,
            random_state=seed,
        )

        train_index, test_index = next(
            splitter.split(
                values,
                labels,
                data["_session"],
            )
        )

        training_values = values.iloc[train_index]
        test_values = values.iloc[test_index]
        training_labels = labels.iloc[train_index]
        test_labels = labels.iloc[test_index]

        if (
            training_labels.nunique() != 2
            or test_labels.nunique() != 2
        ):
            raise ValueError(
                "Both training and held-out sessions need both "
                "classes. Collect more independently labeled sessions."
            )

        normal_values = training_values.loc[
            training_labels.eq(0)
        ]

        if len(normal_values) < 20:
            raise ValueError(
                "At least 20 benign training rows are required "
                "for Isolation Forest."
            )

        engines = {
            "rf": RandomForestClassifier(
                n_estimators=200,
                class_weight="balanced",
                random_state=seed,
                n_jobs=2,
            ),
            "dt": DecisionTreeClassifier(
                max_depth=10,
                class_weight="balanced",
                random_state=seed,
            ),
        }

        for name, engine in engines.items():
            model = pipeline(engine).fit(
                training_values,
                training_labels,
            )

            models[name] = model

            evaluation[name] = metrics(
                test_labels,
                model.predict(test_values),
                model.predict_proba(test_values)[:, 1],
            )

        models["iso"] = pipeline(
            IsolationForest(
                n_estimators=200,
                contamination=0.02,
                random_state=seed,
                n_jobs=2,
            )
        ).fit(normal_values)

        evaluation["iso"] = metrics(
            test_labels,
            (
                models["iso"].predict(test_values) == -1
            ).astype(int),
            -models["iso"].decision_function(test_values),
        )

        test_rows = len(test_values)

    metadata = {
        "schema": SCHEMA,
        "features": FEATURES,
        "mode": mode,
        "seed": seed,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
        "training_rows": len(training_values),
        "heldout_rows": test_rows,
        "metrics": evaluation,
        "evaluation": (
            "Session-disjoint holdout"
            if mode == "labeled"
            else "No labeled evaluation performed"
        ),
        "isolation_forest": (
            "Fit on reviewed benign inputs. "
            "Contamination=0.02 is a training threshold setting, "
            "not attack probability."
        ),
    }

    bundle = {
        "metadata": metadata,
        "models": models,
    }

    output.parent.mkdir(parents=True, exist_ok=True)

    # Exclusive creation prevents overwriting an existing model.
    try:
        handle = output.open("xb")
    except FileExistsError:
        raise ValueError(
            "Output already exists. Choose a new model filename."
        ) from None

    try:
        with handle:
            joblib.dump(bundle, handle)
    except Exception:
        output.unlink(missing_ok=True)
        raise

    return metadata


def load_detector(path):
    # Only load files produced by your own trusted training process.
    bundle = joblib.load(path)
    metadata = bundle["metadata"]

    if (
        metadata.get("schema") != SCHEMA
        or metadata.get("features") != FEATURES
    ):
        raise ValueError(
            "Incompatible live-model schema. "
            "Do not use the offline UNSW bundle."
        )

    if metadata.get("sklearn_version") != sklearn.__version__:
        raise ValueError(
            "Use the training sklearn version, "
            "or retrain into a new file."
        )

    if metadata.get("mode") == "baseline":
        expected = {"iso"}
    elif metadata.get("mode") == "labeled":
        expected = {"rf", "dt", "iso"}
    else:
        expected = set()

    if not expected or set(bundle["models"]) != expected:
        raise ValueError("Incomplete live-model bundle.")

    for model in bundle["models"].values():
        if (
            getattr(model, "n_features_in_", None) != len(FEATURES)
            or list(
                getattr(model, "feature_names_in_", [])
            ) != FEATURES
        ):
            raise ValueError(
                "Live-model feature count/order mismatch."
            )

    return bundle


def predict_live(frame, bundle):
    values = live_features(frame)
    results = frame.copy()

    isolation = bundle["models"]["iso"]

    results["IF decision score"] = isolation.decision_function(
        values
    )

    results["IF result"] = np.where(
        results["IF decision score"] < 0,
        "Anomaly",
        "Within baseline",
    )

    for key, title in [("rf", "RF"), ("dt", "DT")]:
        if key in bundle["models"]:
            model = bundle["models"][key]

            results[f"{title} result"] = np.where(
                model.predict(values) == 1,
                "Attack-like",
                "Normal class",
            )

            results[f"{title} class-1 score"] = (
                model.predict_proba(values)[:, 1]
            )

    return results