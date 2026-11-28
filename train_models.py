"""Train reproducible EduNet-Sim engines on header-bearing UNSW-NB15 CSVs."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile

import joblib
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

from edunet.core import ARTIFACTS, FEATURES, binary_labels, prepare_features, read_csv


def train(paths, output_dir, encoding="latin1", test_size=0.2, seed=42):
    """Fit on a stratified training partition and evaluate a holdout."""
    frames = [read_csv(path, encoding) for path in paths]
    if not frames:
        raise ValueError("Supply at least one dataset.")
    features = [f for f in FEATURES if all(f in frame for frame in frames)]
    if not features:
        raise ValueError("No supported UNSW-NB15 flow features found in every input CSV.")
    for frame in frames:
        binary_labels(frame)
    combined = pd.concat(frames, ignore_index=True)
    labels = binary_labels(combined)
    values = prepare_features(combined, features)
    x_train, x_test, y_train, y_test = train_test_split(
        values, labels, test_size=test_size, stratify=labels, random_state=seed
    )

    scaler = StandardScaler().fit(x_train)
    train_scaled = scaler.transform(x_train)
    test_scaled = scaler.transform(x_test)
    engines = {
        "rf": RandomForestClassifier(n_estimators=100, random_state=seed, n_jobs=2),
        "dt": DecisionTreeClassifier(max_depth=10, random_state=seed),
        "iso": IsolationForest(contamination=0.1, random_state=seed, n_jobs=2),
    }
    metrics = {}
    for name, engine in engines.items():
        if name == "iso":
            engine.fit(train_scaled)
            predictions = (engine.predict(test_scaled) == -1).astype(int)
        else:
            engine.fit(train_scaled, y_train)
            predictions = engine.predict(test_scaled)
        metrics[name] = {
            "report": classification_report(
                y_test, predictions, output_dict=True, zero_division=0
            ),
            "confusion_matrix": confusion_matrix(
                y_test, predictions, labels=[0, 1]
            ).tolist(),
        }

    metadata = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "features": features,
        "seed": seed,
        "train_rows": len(x_train),
        "test_rows": len(x_test),
        "sklearn_version": sklearn.__version__,
        "metrics": metrics,
        "preprocessing": (
            "Numeric coercion; infinities and missing cells replaced with zero; "
            "StandardScaler fit on training rows only."
        ),
        "isolation_forest": (
            "Unsupervised fit on mixed training traffic; "
            "anomaly is not proof of an attack."
        ),
    }

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output_dir) as temporary:
        staged = Path(temporary)
        bundle = {**engines, "scaler": scaler, "features": features}
        for key, filename in ARTIFACTS.items():
            joblib.dump(bundle[key], staged / filename)
        (staged / "metadata.json").write_text(
            json.dumps(metadata, indent=2), encoding="utf-8"
        )
        for file in staged.iterdir():
            file.replace(output_dir / file.name)
    return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("datasets", nargs="+", type=Path)
    parser.add_argument("--output-dir", type=Path, default=Path("models"))
    parser.add_argument("--encoding", default="latin1")
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    if not 0 < args.test_size < 1:
        parser.error("--test-size must be between 0 and 1")
    try:
        result = train(args.datasets, args.output_dir, args.encoding, args.test_size, args.seed)
    except (OSError, ValueError, LookupError) as exc:
        print(f"Training failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
