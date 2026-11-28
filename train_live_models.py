
"""EduNet-Sim live-flow machine learning training CLI."""

import argparse
import json
import sys
from pathlib import Path

from edunet.live_ml import train_live


def main():
    parser = argparse.ArgumentParser(
        description="Train EduNet-Sim live-flow ML models"
    )

    parser.add_argument(
        "datasets",
        nargs="+",
        type=Path,
        help="Independent capture-session CSV files"
    )

    parser.add_argument(
        "--mode",
        choices=["baseline", "labeled"],
        default="baseline",
        help="Training mode"
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=Path("models/live/live_detector.joblib"),
        help="Full output model filename"
    )

    parser.add_argument(
        "--seed",
        type=int,
        default=42
    )

    args = parser.parse_args()

    try:
        for path in args.datasets:
            if not path.is_file():
                raise FileNotFoundError(
                    f"Dataset not found: {path}"
                )

            if path.stat().st_size == 0:
                raise ValueError(
                    f"Dataset is empty: {path}"
                )

        metadata = train_live(
            paths=args.datasets,
            output=args.output,
            mode=args.mode,
            seed=args.seed
        )

        print("Training completed successfully!")
        print(json.dumps(metadata, indent=2))
        print(f"Model saved to: {args.output}")

        return 0

    except (OSError, ValueError) as exc:
        print(f"Training failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
