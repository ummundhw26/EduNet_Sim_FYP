"""CSV exploration and explicit schema checks, independent of ML inference.

Column names and numeric types cannot establish equivalent units, measurement
semantics, or model generalization. No cross-dataset feature mapping is inferred.
"""
from io import BytesIO
from pathlib import Path

import numpy as np
import pandas as pd


def read_exploration_csv(payload, encoding="utf-8-sig", separator=","):
    """Read a header-bearing CSV without requiring a benchmark-specific schema."""
    if not payload:
        raise ValueError("The uploaded file is empty.")
    frame = pd.read_csv(BytesIO(payload), encoding=encoding, sep=separator, low_memory=False)
    if frame.empty:
        raise ValueError("Dataset contains no data rows.")
    columns = frame.columns.astype(str).str.strip().str.lower()
    if columns.duplicated().any():
        raise ValueError("Column names must be unique after trimming and lowercasing.")
    frame.columns = columns
    return frame


def column_summary(frame):
    """Report data quality without modifying or imputing the uploaded values."""
    return pd.DataFrame([
        {"Column": name, "Type": str(frame[name].dtype),
         "Missing cells": int(frame[name].isna().sum()),
         "Distinct values": int(frame[name].nunique(dropna=True))}
        for name in frame
    ])


def check_schema(frame, features):
    """Check required names and numeric usability; do not claim semantic equivalence."""
    features = list(features)
    if not features or not all(isinstance(name, str) for name in features) or len(set(features)) != len(features):
        raise ValueError("Stored model features must be nonempty, unique strings.")
    report = []
    for name in features:
        if name not in frame:
            report.append({"Feature": name, "Status": "Missing column", "Cells replaced by zero": None})
            continue
        numeric = pd.to_numeric(frame[name], errors="coerce")
        finite = np.isfinite(numeric.to_numpy(dtype=float, na_value=np.nan))
        report.append({"Feature": name,
                       "Status": "Numeric values available" if finite.any() else "No finite numeric values",
                       "Cells replaced by zero": int((~finite).sum())})
    table = pd.DataFrame(report)
    return bool(table["Status"].eq("Numeric values available").all()), table


def unsw_model_directory(base):
    """Prefer a dedicated UNSW directory while supporting existing models/ bundles."""
    base = Path(base)
    return base / "unsw" if (base / "unsw").is_dir() else base
