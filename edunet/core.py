"""Shared UNSW-NB15 processing, artifact loading and inference for EduNet-Sim.

Only load joblib files produced by a trusted local training run.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import IO

import joblib
import numpy as np
import pandas as pd

FEATURES = [
    'dur', 'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate',
    'sttl', 'dttl', 'sload', 'dload', 'sloss', 'dloss',
    'sinpkt', 'dinpkt', 'sjit', 'djit', 'swin', 'stcpb',
    'dtcpb', 'dwin', 'tcprtt', 'synack', 'ackdat',
    'smean', 'dmean', 'trans_depth', 'response_body_len',
    'ct_srv_src', 'ct_state_ttl', 'ct_dst_ltm',
    'ct_src_dport_ltm', 'ct_dst_sport_ltm',
    'ct_dst_src_ltm', 'ct_src_ltm', 'ct_srv_dst',
    'is_ftp_login', 'ct_ftp_cmd', 'ct_flw_http_mthd',
    'is_sm_ips_ports',
]

ARTIFACTS = {
    'rf': 'rf.joblib',
    'dt': 'dt.joblib',
    'iso': 'iso.joblib',
    'scaler': 'scaler.joblib',
    'features': 'features.joblib',
}

_DESCRIPTION_OVERRIDES = {
    'dur': 'Connection duration (seconds)',
    'spkts': 'Packets sent by source',
    'dpkts': 'Packets sent by destination',
    'sbytes': 'Bytes sent by source',
    'dbytes': 'Bytes sent by destination',
    'rate': 'Connection packet rate',
    'sttl': 'Source time-to-live value',
    'dttl': 'Destination time-to-live value',
    'sload': 'Source throughput (bits per second)',
    'dload': 'Destination throughput (bits per second)',
    'sloss': 'Source packets lost or retransmitted',
    'dloss': 'Destination packets lost or retransmitted',
    'tcprtt': 'TCP round-trip time',
    'synack': 'TCP SYN-to-SYN/ACK interval',
    'ackdat': 'TCP SYN/ACK-to-ACK interval',
}
DESCRIPTIONS = {
    name: _DESCRIPTION_OVERRIDES.get(name, name.replace('_', ' ').capitalize() + ' (UNSW-NB15 flow feature)')
    for name in FEATURES
}


def read_csv(path, encoding='latin1'):
    """Read a local path or Streamlit-uploaded file with a header row."""
    if isinstance(path, (str, Path)):
        path = Path(path)
        if not path.is_file():
            raise FileNotFoundError(f'Dataset not found: {path}')
    else:
        if hasattr(path, 'seek'):
            path.seek(0)
    frame = pd.read_csv(path, encoding=encoding, low_memory=False)
    if frame.empty:
        raise ValueError('Dataset contains no data rows.')
    frame.columns = frame.columns.astype(str).str.strip().str.lower()
    if frame.columns.duplicated().any():
         raise ValueError('Column names must be unique after normalization.')
    return frame


def binary_labels(frame):
    """Return validated binary classification targets (0=normal, 1=attack)."""
    if 'label' not in frame.columns:
        raise ValueError("Dataset is missing the 'label' column.")
    labels = pd.to_numeric(frame['label'], errors='coerce')
    if labels.isna().any() or not labels.isin([0, 1]).all():
        raise ValueError("Every label must contain only 0 and 1.")
    return labels.astype(int)


def prepare_features(frame, features):
    """Numeric coercion, nonfinite/missing -> 0; preserves model feature order."""
    features = list(features)
    if not features or len(set(features)) != len(features):
        raise ValueError('Feature names must be nonempty and unique.')
    missing = [name for name in features if name not in frame.columns]
    if missing:
        raise ValueError('Missing required features: ' + ', '.join(missing))
    result = frame.loc[:, features].copy()
    for column in features:
        raw = result[column]
        converted = pd.to_numeric(raw, errors='coerce')
        # Missing values are permitted; a column of nonblank invalid strings is not.
        invalid = raw.notna() & raw.astype('string').str.strip().ne('') & converted.isna()
        if invalid.all() and len(raw) > 0:
             raise ValueError(
        f'No finite numeric values found for feature {column!r}.')
        result[column] = converted
    result = result.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    return result.astype('float64')


def load_bundle(output_dir='models'):
    """Read a complete, trusted local model artifact bundle and metadata."""
    output_dir = Path(output_dir)
    bundle = {}
    for key, filename in ARTIFACTS.items():
        artifact = output_dir / filename
        if not artifact.is_file():
            raise FileNotFoundError(f'Missing model artifact: {artifact}')
        bundle[key] = joblib.load(artifact)
    metadata_path = output_dir / 'metadata.json'
    if not metadata_path.is_file():
        raise FileNotFoundError(f'Missing training metadata: {metadata_path}')
    with metadata_path.open('r', encoding='utf-8') as f:
        bundle['metadata'] = json.load(f)
    bundle['features'] = list(bundle['features'])
    if not bundle['features'] or not all(isinstance(f, str) for f in bundle['features']):
        raise ValueError('Invalid stored feature list.')
    
    expected_features = len(bundle['features'])

    for key in ('rf', 'dt', 'iso', 'scaler'):
        estimator = bundle[key]
        actual_features = getattr(estimator, 'n_features_in_', None)

        if actual_features is None or actual_features != expected_features:
            raise ValueError(
                f"Model feature count mismatch for '{key}': "
                f"expected {expected_features}, got {actual_features}"
            )

    return bundle


def predict(frame, bundle):
    """Return one 0/1 verdict column per engine, indexed like the input flows."""
    features = bundle['features']
    values = prepare_features(frame, features)
    scaled = bundle['scaler'].transform(values)
    rf = np.asarray(bundle['rf'].predict(scaled), dtype=int)
    dt = np.asarray(bundle['dt'].predict(scaled), dtype=int)
    iso = (np.asarray(bundle['iso'].predict(scaled)) == -1).astype(int)
    return pd.DataFrame({
        'Random Forest verdict': rf,
        'Decision Tree verdict': dt,
        'Anomaly verdict': iso,
    }, index=frame.index)
