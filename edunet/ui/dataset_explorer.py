"""Universal CSV exploration with a separately gated UNSW-NB15 detection panel."""
import hashlib

import numpy as np
import pandas as pd
import plotly.express as px
import streamlit as st

from edunet.core import predict
from edunet.datasets import check_schema, column_summary, read_exploration_csv, unsw_model_directory
from .theme import style_figure


def render_exploration(frame):
    """Explore the data as supplied. Labels and numeric traffic fields are optional."""
    cols = st.columns(3)
    cols[0].metric("Dataset rows", f"{len(frame):,}")
    cols[1].metric("Dataset columns", len(frame.columns))
    cols[2].metric("Missing cells", f"{frame.isna().sum().sum():,}")
    preview, quality, charts = st.tabs(["Dataset preview", "Columns & statistics", "Explore charts"])
    with preview:
        st.dataframe(frame.head(1000), width="stretch")
        st.caption("Preview: first 1,000 rows. Headers are trimmed and lowercased; cell values are retained.")
    with quality:
        st.dataframe(column_summary(frame), hide_index=True, width="stretch")
        numeric = frame.select_dtypes(include="number").replace([np.inf, -np.inf], np.nan)
        if not numeric.empty:
            st.dataframe(numeric.describe().T, width="stretch")
            st.caption("Statistics exclude missing and infinite numeric values; uploaded data is unchanged.")
    with charts:
        st.caption("Charts use at most the first 5,000 rows, not the full dataset. No attack verdict is inferred.")
        sample = frame.head(5000)
        chart = st.selectbox("Chart type", ["Value distribution", "Numeric histogram", "Numeric trend"], key="dataset_chart")
        if chart == "Value distribution":
            name = st.selectbox("Column", list(frame.columns), key="dataset_category")
            counts = sample[name].astype("string").fillna("(missing)").value_counts().head(20)
            figure = px.bar(x=counts.index.tolist(), y=counts.values,
                            labels={"x": name, "y": "Rows"}, title="Top 20 values · chart sample")
        else:
            candidates = list(sample.select_dtypes(include="number").columns)
            if not candidates:
                st.info("This CSV has no numeric columns for this chart. Try Value distribution.")
                return
            name = st.selectbox("Numeric column", candidates, key="dataset_numeric")
            values = sample[name].replace([np.inf, -np.inf], np.nan)
            if not values.notna().any():
                st.info("The selected column has no finite values in the chart sample.")
                return
            if chart == "Numeric histogram":
                figure = px.histogram(x=values.dropna(), labels={"x": name}, title=f"Distribution of {name}")
            else:
                figure = px.line(x=list(range(len(values))), y=values,
                                 labels={"x": "Row order", "y": name}, title=f"{name} by row order")
                st.caption("Row order is not elapsed time. This chart does not assume timestamps are available.")
        st.plotly_chart(style_figure(figure), width="stretch")


def render_predictions(frame, verdicts):
    st.subheader("Multi-engine detection results")
    for col, name in zip(st.columns(3), verdicts):
        with col, st.container(border=True):
            st.metric(f"{name} — flagged flows", f"{int(verdicts[name].sum()):,}")
    st.caption("Supervised labels: Normal / Malicious. Isolation Forest: Normal / Anomaly. "
               "An anomaly is not a confirmed attack; predictions are not cross-dataset accuracy estimates.")
    engine = st.selectbox("Classification breakdown engine", list(verdicts), key="dataset_engine")
    positive = "Anomaly" if engine == "Anomaly verdict" else "Malicious"
    counts = verdicts[engine].map({0: "Normal", 1: positive}).value_counts().rename_axis("Classification").reset_index(name="Flows")
    figure = px.pie(counts, names="Classification", values="Flows", hole=.35, color="Classification",
                    color_discrete_map={"Normal": "#3D7563", positive: "#8B1720"})
    st.plotly_chart(style_figure(figure), width="stretch")
    # Preserve original columns and labels; avoid overwriting uploaded columns.
    output = frame.copy()
    for name in verdicts:
        target = name
        while target in output:
            target = "EduNet " + target
        output[target] = verdicts[name].map({0: "Normal", 1: "Anomaly" if name == "Anomaly verdict" else "Malicious"})
    st.dataframe(output.head(1000), width="stretch")
    st.download_button("Download predictions", output.to_csv(index=False).encode("utf-8"),
                       "edunet_predictions.csv", "text/csv")


def render_dataset_page(model_dir, loader, supplied_bundle=None):
    st.header("Dashboard & Traffic Analyzer")
    st.caption("Upload a network-traffic CSV to explore its features. Intrusion detection requires a compatible trained model.")
    with st.container(border=True, key="analyzer-upload"):
        st.subheader("01 · Bring your traffic dataset")
        st.caption("Any header-bearing CSV for exploration · labels optional · no model files required")
        encoding = st.selectbox("CSV encoding", ["utf-8-sig", "latin1", "cp1252"], key="dataset_encoding")
        delimiter = st.selectbox("CSV delimiter", ["Comma", "Semicolon", "Tab", "Pipe"], key="dataset_delimiter")
        uploaded = st.file_uploader("Network traffic CSV", type=["csv"])
        profile = st.selectbox("Analysis mode / model profile", ["Explore only", "UNSW-NB15"], key="dataset_profile")
        st.caption("CICIDS2017 and custom CSVs can be explored now. Their detection profiles need separately trained models.")
    if uploaded is None:
        st.session_state.pop("dataset_scan", None)
        st.info("Upload a CSV to explore rows, columns, data quality and charts.")
        if profile == "UNSW-NB15":
            st.info("The UNSW profile will check your saved model schema after you upload a CSV.")
        return
    payload = uploaded.getvalue()
    data_key = (hashlib.sha256(payload).hexdigest(), encoding, delimiter, profile)
    if st.session_state.get("dataset_input") != data_key:
        st.session_state["dataset_input"] = data_key
        st.session_state.pop("dataset_scan", None)
        st.session_state.pop("dataset_semantics", None)
    try:
        separator = {"Comma": ",", "Semicolon": ";", "Tab": "\t", "Pipe": "|"}[delimiter]
        frame = read_exploration_csv(payload, encoding, separator)
    except (ValueError, OSError, UnicodeError, LookupError) as exc:
        st.error(f"Unable to read CSV: {exc}. Check encoding, delimiter and header row.")
        return
    st.subheader("02 · Explore your dataset")
    render_exploration(frame)
    if profile == "Explore only":
        st.info("Exploration only: no models were loaded and no intrusion predictions were generated.")
        return
    st.subheader("03 · Check model compatibility")
    directory = unsw_model_directory(model_dir)
    try:
        signature = tuple((p.name, p.stat().st_mtime_ns, p.stat().st_size)
                          for p in sorted(directory.glob("*")) if p.is_file())
        bundle = supplied_bundle if supplied_bundle is not None else loader(str(directory), signature)
        ready, table = check_schema(frame, bundle["features"])
    except FileNotFoundError as exc:
        st.warning(f"{exc}. Train the UNSW detection engines to enable predictions. Exploration remains available.")
        st.code("python train_models.py data/UNSW_NB15_training-set.csv --output-dir models/unsw")
        return
    except Exception as exc:
        st.error(f"The UNSW model bundle could not be validated ({type(exc).__name__}). Exploration remains available.")
        return
    st.dataframe(table, hide_index=True, width="stretch")
    if not ready:
        st.warning("Prediction blocked: required features are missing or have no finite numeric values. "
                   "Use Explore only or a model trained for your dataset. Missing columns are never invented.")
    else:
        st.success("Required column names and numeric values match. This does not verify units or dataset equivalence.")
        replacements = int(table["Cells replaced by zero"].sum())
        if replacements:
            st.warning(f"The saved UNSW preprocessing will replace {replacements:,} missing, invalid or infinite cells with zero.")
    st.caption("This profile expects UNSW-NB15 feature definitions: duration in seconds, source/destination packet and byte counts, "
               "TTL, and throughput in bits/s where configured. Similar names in another dataset may mean different measurements. "
               "Headers alone cannot validate those meanings or model generalization.")
    confirmed = st.checkbox("I confirm these columns use UNSW-NB15 feature meanings and units.", key="dataset_semantics")
    allowed = ready and confirmed
    clicked = st.button("Analyze Traffic", key="dataset_analyze", type="primary", disabled=not allowed)
    if not allowed:
        st.session_state.pop("dataset_scan", None)
    scan_key = (data_key, str(directory), signature, tuple(bundle["features"]))
    if clicked and allowed:
        try:
            with st.spinner("Running three detection engines…"):
                verdicts = predict(frame, bundle)
            st.session_state["dataset_scan"] = (scan_key, verdicts)
        except (ValueError, KeyError, OSError, OverflowError) as exc:
            st.session_state.pop("dataset_scan", None)
            st.error(f"Prediction failed: {exc}")
    stored = st.session_state.get("dataset_scan")
    if allowed and stored is not None and stored[0] == scan_key:
        render_predictions(frame, stored[1])
