"""Live-model UI for the existing capture fragment."""

from pathlib import Path
import time

import streamlit as st

from .live_ml import load_detector, predict_live


MODEL_PATH = (
    Path(__file__).resolve().parents[1]
    / "models"
    / "live"
    / "baseline.joblib"
)


@st.cache_resource
def cached_detector(path, modified_ns, size):
    return load_detector(path)


def render_live_detection(frame):
    st.subheader("Real-Time ML Detection")

    if not MODEL_PATH.is_file():
        st.info(
            "No separate live model yet. Export reviewed benign "
            "captures, then run train_live_models.py. "
            "Offline UNSW models are not used here."
        )
        return

    try:
        stat = MODEL_PATH.stat()

        bundle = cached_detector(
            str(MODEL_PATH),
            stat.st_mtime_ns,
            stat.st_size,
        )

        metadata = bundle["metadata"]

        st.caption(
            f"Model mode: {metadata['mode']} · "
            f"Trained: {metadata['created_utc']}"
        )

        if frame.empty:
            st.info(
                "Live model ready. Waiting for captured flows."
            )
            return

        started = time.perf_counter()
        results = predict_live(frame, bundle)
        latency_ms = (
            time.perf_counter() - started
        ) * 1000

    except Exception as exc:
        st.error(
            f"Live detection unavailable: "
            f"{type(exc).__name__}: {exc}"
        )
        return

    anomaly = results["IF result"].eq("Anomaly")
    flagged = anomaly.copy()

    has_classifiers = "RF result" in results
    columns = st.columns(3 if has_classifiers else 1)

    columns[0].metric(
        "IF anomalous flows",
        int(anomaly.sum()),
    )

    if has_classifiers:
        forest_flags = results["RF result"].eq("Attack-like")
        tree_flags = results["DT result"].eq("Attack-like")

        columns[1].metric(
            "RF attack-like flows",
            int(forest_flags.sum()),
        )

        columns[2].metric(
            "DT attack-like flows",
            int(tree_flags.sum()),
        )

        flagged |= forest_flags | tree_flags

    st.caption(
        f"Current snapshot inference: {latency_ms:.1f} ms "
        f"for {len(results)} retained flows. "
        "Counts are not cumulative alerts or accuracy."
    )

    st.warning(
        "Results are provisional for currently observed flows. "
        "Anomaly is not confirmed intrusion; within-baseline "
        "is not proof of safety. IF scores below zero are anomalous. "
        "Class-1 scores are not calibrated attack probabilities."
    )

    st.dataframe(
        results,
        use_container_width=True,
    )

    with st.expander("Current flagged flows"):
        st.dataframe(
            results.loc[flagged],
            use_container_width=True,
        )

    st.download_button(
        "Download live ML results",
        results.to_csv(index=False),
        "live_ml_results.csv",
        "text/csv",
        key="live_ml_export",
    )