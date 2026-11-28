"""Homepage and lightweight local system status."""

from html import escape
import json
from pathlib import Path

import streamlit as st

from edunet.core import ARTIFACTS
from .navigation import navigate


MODULES = [
    (
        "analyzer",
        "▥",
        "Traffic Analyzer",
        "Upload benchmark network-flow datasets, explore traffic "
        "features, visualize patterns and examine model predictions.",
        "Open Traffic Analyzer",
        False,
    ),
    (
        "features",
        "⌕",
        "Feature Explorer",
        "Understand the meaning and importance of network-flow "
        "features used by intrusion detection models.",
        "Explore Features",
        False,
    ),
    (
        "simulator",
        "◇",
        "What-If Attack Simulator",
        "Experiment with traffic characteristics, study attack "
        "scenarios, watch videos and compare model predictions.",
        "Start Simulation",
        False,
    ),
    (
        "tree",
        "⑂",
        "Decision Tree Logic Inspector",
        "Explore how a trained Decision Tree evaluates feature "
        "thresholds and produces classification decisions.",
        "Inspect Decision Tree",
        False,
    ),
    (
        "live",
        "◎",
        "Real-Time Packet Capture",
        "Observe live network-flow metadata from an authorized "
        "interface, analyze packet statistics and export flows.",
        "Open Live Capture",
        False,
    ),
    (
        "live",
        "◈",
        "Real-Time ML Detection",
        "Explore separately trained live-flow models and learn "
        "how live detection differs from offline dataset analysis.",
        "View Live Detection",
        True,
    ),
]


def local_status(root, model_dir, live_path, capture=None):
    """Inspect file presence without deserializing model artifacts."""
    root = Path(root)
    model_dir = Path(model_dir)
    live_path = Path(live_path)

    expected = list(ARTIFACTS.values()) + ["metadata.json"]
    present = sum(
        (model_dir / name).is_file() for name in expected
    )

    metadata = {}
    metadata_issue = None
    metadata_path = model_dir / "metadata.json"

    if metadata_path.is_file():
        try:
            if metadata_path.stat().st_size > 1_000_000:
                raise ValueError("Metadata file is too large")

            metadata = json.loads(
                metadata_path.read_text(encoding="utf-8")
            )

            if not isinstance(metadata, dict):
                raise ValueError("Metadata must be a JSON object")

        except (OSError, UnicodeError, ValueError) as exc:
            metadata = {}
            metadata_issue = (
                f"Training metadata unavailable "
                f"({type(exc).__name__})"
            )

    features = metadata.get("features")
    valid_features = (
        isinstance(features, list)
        and all(isinstance(item, str) for item in features)
    )
    feature_count = len(features) if valid_features else None

    datasets = (
        set((root / "data").glob("*.csv"))
        | set(root.glob("UNSW*.csv"))
    )

    if capture is None:
        capture_status = "Not started in this session"
    elif capture.running:
        capture_status = "Running"
    elif capture.error:
        capture_status = "Stopped with an error"
    else:
        capture_status = "Stopped"

    return {
        "offline": f"{present}/{len(expected)} artifacts present",
        "live": (
            "Artifact present; validate in live module"
            if live_path.is_file()
            else "No live artifact found"
        ),
        "datasets": f"{len(datasets)} local CSV file(s)",
        "training": metadata.get("created_at") or "Not recorded",
        "features": (
            str(feature_count)
            if feature_count is not None
            else "Not recorded"
        ),
        "capture": capture_status,
        "metadata_issue": metadata_issue,
    }


def render_home(root, model_dir, live_path):
    """Render the landing page without loading ML models."""
    st.html(
        """
        <section class="edunet-hero"
                 aria-label="Welcome to EduNet-Sim">
            <div class="edunet-eyebrow">
                YOUR CYBERSECURITY LEARNING LAB
            </div>
            <h1>EduNet-Sim</h1>
            <h2>
                Learn Network Traffic. Understand Cyber Threats.
                Explore Intrusion Detection.
            </h2>
            <p>
                EduNet-Sim is an interactive cybersecurity education
                platform that enables students to explore network
                traffic characteristics, analyze intrusion detection
                models, simulate attack-related traffic scenarios,
                and observe network behavior using offline datasets
                and authorized real-time packet capture.
            </p>
        </section>
        """
    )

    left, right, _ = st.columns([1, 1.4, 2])

    with left:
        st.button(
            "Start Learning",
            key="hero-start",
            type="primary",
            width="stretch",
            on_click=navigate,
            args=("simulator",),
        )

    with right:
        st.button(
            "Explore Traffic Analyzer",
            key="hero-analyzer",
            width="stretch",
            on_click=navigate,
            args=("analyzer",),
        )

    st.caption(
        "Begin with a guided scenario, or bring a benchmark "
        "flow dataset to explore."
    )
    st.divider()

    st.subheader("Choose your next discovery")
    st.write(
        "Six ways to connect network concepts with practical observation."
    )

    for offset in (0, 3):
        columns = st.columns(3)

        for column, module in zip(
            columns, MODULES[offset:offset + 3]
        ):
            page, icon, title, description, action, focus = module
            suffix = "ml" if focus else "main"

            with column:
                with st.container(
                    border=True,
                    key=f"module-card-{page}-{suffix}",
                ):
                    st.html(
                        f'<div class="edunet-icon" aria-hidden="true">'
                        f"{escape(icon)}</div>"
                    )
                    st.markdown(f"### {title}")
                    st.html(
                        '<p class="edunet-card-description">'
                        f"{escape(description)}</p>"
                    )
                    st.button(
                        action,
                        key=f"open-{page}{'-ml' if focus else ''}",
                        width="stretch",
                        on_click=navigate,
                        args=(page, focus),
                    )

    st.subheader("How EduNet-Sim Works")

    steps = [
        (
            "Learn",
            "Understand network traffic and cybersecurity concepts.",
        ),
        (
            "Explore",
            "Inspect network-flow features and datasets.",
        ),
        (
            "Simulate",
            "Adjust traffic parameters in educational scenarios.",
        ),
        (
            "Analyze",
            "Compare machine-learning detection results.",
        ),
        (
            "Observe",
            "Capture authorized real-time traffic.",
        ),
        (
            "Evaluate",
            "Interpret results and model limitations.",
        ),
    ]

    workflow = "".join(
        '<div class="edunet-step">'
        f"<span>STEP {index:02d}</span>"
        f"<strong>{escape(title)}</strong>"
        f"<p>{escape(description)}</p>"
        "</div>"
        for index, (title, description) in enumerate(steps, 1)
    )
    st.html(
        '<div class="edunet-workflow" role="group" '
        f'aria-label="Learning workflow">{workflow}</div>'
    )

    st.subheader("Meet the Detection Engines")

    engines = [
        (
            "rf",
            "Random Forest",
            "An ensemble of decision trees that learns labeled "
            "traffic patterns.",
            "Compare model predictions and discuss generalization.",
            "analyzer",
            "Compare predictions",
        ),
        (
            "dt",
            "Decision Tree",
            "An interpretable classifier that follows learned "
            "feature thresholds.",
            "Trace the rules from a feature to a classification.",
            "tree",
            "Explore learned rules",
        ),
        (
            "iso",
            "Isolation Forest",
            "An unsupervised detector that identifies unusual "
            "feature patterns.",
            "Learn why unusual traffic is not necessarily an intrusion.",
            "live",
            "Explore live anomaly detection",
        ),
    ]

    for column, engine in zip(st.columns(3), engines):
        key, title, description, relevance, page, action = engine

        with column:
            with st.container(
                border=True, key=f"engine-card-{key}"
            ):
                st.markdown(f"### {title}")
                st.write(description)
                st.caption(relevance)
                st.markdown(
                    "**Offline:** supported with trained "
                    "UNSW-NB15 artifacts."
                )

                if key == "iso":
                    st.caption(
                        "Live: requires a separate trained capture-flow "
                        "baseline or labeled model."
                    )
                else:
                    st.caption(
                        "Live: requires a separate compatible labeled model."
                    )

                st.button(
                    action,
                    key=f"engine-open-{key}",
                    width="stretch",
                    on_click=navigate,
                    args=(page, page == "live"),
                )

    st.subheader("System Status")
    st.caption(
        "Local file presence is shown below. Compatibility is "
        "checked when a module loads its models."
    )

    try:
        status = local_status(
            root,
            model_dir,
            live_path,
            st.session_state.get("live_capture"),
        )

        with st.container(border=True):
            columns = st.columns(3)
            entries = [
                ("Offline models", status["offline"]),
                ("Live model", status["live"]),
                ("Datasets", status["datasets"]),
            ]

            for column, (label, value) in zip(columns, entries):
                column.markdown(f"**{label}**")
                column.write(value)

            st.divider()

            columns = st.columns(3)
            entries = [
                ("Last offline training (UTC)", status["training"]),
                ("Capture status", status["capture"]),
                ("Configured features", status["features"]),
            ]

            for column, (label, value) in zip(columns, entries):
                column.markdown(f"**{label}**")
                column.text(str(value))

        if status["metadata_issue"]:
            st.warning(status["metadata_issue"])

    except OSError as exc:
        st.warning(
            "Local status could not be inspected: "
            f"{type(exc).__name__}"
        )

    st.caption(
        "Built for learning. Model outputs are estimates; "
        "an anomaly is not a confirmed attack."
    )