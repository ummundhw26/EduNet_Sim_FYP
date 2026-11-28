"""EduNet-Sim: educational UNSW-NB15 traffic analysis and model exploration.

This simulator changes model inputs; it does not perform attacks or capture live traffic.
Use joblib artifacts only from a trusted local training run.
"""
from __future__ import annotations

import os
from copy import deepcopy
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st
from sklearn.tree import export_text

from edunet.core import DESCRIPTIONS, load_bundle, predict, read_csv

ROOT = Path(__file__).resolve().parent
MODEL_DIR = Path(os.environ.get("EDUNET_MODEL_DIR", str(ROOT / "models"))).resolve()
ASSET_DIR = ROOT / "assets"

SCENARIOS = {
    "Custom": {
        "title": "Explore network traffic features",
        "summary": "Choose your own values to see how the trained models respond. This is feature simulation, not a real attack.",
        "steps": [
            "Review the network diagram and choose a traffic pattern.",
            "Change one or two sliders at a time.",
            "Compare the three model verdicts and record your observations.",
            "Explain why a model prediction alone is not proof of an attack.",
        ],
        "features": "dur, rate, spkts, dpkts, sbytes, dbytes, sttl, dttl",
        "video": None,
        "defaults": {},
    },
    "Port Scan": {
        "title": "Port scanning / reconnaissance",
        "summary": "Repeated connection probes can help discover a host's exposed services. A scan may create unusual packet-rate and response patterns, but a single aggregated flow cannot establish that a multi-port scan occurred.",
        "steps": [
            "In a controlled classroom lab, identify the designated scanning host and authorized target.",
            "Observe how multiple connection attempts differ from ordinary application traffic.",
            "Use the preset to explore short duration, higher packet rate, and asymmetric replies.",
            "Record Random Forest, Decision Tree, and Isolation Forest outputs and discuss false alarms.",
        ],
        "features": "rate, spkts, dpkts, dur, sttl",
        "video": "https://www.youtube.com/watch?v=Maec4f2gt2c",
        "defaults": {"dur": 1.0, "sbytes": 500, "dbytes": 200, "rate": 500.0, "sttl": 64, "dttl": 64, "spkts": 300, "dpkts": 50},
    },
    "DoS Burst": {
        "title": "High-rate traffic / DoS-like burst",
        "summary": "An unusually intense burst may affect service availability. High traffic can also be legitimate, such as a load test, so the context matters.",
        "steps": [
            "Identify the traffic source, lab server, and monitoring point in the diagram.",
            "Compare the burst preset with Custom values.",
            "Observe rate, packet count, and derived traffic load.",
            "Explain why a model alert does not prove the server was unavailable.",
        ],
        "features": "rate, spkts, sbytes, sload, dload, dur",
        "video": "https://www.youtube.com/watch?v=VBUxA_95KoY",
        "defaults": {"dur": 1.0, "sbytes": 200000, "dbytes": 5000, "rate": 10000.0, "sttl": 64, "dttl": 64, "spkts": 5000, "dpkts": 300},
    },
    "Suspicious TTL": {
        "title": "Unusual TTL values",
        "summary": "TTL varies across operating systems and network paths. It is one model feature, not a reliable standalone indicator of malicious traffic.",
        "steps": [
            "Review the source-to-destination network path.",
            "Change the source and destination TTL while leaving other values unchanged.",
            "Observe whether each model changes its prediction.",
            "Discuss legitimate causes of unusual TTL values.",
        ],
        "features": "sttl, dttl",
        "video": "https://www.youtube.com/watch?v=1QOn2-k39iU",
        "defaults": {"sttl": 32, "dttl": 64},
    },
    "Large Transfer": {
        "title": "Large data transfer / exfiltration-like pattern",
        "summary": "A large or asymmetric transfer may require investigation, but backups, file downloads, and synchronization can produce similar patterns.",
        "steps": [
            "Locate the sending host, gateway, and destination in the diagram.",
            "Increase source bytes while holding duration approximately constant.",
            "Compare the model decisions and explain changes in throughput.",
            "Identify benign explanations before treating the traffic as suspicious.",
        ],
        "features": "sbytes, dbytes, sload, dload, dur",
        "video": "https://www.youtube.com/watch?v=pJKFahkqMU8",
        "defaults": {"dur": 5.0, "sbytes": 5000000, "dbytes": 2000, "rate": 1000.0, "spkts": 5000, "dpkts": 100},
    },
}

BASE_VALUES = {
    "dur": 1.0, "sbytes": 1000, "dbytes": 2000, "rate": 10.0,
    "sttl": 64, "dttl": 64, "spkts": 10, "dpkts": 10,
}


@st.cache_resource
def load_assets(directory: str, artifact_signature: tuple):
    """Cache the trusted artifact bundle; file changes invalidate the cache key."""
    return load_bundle(Path(directory))


def display_verdicts(verdicts: pd.DataFrame):
    """Display verdicts for the first flow."""
    if verdicts.empty:
        st.info("There are no predictions to display.")
        return
    for column, name in zip(st.columns(3), verdicts.columns):
        flagged = bool(verdicts.iloc[0][name])
        status = ("Anomaly" if name == "Anomaly verdict" else "Malicious") if flagged else "Normal"
        column.metric(name, status, delta="Flagged" if flagged else "Normal",
                      delta_color="inverse" if flagged else "off")


def analyzer(bundle):
    st.header("Dashboard & Traffic Analyzer")
    st.caption("Upload a header-bearing UNSW-NB15 CSV. Predictions are educational estimates, not security decisions.")
    uploaded = st.file_uploader("Traffic CSV (latin1)", type=["csv"])
    if uploaded is None:
        st.info("Upload a CSV to analyze traffic. Ground-truth labels are optional for inference.")
        return
    try:
        frame = read_csv(uploaded)
        with st.spinner("Analyzing traffic…"):
            verdicts = predict(frame, bundle)
    except (ValueError, OSError, LookupError, KeyError) as exc:
        st.error(f"Unable to analyze this CSV: {exc}")
        return
    st.caption(f"Analyzed {len(frame):,} flows. Numeric preprocessing is applied as it was during model training.")
    for column, name in zip(st.columns(3), verdicts.columns):
        column.metric(f"{name} — flagged flows", f"{int(verdicts[name].sum()):,}")
    engine = st.selectbox("Classification breakdown engine", verdicts.columns)
    positive = "Anomaly" if engine == "Anomaly verdict" else "Malicious"
    counts = (verdicts[engine].map({0: "Normal", 1: positive}).value_counts()
              .rename_axis("Classification").reset_index(name="Flows"))
    figure = px.pie(counts, names="Classification", values="Flows", hole=0.35,
                    color="Classification",
                    color_discrete_map={"Normal": "#2a9d8f", positive: "#e76f51"})
    st.plotly_chart(figure, use_container_width=True)
    preview = frame.loc[:, bundle["features"]].copy()
    for name in verdicts:
        preview[name] = verdicts[name].map({0: "Normal", 1: "Anomaly" if name == "Anomaly verdict" else "Malicious"})
    st.subheader("Prediction preview")
    st.dataframe(preview.head(1000), use_container_width=True)
    st.caption("Preview shows up to 1,000 flows. Download includes all analyzed flows.")
    st.download_button("Download predictions", preview.to_csv(index=False).encode("utf-8"),
                       file_name="edunet_predictions.csv", mime="text/csv")


def inspection(bundle):
    st.header("Feature Inspection List")
    st.dataframe(pd.DataFrame([
        {"Index (zero-based)": i, "Feature": name,
         "Description": DESCRIPTIONS.get(name, "UNSW-NB15 flow feature")}
        for i, name in enumerate(bundle["features"])
    ]), hide_index=True, use_container_width=True)
    st.caption("This is the exact feature order used by the saved scaler and models.")


def render_attack_learning_content(scenario: str = "Custom"):
    """Render explanatory materials for a selected classroom scenario."""
    lesson = SCENARIOS[scenario]
    st.subheader(lesson["title"])
    st.write(lesson["summary"])
    st.markdown("**Student learning activity**")
    for i, step in enumerate(lesson["steps"], 1):
        st.markdown(f"{i}. {step}")
    st.markdown(f"**Features to observe:** `{lesson['features']}`")
    st.markdown("**Conceptual network diagram**")
    # The dashed connection represents traffic observation, not packet forwarding.
    
    
    diagrams = {
        "Custom": """
            digraph G {
                Student -> Gateway -> Server;
                Gateway -> IDS [style=dashed];
                Student [label="Student PC"];
                Gateway [label="Lab Gateway"];
                Server [label="Lab Server"];
                IDS [label="EduNet-Sim IDS"];
            }
        """,

        "Port Scan": """
            digraph G {
                Student -> Gateway [label="Connection Probes"];
                Gateway -> Server [label="Multiple Port Attempts"];
                Gateway -> IDS [style=dashed, label="Flow Observation"];
                Student [label="Authorized Student PC"];
                Gateway [label="Lab Switch"];
                Server [label="Target Server"];
                IDS [label="EduNet-Sim"];
            }
        """,

        "DoS Burst": """
            digraph G {
                Source -> Gateway [label="High-rate Traffic"];
                Gateway -> Server [label="Traffic Burst"];
                Gateway -> IDS [style=dashed, label="Flow Observation"];
                Source [label="Lab Traffic Generator"];
                Gateway [label="Gateway"];
                Server [label="Lab Web Server"];
                IDS [label="EduNet-Sim"];
            }
        """,

        "Suspicious TTL": """
            digraph G {
                Source -> Router1 [label="TTL"];
                Router1 -> Router2 [label="TTL Decrement"];
                Router2 -> Server;
                Router2 -> IDS [style=dashed];
                Source [label="Source Host"];
                Router1 [label="Router 1"];
                Router2 [label="Router 2"];
                Server [label="Lab Server"];
                IDS [label="EduNet-Sim"];
            }
        """,

        "Large Transfer": """
            digraph G {
                Host -> Gateway [label="Large Data Flow"];
                Gateway -> Server [label="Outbound Transfer"];
                Gateway -> IDS [style=dashed, label="Flow Observation"];
                Host [label="Internal Lab Host"];
                Gateway [label="Lab Gateway"];
                Server [label="Authorized Destination"];
                IDS [label="EduNet-Sim"];
            }
        """
    }

    graph_style = """
        graph [rankdir=LR, bgcolor="transparent", pad="0.3"];
        node [
            shape=box,
            style="rounded,filled",
            fillcolor="#1e293b",
            color="#38bdf8",
            fontcolor="#ffffff",
            penwidth=2
        ];
        edge [
            color="#38bdf8",
            fontcolor="#ffffff",
            penwidth=1.5
        ];
    """

    dot = diagrams.get(scenario, diagrams["Custom"])
    dot = dot.replace("{", "{\n" + graph_style, 1)

    st.graphviz_chart(dot, width="stretch")


    video = lesson["video"]

    if video:
        st.markdown("**Demonstration video**")

        if video.startswith(("https://", "http://")):
            st.video(video)
        else:
            video_path = ASSET_DIR / video

            if video_path.is_file():
                st.video(str(video_path))
            else:
                st.info(
                    f"Demonstration video not available yet: assets/{video}"
                )
            st.warning(
        "Presets are illustrative combinations of flow features. "
        "They do not execute attacks, and predictions do not establish malicious intent."
    )
    st.markdown(
        "**Student reflection:** Which features changed? "
        "Did the three models agree? "
        "What legitimate activity could produce similar traffic?"
    )


def simulator(bundle):
    st.header("What-If Attack Simulator")
    st.caption("Change traffic characteristics to observe model behavior. Unusual traffic can be legitimate, and attacks can resemble normal traffic.")
    preset = st.selectbox("Learning scenario / suggested preset", list(SCENARIOS), key="scenario_preset")
    with st.expander("Attack Learning Guide: Instructions, Network Diagram & Video", expanded=True):
        render_attack_learning_content(preset)

    defaults = {**BASE_VALUES, **SCENARIOS[preset]["defaults"]}
    st.subheader("Try the traffic feature sliders")
    st.caption("Selecting a different preset resets the sliders to that scenario's suggested starting values. You can then adjust them manually.")
    left, right = st.columns(2)
    with left:
        dur = st.slider("Duration (dur, seconds)", 0.0, 120.0,
                        float(defaults["dur"]), 0.01, key=f"dur_{preset}")
        sbytes = st.slider("Source bytes (sbytes)", 0, 10_000_000,
                           int(defaults["sbytes"]), 100, key=f"sbytes_{preset}")
        dbytes = st.slider("Destination bytes (dbytes)", 0, 10_000_000,
                           int(defaults["dbytes"]), 100, key=f"dbytes_{preset}")
        rate = st.slider("Transmission rate (rate, packets/s)", 0.0, 100_000.0,
                         float(defaults["rate"]), 1.0, key=f"rate_{preset}")
    with right:
        sttl = st.slider("Source TTL (sttl)", 0, 255, int(defaults["sttl"]), key=f"sttl_{preset}")
        dttl = st.slider("Destination TTL (dttl)", 0, 255, int(defaults["dttl"]), key=f"dttl_{preset}")
        spkts = st.slider("Source packets (spkts)", 0, 100_000,
                          int(defaults["spkts"]), key=f"spkts_{preset}")
        dpkts = st.slider("Destination packets (dpkts)", 0, 100_000,
                          int(defaults["dpkts"]), key=f"dpkts_{preset}")
    sload = 8.0 * sbytes / dur if dur > 0 else 0.0
    dload = 8.0 * dbytes / dur if dur > 0 else 0.0
    if dur == 0:
        st.info("At zero duration, derived throughput is set to zero to avoid division by zero.")
    st.write(f"Derived source load: {sload:,.2f} bits/s · destination load: {dload:,.2f} bits/s")
    values = dict(dur=dur, sbytes=sbytes, dbytes=dbytes, rate=rate, sttl=sttl,
                  dttl=dttl, spkts=spkts, dpkts=dpkts, sload=sload, dload=dload)
    # The training bundle may include many additional features beyond the sliders.
    sample = pd.DataFrame([{feature: values.get(feature, 0.0) for feature in bundle["features"]}])
    try:
        display_verdicts(predict(sample, bundle))
    except (ValueError, KeyError) as exc:
        st.error(f"Unable to simulate this input: {exc}")
    st.dataframe(sample, hide_index=True, use_container_width=True)
    st.caption("Load uses bytes × 8 / duration as an educational approximation. Unspecified features default to zero; such combinations may lie outside the training distribution.")


def decision_tree_rules(bundle, original_units=True):
    """Export all saved Decision Tree splits without changing the trained model."""
    tree = bundle["dt"]
    names = list(bundle["features"])
    if original_units:
        tree = deepcopy(tree)
        scaler = bundle["scaler"]
        # A split learned as z <= t means x <= t * scale + mean.
        for node_id, feature_index in enumerate(tree.tree_.feature):
            if feature_index >= 0:
                tree.tree_.threshold[node_id] = (
                    tree.tree_.threshold[node_id] * scaler.scale_[feature_index]
                    + scaler.mean_[feature_index]
                )
    return export_text(tree, feature_names=names, max_depth=tree.get_depth(), decimals=8)


def decision_tree_inspector(bundle):
    st.header("Decision Tree Logic Inspector")
    st.write("Follow indentation from root to leaf. Conditions on one path combine with AND; separate paths are alternatives (OR). Class 1 is flagged as Malicious, while class 0 is Normal.")
    selection = st.selectbox("Threshold units", ["Original feature units", "Standardized model units"])
    original = selection == "Original feature units"
    if original:
        st.caption("Original-unit thresholds reverse the fitted StandardScaler transformation. Rounded text thresholds can differ slightly at exact boundaries.")
    else:
        st.caption("Standardized thresholds are the values used internally by the trained model.")
    st.info("These rules are learned from training data, not universal attack signatures. An ML alert is not proof of an attack.")
    rules = decision_tree_rules(bundle, original)
    with st.expander("Explore complete Decision Tree rules", expanded=True):
        st.code(rules.strip(), language="text")
    st.download_button("Download displayed rules", rules.encode("utf-8"),
                       file_name="decision_tree_rules.txt", mime="text/plain")


def main():
    st.set_page_config(page_title="EduNet-Sim", page_icon="🛡️", layout="wide")
    st.title("EduNet-Sim")
    st.write("Explore network intrusion detection with supervised classifiers and anomaly detection.")
    pages = ["Dashboard & Traffic Analyzer", "Feature Inspection List",
             "What-If Attack Simulator", "Decision Tree Logic Inspector"]
    page = st.sidebar.radio("Modules", pages)
    st.sidebar.caption("Only load model artifacts from a trusted source. Never load uploaded pickle files.")
    try:
        signature = tuple((p.name, p.stat().st_mtime_ns, p.stat().st_size)
                          for p in sorted(MODEL_DIR.glob("*")) if p.is_file())
        bundle = load_assets(str(MODEL_DIR), signature)
    except FileNotFoundError as exc:
        st.warning(f"{exc}. Train the detection engines before using the dashboard.")
        st.code("python train_models.py data/UNSW_NB15_training-set.csv --output-dir models")
        return
    except Exception as exc:
        st.error(f"Model artifacts could not be loaded ({type(exc).__name__}). Retrain all artifacts together with compatible dependencies.")
        return
    st.sidebar.caption(f"Active features: {len(bundle['features'])}")
    if bundle.get("metadata"):
        with st.sidebar.expander("Training metadata & holdout results"):
            st.json(bundle["metadata"])
    {"Dashboard & Traffic Analyzer": analyzer,
     "Feature Inspection List": inspection,
     "What-If Attack Simulator": simulator,
     "Decision Tree Logic Inspector": decision_tree_inspector}[page](bundle)


if __name__ == "__main__":
    main()
