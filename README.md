EduNet-Sim
Interactive Network Traffic Analysis and Real-Time Intrusion Detection System for Cybersecurity Education

EduNet-Sim combines UNSW-NB15 dataset analysis, feature exploration, classroom
simulations, learned Decision Tree rules, and authorized passive packet capture.
Model predictions support learning; they do not establish that an intrusion occurred.
Install and run
Use Python 3.11 or 3.12. From the project folder:
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux/macOS alternative:
# source .venv/bin/activate
python -m pip install -r requirements.txt
streamlit run app.py
Start from the project folder so Streamlit reads .streamlit/config.toml.
Home opens by default and works without datasets or trained models. Use the
same scikit-learn/dependency versions for training and inference. A compatible
working environment should be retained when copying this UI over existing models;
retrain into a separate directory if upgrading dependencies.
Interface and navigation
The warm red/cream light theme uses burgundy titles, white cards, off-white
backgrounds, and restrained peach/orange accents. Burgundy primary-button surfaces
keep white text readable; warm red supplies branding and CTA borders. Native
Streamlit controls, messages, and sidebar collapse controls remain available.

Sidebar navigation is grouped into Main, Learning, and Live Monitoring.
The active module persists across reruns. Home's Start Learning action opens the
What-If Attack Simulator; Explore Traffic Analyzer opens dataset analysis. All six
feature-card buttons and three engine-card buttons navigate to existing modules.
Real-Time ML Detection opens the capture module with its ML section expanded;
it does not create a duplicate capture process or page.

Home includes a responsive six-step learning workflow, engine explanations, and a
lightweight status panel. Status is derived from local artifact presence, JSON
metadata, local CSV presence, and the current session's capture object. File presence
is explicitly different from successful model validation. Home never deserializes
models, invents live statistics, or assumes RF/DT live models exist.

Presentation helpers live in edunet/ui/:
- theme.py: a small CSS layer using custom classes and explicit Streamlit keys,
  plus Plotly palette/layout styling.
- navigation.py: grouped native Streamlit buttons and persistent routing.
- home.py: homepage content and lightweight system status.
Modules
- Dashboard & Traffic Analyzer: Latin1 CSV uploader, three flagged-flow counts,
  selectable classification chart, 1,000-row preview, and full prediction export.
  Normal and Malicious/Anomaly labels accompany the chart colors.
- Feature Inspection List: exact saved feature order and educational definitions.
- What-If Attack Simulator: Custom, Port Scan, DoS Burst, Suspicious TTL, and Large
  Transfer scenarios; preserved Graphviz topologies and video support; timing, byte,
  rate, TTL, and packet sliders; derived throughput and three engine verdicts.
  Reflection notes are session-only. Sliders change model inputs and never execute
  real attacks. Unspecified model features default to zero as before.
- Decision Tree Logic Inspector: complete learned rules, original-unit and
  standardized-unit thresholds, and text download. Original-unit conversion operates
  on a copy and does not mutate the saved model.
- Real-Time Packet Capture: interface selection, authorization, Start/Stop,
  five-minute automatic stop, packet/flow counters, retained-flow protocol chart,
  snapshot table and CSV export. Capture implementation and thread locking are
  unchanged. Windows capture requires Npcap; Linux requires appropriate capture
  permissions. Only capture traffic you are authorized to observe.
- Real-Time ML Detection: a separate capture-flow model loaded within the live
  module. Baseline mode uses Isolation Forest only. RF/DT verdicts appear only with
  a separately trained, compatible labeled bundle. Inference remains separate from
  capture. Scores/counts are not calibrated attack probabilities or accuracy.
YouTube availability requires network access and depends on the external provider.
Local video support reads files from assets/; the supplied source ZIP included no
media files. A missing local video displays guidance instead of breaking the page.
Offline training and CSV contract
Obtain header-bearing UNSW-NB15 data from its official distributor and place it
in data/. Datasets and trained models are not included in this source delivery.
python train_models.py data/UNSW_NB15_training-set.csv --output-dir models
python train_models.py data/part1.csv data/part2.csv --output-dir models
Training requires binary label values (0=normal, 1=attack). Column names are
stripped/lowercased. Features are chosen from edunet.core.FEATURES in its original
order, using columns shared across inputs. Inference needs those same columns;
extra columns and labels are optional. The original numeric coercion, missing/Inf
replacement with zero, and training-only StandardScaler fitting are preserved.

Artifacts are rf.joblib, dt.joblib, iso.joblib, scaler.joblib,
features.joblib, and metadata.json. EDUNET_MODEL_DIR overrides the default
models/ beside app.py. The JSON records training time/features/holdout metrics.
Train/holdout splitting and all estimator parameters are unchanged by this redesign.
Keep independent evaluation data separate; holdout results are not benchmark claims.

Only load trusted local joblib artifacts: deserialization can execute code. Do not
replace a served model bundle while it is in use. Stop serving, replace the complete
bundle, and restart. No pickle/model uploader is provided.
Live model training
Offline UNSW-NB15 artifacts must not be used on the live capture schema.
Export reviewed benign flows and train the file actually loaded by live_ui.py:
python train_live_models.py data/benign_session.csv --mode baseline --output models/live/baseline.joblib
The original training CLI default output is models/live/live_detector.joblib,
whereas the original UI reads models/live/baseline.joblib. This redesign preserves
both paths; pass --output as above. Existing output files are never overwritten by
the live training code; use a new path or manage existing trusted artifacts yourself.
Labeled mode requires at least four independent sessions, each CSV representing one
session, with both classes in training and held-out sessions. See --help.
A baseline has no labeled accuracy evaluation. An anomaly is not a confirmed attack.
Validation and backup
python -m compileall -q app.py edunet tests
python -m pytest -q
Before redesign: 15/15 original tests passed. After redesign: 31 tests passed,
including the original 15 with only routing interactions updated, plus homepage
buttons, all scenarios, honest status, capture-thread operation using mocked sniff,
and real baseline training/loading/inference through the live UI. Tests use synthetic
flows, not the user's production models or dataset. Desktop/mobile Chromium checks
verified Home rendering, analyzer routing, all six actions, and no page-width overflow.
No real network capture was started, no external videos were verified, and real
UNSW-NB15 detection accuracy was not measured. A dependency deprecation warning from
the environment's pytest plugin does not affect the passing tests.

backups/original-ui.zip preserves the uploaded app, UI/capture files, original tests,
and README. UI_REDESIGN.md lists the changes and verification scope.
For a public deployment, supply appropriate authentication, TLS, traffic-data
retention controls, and upload limits. This project was verified as a local
educational application, not a production monitoring deployment.