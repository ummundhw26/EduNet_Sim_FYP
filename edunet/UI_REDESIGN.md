UI redesign audit and handoff
Source and backup
The supplied EduNet-Sim ZIP.zip was imported into the existing project checkout.
No pre-existing source files were overwritten; that checkout previously contained
only simulation. Uploaded bytecode/cache directories were excluded.
backups/original-ui.zip contains the original app, capture/live UI files, tests,
and README. The original full upload is also retained separately in the workspace.

The baseline suite completed successfully: 15 tests passed before UI changes.
Changed files
- app.py: Home-first routing, shared theme, analyzer sections, classified-flow
  styling, scenario control grouping, light Graphviz styling, session reflection
  notes, clearer tree threshold section. Existing inference calls, inputs,
  scenario presets, video paths, all tree rules and CSV exports remain present.
- edunet/ui/home.py: hero, two CTA actions, six module cards, six learning steps,
  three engine cards, and lightweight genuine status.
- edunet/ui/navigation.py: grouped sidebar actions, active-state highlighting,
  shared persistent navigation callbacks, live ML focus within the capture page.
- edunet/ui/theme.py and __init__.py: small presentation layer and Plotly theme.
- .streamlit/config.toml: native light palette configuration.
- edunet/realtime.py: capture configuration/monitoring headings, primary start
  action, retained-flow protocol chart, expandable live ML section. The Capture
  class (locking, thread, packet accounting, bounds and automatic stop) is unchanged.
- edunet/live_ui.py: consistent layout width and snapshot-inference explanation;
  model path, validation, inference and flagged-flow export are unchanged.
- tests/test_core.py: only navigation interactions changed to match Home-first
  grouped-button navigation; functional assertions remain intact.
- tests/test_ui.py: 16 additional checks including parameterized CTA/card routes,
  all scenarios, status, capture with mocked sniff, and actual live baseline UI.
- requirements.txt: runtime/test dependencies, absent from the supplied ZIP.
- README.md: setup, architecture, navigation, artifact names, live training paths,
  verification scope and limitations corrected to match this source.
Preservation checks
The following match the uploaded ZIP byte-for-byte:
edunet/core.py, edunet/live_ml.py, train_models.py, train_live_models.py,
realtime_ml.py, and tests/test_realtime_ml.py.
The AST of Capture matches the uploaded implementation.
No model parameters, training code, ML preprocessing, or capture-thread code changed.
Verification
- Syntax compilation completed successfully.
- Full suite: 31 passed (original 15 retained, 16 added).
- Live Streamlit server responded successfully; browser-rendered Home, routed to
  analyzer, and returned to Home.
- Headless Chromium checked desktop and mobile layouts and module action geometry.
- Original real fitting/persistence/CSV inference, tree export in both units, and
  live baseline/labeled model tests all passed using synthetic data.
- A separately trained synthetic baseline was loaded and scored through live UI.
Limitations and operator steps
No production datasets, trusted model artifacts, or media were supplied. Keep your
existing models/, data/, assets/, virtual environment and configuration secrets
when applying this source update. Actual model compatibility must be checked in
that existing environment. Do not use temporary synthetic models operationally.
Real interface packet capture and external videos were not exercised. Capture
behavior was checked with in-memory Scapy packets and a mocked sniff function.

The original live training CLI defaults to models/live/live_detector.joblib, while
the live UI loads models/live/baseline.joblib. Both are preserved. Train with an
explicit --output models/live/baseline.joblib to target the UI's existing path.
There are no uploaded student quiz files to preserve; the learning content present
in this version is the scenario-based simulator and reflection prompts.

For local use, retain your existing environment if it already supports the updated
Streamlit API. If updating dependencies, preserve the same versions for model
training and inference. Start Streamlit from the project folder for theme discovery.