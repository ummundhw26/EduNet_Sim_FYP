"""Homepage routing and presentation regressions; no real packets are captured."""
import json
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

from edunet.core import ARTIFACTS, FEATURES
from edunet.ui.home import local_status
from train_models import train

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def ui_models(tmp_path_factory):
    root = tmp_path_factory.mktemp("ui-models")
    rng = np.random.default_rng(17)
    frame = pd.DataFrame(rng.uniform(1, 100, (80, len(FEATURES))), columns=FEATURES)
    frame["label"] = [0, 1] * 40
    path = root / "flows.csv"
    frame.to_csv(path, index=False)
    train([path], root / "models")
    return root / "models"


def run_app(monkeypatch, models):
    monkeypatch.setenv("EDUNET_MODEL_DIR", str(models))
    app = AppTest.from_file(ROOT / "app.py").run(timeout=30)
    assert not app.exception
    return app


def test_home_default_without_loading_models(monkeypatch, tmp_path):
    import edunet.core as core
    def forbidden(*args, **kwargs):
        pytest.fail("Home must not deserialize model artifacts")
    monkeypatch.setattr(core, "load_bundle", forbidden)
    app = run_app(monkeypatch, tmp_path)
    assert app.session_state["edunet_page"] == "home"
    assert app.button(key="hero-start")
    assert app.button(key="open-live-ml")
    assert not app.error
    assert any("0/6 artifacts" in entry.value for entry in list(app.markdown) + list(app.text))


@pytest.mark.parametrize("key,page,focus", [
    ("hero-start", "simulator", False),
    ("hero-analyzer", "analyzer", False),
    ("open-analyzer", "analyzer", False),
    ("open-features", "features", False),
    ("open-simulator", "simulator", False),
    ("open-tree", "tree", False),
    ("open-live", "live", False),
    ("open-live-ml", "live", True),
    ("engine-open-rf", "analyzer", False),
    ("engine-open-dt", "tree", False),
    ("engine-open-iso", "live", True),
])
def test_home_actions(monkeypatch, ui_models, key, page, focus):
    import edunet.realtime as realtime
    monkeypatch.setattr(realtime, "get_if_list", lambda: ["classroom-test-interface"])
    app = run_app(monkeypatch, ui_models)
    app.button(key=key).click().run(timeout=30)
    assert not app.exception
    assert not app.error
    assert app.session_state["edunet_page"] == page
    assert app.session_state["edunet_live_focus"] == focus
    if page == "live":
        assert any(b.label == "Start capture" for b in app.button)
        ml = next(e for e in app.expander if "Live ML Detection" in e.label)
        assert ml.proto.expanded == focus
    app.run()
    assert app.session_state["edunet_page"] == page
    app.sidebar.button(key="nav-home").click().run()
    assert app.session_state["edunet_page"] == "home"


def test_all_scenarios_keep_controls_and_diagrams(monkeypatch, ui_models):
    import app as application
    app = run_app(monkeypatch, ui_models)
    app.sidebar.button(key="nav-simulator").click().run()
    for scenario in application.SCENARIOS:
        app.selectbox(key="scenario_preset").set_value(scenario).run()
        assert not app.exception
        assert len(app.slider) == 8
        assert len(app.metric) == 3
        assert len(app.get("graphviz_chart")) == 1
        assert any("do not execute attacks" in warning.value for warning in app.warning)
        if application.SCENARIOS[scenario]["video"]:
            assert len(app.get("video")) == 1


def test_status_is_honest_and_tolerates_bad_metadata(tmp_path):
    models = tmp_path / "models"
    models.mkdir()
    live = models / "live" / "baseline.joblib"
    status = local_status(tmp_path, models, live)
    assert status["offline"] == "0/6 artifacts present"
    assert status["features"] == "Not recorded"
    for name in ARTIFACTS.values():
        (models / name).touch()  # Presence never implies compatibility.
    (models / "metadata.json").write_text(json.dumps({"features": ["dur"], "created_at": "2026-01-01T00:00:00+00:00"}))
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "traffic.csv").touch()
    status = local_status(tmp_path, models, live, SimpleNamespace(running=False, error=None))
    assert status["offline"] == "6/6 artifacts present"
    assert status["features"] == "1"
    assert status["datasets"] == "1 local CSV file(s)"
    assert status["capture"] == "Stopped"
    (models / "metadata.json").write_text("not json")
    assert local_status(tmp_path, models, live)["metadata_issue"]


def test_capture_backend_with_mock_sniff(monkeypatch):
    """Exercise the existing capture thread with local in-memory Scapy packets."""
    from scapy.all import IP, TCP
    import edunet.realtime as rt
    capture = rt.Capture()
    def sniff(**kwargs):
        a = IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=12345, dport=443)
        b = IP(src="192.0.2.2", dst="192.0.2.1") / TCP(sport=443, dport=12345)
        a.time, b.time = 1.0, 2.0
        kwargs["prn"](a)
        kwargs["prn"](b)
        capture.stop_event.set()
    monkeypatch.setattr(rt, "sniff", sniff)
    capture.start("mock-interface")
    capture.thread.join(timeout=3)
    capture.stop()
    frame, packets, evicted, expired = capture.snapshot()
    assert not capture.running
    assert capture.error is None
    assert packets == 2 and len(frame) == 1
    assert frame.iloc[0]["source_packets"] == 1
    assert frame.iloc[0]["destination_packets"] == 1
    assert evicted == expired == 0


def test_live_ui_loads_real_baseline(monkeypatch, tmp_path):
    from edunet.live_ml import train_live
    import edunet.live_ui as live_ui
    rng = np.random.default_rng(10)
    frame = pd.DataFrame({
        "duration_seconds": rng.uniform(.1, 10, 60),
        "source_packets": rng.integers(1, 30, 60),
        "destination_packets": rng.integers(1, 30, 60),
        "source_ip_bytes": rng.integers(40, 3000, 60),
        "destination_ip_bytes": rng.integers(40, 3000, 60),
    })
    csv = tmp_path / "capture.csv"
    model = tmp_path / "baseline.joblib"
    frame.to_csv(csv, index=False)
    train_live([csv], model)
    monkeypatch.setattr(live_ui, "MODEL_PATH", model)
    script = (
        "import pandas as pd\n"
        "from edunet.live_ui import render_live_detection\n"
        f"render_live_detection(pd.read_csv({str(csv)!r}))\n"
    )
    app = AppTest.from_string(script).run(timeout=30)
    assert not app.exception
    assert not app.error
    assert app.metric[0].label == "IF anomalous flows"
    assert len(app.dataframe[0].value) == 60
    assert any("not confirmed intrusion" in w.value for w in app.warning)
