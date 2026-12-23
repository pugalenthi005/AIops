"""Isolated integration tests for dashboard.py predictive monitoring panel (Milestone 4b)."""
from __future__ import annotations

import hashlib
import inspect
import re
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import dashboard  # noqa: E402
import db as lab_db  # noqa: E402
import predictor  # noqa: E402


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _init_temp_schema(db_path: Path) -> None:
    """Create the real lab schema in an isolated temp SQLite file via db.py."""
    for name in ("init_db", "ensure_schema", "initialize_db"):
        fn = getattr(lab_db, name, None)
        if callable(fn):
            sig = inspect.signature(fn)
            params = list(sig.parameters.values())
            if params and "conn" in params[0].name.lower():
                conn = sqlite3.connect(str(db_path))
                try:
                    fn(conn)
                    conn.commit()
                finally:
                    conn.close()
            else:
                res = fn(str(db_path))
                if isinstance(res, sqlite3.Connection):
                    res.commit()
                    res.close()
            return
    available = [
        name for name, obj in vars(lab_db).items()
        if callable(obj) and not name.startswith("__")
    ]
    raise RuntimeError(
        f"Could not locate schema initializer in db.py; callables: {available}"
    )


def _insert_telemetry(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    device_profile: str,
    ts: float,
    cpu: float,
    ram: float = 40.0,
    disk: float = 50.0,
    temp: float = 55.0,
    seq: int = 1,
    session_id: str = "sess-1",
    boot_id: str = "boot-1",
    source: str = "agent",
    is_delayed: int = 0,
    delay_reason: str | None = None,
    send_delay_s: float = 0.0,
) -> None:
    if is_delayed == 0 and delay_reason is not None:
        raise ValueError("Non-delayed telemetry rows must use delay_reason=None.")
    conn.execute(
        """
        INSERT INTO telemetry (
            received_at, collected_at, send_delay_s, is_delayed, delay_reason,
            device_id, device_profile, source, boot_id, session_id, seq,
            device_uptime_s, cpu, ram, disk, disk_path, temp, rx, tx, payload_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ts, ts, send_delay_s, is_delayed, delay_reason,
            device_id, device_profile, source, boot_id, session_id, seq,
            100.0 + seq * 5.0, cpu, ram, disk, "/", temp, 100.0, 100.0,
            f"sys-{device_id}-{session_id}-{seq}-{ts:.6f}",
        ),
    )


def _insert_hardware(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    target_device_id: str,
    ts: float,
    surface: float | None,
    sensor_ok: int = 1,
    device_profile: str = "laptop_rehearsal",
    source: str = "serial_bridge",
    seq: int = 1,
    session_id: str = "sess-hw-1",
    boot_id: str = "boot-hw-1",
    is_delayed: int = 0,
    delay_reason: str | None = None,
    send_delay_s: float = 0.0,
) -> None:
    if is_delayed == 0 and delay_reason is not None:
        raise ValueError("Non-delayed hardware rows must use delay_reason=None.")
    if sensor_ok == 1:
        if surface is None:
            raise ValueError("Connected hardware row (sensor_ok=1) requires numeric surface.")
        raw_status = "ok"
    else:
        if surface is not None:
            raise ValueError("Disconnected hardware row (sensor_ok=0) must use surface=None.")
        raw_status = "sensor_disconnected"

    conn.execute(
        """
        INSERT INTO hardware_telemetry (
            received_at, collected_at, send_delay_s, is_delayed, delay_reason,
            device_id, target_device_id, device_profile, source, boot_id,
            session_id, seq, device_uptime_s, surface, sensor_ok,
            voltage, current, raw_status, payload_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ts, ts, send_delay_s, is_delayed, delay_reason,
            device_id, target_device_id, device_profile, source, boot_id,
            session_id, seq, 100.0 + seq * 5.0, surface, sensor_ok,
            5.0, 0.1, raw_status,
            f"hw-{device_id}-{target_device_id}-{session_id}-{seq}-{ts:.6f}",
        ),
    )


class _ExplodingStr:
    def __str__(self) -> str:
        raise RuntimeError("status __str__ exploded")


class TestDashboardPredictions(unittest.TestCase):
    live_db = ROOT / "data" / "monitor.db"
    pred_file = ROOT / "predictor.py"
    db_py_file = ROOT / "db.py"
    live_db_hash_before: str | None = None
    pred_hash_before: str | None = None
    db_py_hash_before: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.live_db_hash_before = _sha256(cls.live_db) if cls.live_db.exists() else None
        cls.pred_hash_before = _sha256(cls.pred_file)
        cls.db_py_hash_before = _sha256(cls.db_py_file)

    @classmethod
    def tearDownClass(cls) -> None:
        assert _sha256(cls.pred_file) == cls.pred_hash_before, "predictor.py was modified!"
        assert _sha256(cls.db_py_file) == cls.db_py_hash_before, "db.py was modified!"
        if cls.live_db_hash_before is None:
            assert not cls.live_db.exists(), "data/monitor.db was unexpectedly created!"
        else:
            assert cls.live_db.exists(), "data/monitor.db was removed!"
            assert _sha256(cls.live_db) == cls.live_db_hash_before, "data/monitor.db was modified!"

    def _build_populated_db(self, db_path: Path) -> None:
        _init_temp_schema(db_path)
        now = time.time()
        conn = sqlite3.connect(str(db_path))
        try:
            # laptop-01 (laptop_rehearsal): rising CPU & rising ESP32 surface temp -> WARNING
            for i in range(9):
                t = now - (40.0 - i * 5.0)
                _insert_telemetry(
                    conn,
                    device_id="laptop-01",
                    device_profile="laptop_rehearsal",
                    source="agent",
                    ts=t,
                    cpu=50.0 + i * 3.0,
                    seq=i + 1,
                )
                _insert_hardware(
                    conn,
                    device_id="esp32-01",
                    target_device_id="laptop-01",
                    source="serial_bridge",
                    ts=t,
                    surface=38.0 + i * 0.6,
                    sensor_ok=1,
                    seq=i + 1,
                )
            # pi4-01 (pi4_prod): flat CPU -> STABLE_OR_FALLING, no linked ESP32 sensor
            for i in range(9):
                t = now - (40.0 - i * 5.0)
                _insert_telemetry(
                    conn,
                    device_id="pi4-01",
                    device_profile="pi4_prod",
                    source="agent",
                    ts=t,
                    cpu=40.0,
                    boot_id="boot-pi",
                    session_id="sess-pi",
                    seq=i + 1,
                )
            conn.commit()
        finally:
            conn.close()

    def _make_client(self, db_path: Path):
        app = dashboard.create_app(
            db_path=db_path,
            api_url="http://127.0.0.1:59999",
            data_mode="experimental",
        )
        app.config["TESTING"] = True
        return app.test_client()

    def test_api_dashboard_includes_predictions_and_baseline_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "test.db"
            self._build_populated_db(db_path)
            client = self._make_client(db_path)
            resp = client.get("/api/dashboard?device=laptop-01&window=1h")
            self.assertEqual(resp.status_code, 200)
            data = resp.get_json()

            for key in ("latest_system", "latest_hardware", "tickets", "notifications", "health"):
                self.assertIn(key, data)

            pred = data["predictions"]
            self.assertTrue(pred["available"])
            self.assertIsNone(pred["error"])
            self.assertEqual(pred["model_id"], "ols_linear_v1_baseline")
            self.assertIn("preliminary predictive baseline", pred["model_label"].lower())
            self.assertEqual(pred["confidence_status"], "UNVALIDATED_PRELIMINARY_HEURISTIC")
            self.assertEqual(pred["dataset_kind"], "UNKNOWN")
            self.assertFalse(pred["thresholds"]["runtime_verified"])
            self.assertIn("UNVERIFIED", pred["thresholds"]["verification_status"])
            self.assertTrue(pred["thresholds"]["warning"])

            cpu = pred["metrics"]["cpu"]
            self.assertEqual(cpu["status"], "WARNING")
            self.assertEqual(cpu["status_group"], "warning")
            self.assertEqual(cpu["trend"], "RISING")
            self.assertEqual(cpu["eta_display_kind"], "ACTIONABLE")
            self.assertIsNotNone(cpu["display_eta_s"])
            self.assertGreater(cpu["display_eta_s"], 0.0)
            self.assertLess(cpu["display_eta_s"], 30.0)

    def test_disconnected_sensor_fixture_suppresses_prediction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "disc.db"
            _init_temp_schema(db_path)
            now = time.time()
            conn = sqlite3.connect(str(db_path))
            try:
                for i in range(9):
                    t = now - (40.0 - i * 5.0)
                    _insert_telemetry(
                        conn,
                        device_id="laptop-01",
                        device_profile="laptop_rehearsal",
                        source="agent",
                        ts=t,
                        cpu=45.0,
                        seq=i + 1,
                    )
                for i in range(8):
                    t = now - (40.0 - i * 5.0)
                    _insert_hardware(
                        conn,
                        device_id="esp32-01",
                        target_device_id="laptop-01",
                        source="serial_bridge",
                        ts=t,
                        surface=38.0 + i * 0.6,
                        sensor_ok=1,
                        seq=i + 1,
                    )
                _insert_hardware(
                    conn,
                    device_id="esp32-01",
                    target_device_id="laptop-01",
                    source="serial_bridge",
                    ts=now,
                    surface=None,
                    sensor_ok=0,
                    seq=9,
                )
                conn.commit()
                row = conn.execute(
                    "SELECT source, raw_status, surface, delay_reason FROM hardware_telemetry "
                    "WHERE sensor_ok = 0"
                ).fetchone()
                self.assertEqual(row, ("serial_bridge", "sensor_disconnected", None, None))
            finally:
                conn.close()

            client = self._make_client(db_path)
            resp = client.get("/api/dashboard?device=laptop-01&window=1h")
            self.assertEqual(resp.status_code, 200)
            st = resp.get_json()["predictions"]["metrics"]["surface_temp"]
            self.assertEqual(st["status"], "SENSOR_DISCONNECTED")
            self.assertEqual(st["status_group"], "stale")
            self.assertEqual(st["eta_display_kind"], "SUPPRESSED")
            self.assertIsNone(st["display_eta_s"])

    def test_symmetric_slope_deadband_and_eta_display_gating(self) -> None:
        self.assertEqual(dashboard._classify_prediction_trend(0.05, 0.05), "RISING")
        self.assertEqual(dashboard._classify_prediction_trend(-0.05, 0.05), "FALLING")
        self.assertEqual(dashboard._classify_prediction_trend(0.049, 0.05), "STABLE")
        self.assertEqual(dashboard._classify_prediction_trend(-0.049, 0.05), "STABLE")
        self.assertEqual(dashboard._classify_prediction_trend(0.0, 0.05), "STABLE")
        self.assertEqual(dashboard._classify_prediction_trend(None, 0.05), "UNKNOWN")
        self.assertEqual(dashboard._classify_prediction_trend(float("nan"), 0.05), "UNKNOWN")
        self.assertEqual(dashboard._classify_prediction_trend(10**400, 0.05), "UNKNOWN")

        raw = {
            "available": True,
            "error": None,
            "device_id": "laptop-01",
            "thresholds": {"source": "x", "explicitly_supplied": False, "runtime_verified": False},
            "metrics": {
                "warn": {"status": "WARNING", "slope": 0.5, "min_slope_per_s": 0.05, "eta_s": 20.0},
                "hz": {"status": "OUT_OF_HORIZON", "slope": 0.1, "min_slope_per_s": 0.05, "eta_s": 300.0},
                "exc": {"status": "ALREADY_EXCEEDED", "slope": 0.2, "min_slope_per_s": 0.05, "eta_s": None},
                "noise": {"status": "LOW_CONFIDENCE_NOISE", "slope": 0.5, "min_slope_per_s": 0.05, "eta_s": 46.47},
                "nonpos": {"status": "NON_POSITIVE_ETA", "slope": 0.4, "min_slope_per_s": 0.05, "eta_s": -1.0},
                "stale": {"status": "STALE_DATA", "slope": None, "min_slope_per_s": 0.05, "eta_s": None},
                "disc": {"status": "SENSOR_DISCONNECTED", "slope": None, "min_slope_per_s": 0.05, "eta_s": None},
                "insuff": {"status": "INSUFFICIENT_DATA", "slope": None, "min_slope_per_s": 0.05, "eta_s": None},
                "fall": {"status": "STABLE_OR_FALLING", "slope": -0.3, "min_slope_per_s": 0.05, "eta_s": None},
            },
        }
        out = dashboard._enrich_predictions(raw, db_provenance="EXPERIMENTAL")
        m = out["metrics"]

        self.assertEqual(m["warn"]["eta_display_kind"], "ACTIONABLE")
        self.assertEqual(m["warn"]["display_eta_s"], 20.0)
        self.assertEqual(m["warn"]["status_group"], "warning")

        self.assertEqual(m["hz"]["eta_display_kind"], "OUT_OF_HORIZON")
        self.assertEqual(m["hz"]["display_eta_s"], 300.0)
        self.assertEqual(m["hz"]["status_group"], "horizon")

        self.assertEqual(m["exc"]["eta_display_kind"], "ALREADY_EXCEEDED")
        self.assertIsNone(m["exc"]["display_eta_s"])
        self.assertEqual(m["exc"]["status_group"], "exceeded")

        for suppressed_key in ("noise", "nonpos", "stale", "disc", "insuff", "fall"):
            self.assertEqual(m[suppressed_key]["eta_display_kind"], "SUPPRESSED")
            self.assertIsNone(m[suppressed_key]["display_eta_s"])

        self.assertEqual(m["stale"]["status_group"], "stale")
        self.assertEqual(m["disc"]["status_group"], "stale")
        self.assertEqual(m["insuff"]["status_group"], "insufficient")
        self.assertEqual(m["noise"]["status_group"], "neutral")
        self.assertEqual(m["fall"]["trend"], "FALLING")

    def test_device_filtering_and_no_device_selected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "multi.db"
            self._build_populated_db(db_path)
            client = self._make_client(db_path)

            r_lap = client.get("/api/dashboard?device=laptop-01&window=1h").get_json()
            self.assertEqual(r_lap["predictions"]["device_id"], "laptop-01")
            self.assertEqual(r_lap["predictions"]["metrics"]["cpu"]["status"], "WARNING")
            self.assertEqual(r_lap["predictions"]["metrics"]["surface_temp"]["status"], "WARNING")

            r_pi = client.get("/api/dashboard?device=pi4-01&window=1h").get_json()
            self.assertEqual(r_pi["predictions"]["device_id"], "pi4-01")
            self.assertEqual(r_pi["predictions"]["metrics"]["cpu"]["status"], "STABLE_OR_FALLING")
            self.assertEqual(r_pi["predictions"]["metrics"]["cpu"]["trend"], "STABLE")
            self.assertEqual(r_pi["predictions"]["metrics"]["surface_temp"]["status"], "NO_DATA")
            self.assertEqual(r_pi["predictions"]["metrics"]["surface_temp"]["status_group"], "stale")

            empty_db = Path(td) / "empty.db"
            _init_temp_schema(empty_db)
            empty_client = self._make_client(empty_db)
            r_empty = empty_client.get("/api/dashboard")
            self.assertEqual(r_empty.status_code, 200)
            p_empty = r_empty.get_json()["predictions"]
            self.assertFalse(p_empty["available"])
            self.assertEqual(p_empty["error"], "no_device_selected")
            self.assertEqual(p_empty["metrics"], {})

    def test_predictor_exception_and_malformed_responses_return_200(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "iso.db"
            self._build_populated_db(db_path)
            client = self._make_client(db_path)

            # 1) Predictor call raises
            with mock.patch.object(
                predictor, "safe_forecast_device_from_db", side_effect=RuntimeError("simulated boom")
            ):
                resp = client.get("/api/dashboard?device=laptop-01&window=1h")
            self.assertEqual(resp.status_code, 200)
            data = resp.get_json()
            self.assertFalse(data["predictions"]["available"])
            self.assertIn("simulated boom", data["predictions"]["error"])
            self.assertIsNotNone(data["latest_system"])
            self.assertIn("tickets", data)
            self.assertIn("notifications", data)

            # 2) Non-dict return value
            with mock.patch.object(
                predictor, "safe_forecast_device_from_db", return_value="not-a-dict"
            ):
                resp2 = client.get("/api/dashboard?device=laptop-01&window=1h")
            self.assertEqual(resp2.status_code, 200)
            data2 = resp2.get_json()
            self.assertFalse(data2["predictions"]["available"])
            self.assertIn("invalid_predictor_return_type", data2["predictions"]["error"])
            self.assertIsNotNone(data2["latest_system"])

            # 3) Malformed metrics & active_warnings inside dict response
            malformed_payloads = [
                ({"available": True, "metrics": "bad-metrics"}, "invalid_predictor_metrics_payload"),
                (
                    {"available": True, "active_warnings": 123, "metrics": {}},
                    "invalid_predictor_active_warnings_payload",
                ),
                (
                    {"available": True, "metrics": {"cpu": {"status": _ExplodingStr()}}},
                    "status __str__ exploded",
                ),
            ]
            for payload, expected_err in malformed_payloads:
                with self.subTest(expected_err=expected_err):
                    with mock.patch.object(
                        predictor, "safe_forecast_device_from_db", return_value=payload
                    ):
                        rm = client.get("/api/dashboard?device=laptop-01&window=1h")
                    self.assertEqual(rm.status_code, 200)
                    dm = rm.get_json()
                    self.assertFalse(dm["predictions"]["available"])
                    self.assertIn(expected_err, dm["predictions"]["error"])
                    self.assertIsNotNone(dm["latest_system"])
                    self.assertIsNotNone(dm["latest_hardware"])
                    self.assertIn("tickets", dm)
                    self.assertIn("notifications", dm)

            # 4) Huge non-float-convertible integer values do not crash enrichment
            with mock.patch.object(
                predictor,
                "safe_forecast_device_from_db",
                return_value={
                    "available": True,
                    "device_id": "laptop-01",
                    "metrics": {
                        "cpu": {
                            "status": "WARNING",
                            "slope": 10**400,
                            "min_slope_per_s": 0.05,
                            "eta_s": 10**400,
                        }
                    },
                },
            ):
                ro = client.get("/api/dashboard?device=laptop-01&window=1h")
            self.assertEqual(ro.status_code, 200)
            cpu_ov = ro.get_json()["predictions"]["metrics"]["cpu"]
            self.assertEqual(cpu_ov["trend"], "UNKNOWN")
            self.assertEqual(cpu_ov["eta_display_kind"], "SUPPRESSED")
            self.assertIsNone(cpu_ov["display_eta_s"])

            # 5) Exception raised directly inside _enrich_predictions is contained
            with mock.patch.object(
                dashboard, "_enrich_predictions", side_effect=ValueError("enrichment boom")
            ):
                re_resp = client.get("/api/dashboard?device=laptop-01&window=1h")
            self.assertEqual(re_resp.status_code, 200)
            re_data = re_resp.get_json()
            self.assertFalse(re_data["predictions"]["available"])
            self.assertIn("enrichment boom", re_data["predictions"]["error"])
            self.assertIsNotNone(re_data["latest_system"])
            self.assertIn("tickets", re_data)
            self.assertIn("notifications", re_data)

    def test_read_only_db_and_no_automatic_ticket_or_notification(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "ro.db"
            self._build_populated_db(db_path)
            hash_before = _sha256(db_path)
            conn = sqlite3.connect(str(db_path))
            tickets_before = conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0]
            notifs_before = conn.execute("SELECT COUNT(*) FROM notification_outbox").fetchone()[0]
            conn.close()

            client = self._make_client(db_path)
            data = client.get("/api/dashboard?device=laptop-01&window=1h").get_json()
            self.assertEqual(data["predictions"]["metrics"]["cpu"]["status"], "WARNING")

            self.assertEqual(_sha256(db_path), hash_before)
            conn = sqlite3.connect(str(db_path))
            tickets_after = conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0]
            notifs_after = conn.execute("SELECT COUNT(*) FROM notification_outbox").fetchone()[0]
            conn.close()
            self.assertEqual(tickets_after, tickets_before)
            self.assertEqual(notifs_after, notifs_before)

    def test_html_prediction_panel_and_security_hygiene(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "html.db"
            self._build_populated_db(db_path)
            client = self._make_client(db_path)
            resp = client.get("/")
            self.assertEqual(resp.status_code, 200)
            html = resp.get_data(as_text=True)

            self.assertIn('id="prediction-panel"', html)
            self.assertIn("preliminary predictive baseline", html.lower())
            self.assertIn("ALREADY EXCEEDED (not predictive)", html)
            self.assertIn("outside ", html)
            self.assertIn("warning horizon", html)

            sec_m = re.search(
                r'<section id="prediction-panel".*?</section>', html, re.DOTALL
            )
            js_m = re.search(
                r"const PRED_METRIC_ORDER = .*?function renderSnapshot\(snap\) \{",
                html,
                re.DOTALL,
            )
            self.assertIsNotNone(sec_m)
            self.assertIsNotNone(js_m)
            for snippet in (sec_m.group(0), js_m.group(0)):
                for forbidden in (
                    "innerHTML",
                    "outerHTML",
                    "insertAdjacentHTML",
                    "document.write",
                    "onclick=",
                    "style=",
                ):
                    self.assertNotIn(forbidden, snippet)
                self.assertNotRegex(snippet, r"\beval\s*\(")


if __name__ == "__main__":
    unittest.main()
