"""Isolated fixture-based tests for dashboard.py.

Never modifies data/monitor.db, config/tokens.json, or any core module.
"""
from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from flask import Flask, jsonify, request
from werkzeug.serving import make_server

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import dashboard
import db as lab_db
import ingest_api

def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _seed_telemetry(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    profile: str,
    seq: int,
    received_at: float,
    collected_at: float | None = None,
    send_delay_s: float = 0.1,
    is_delayed: int = 0,
    delay_reason: str | None = None,
    cpu: float = 20.0,
    ram: float = 40.0,
    disk: float = 35.0,
    temp: float | None = 48.0,
) -> None:
    col = received_at - send_delay_s if collected_at is None else collected_at
    conn.execute(
        """
        INSERT INTO telemetry (
            received_at, collected_at, send_delay_s, is_delayed, delay_reason,
            device_id, device_profile, source, boot_id, session_id, seq,
            device_uptime_s, cpu, ram, disk, disk_path, temp, rx, tx, payload_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'agent', 'boot-1', 'sess-1', ?, 100.0, ?, ?, ?, '/', ?, 1, 1, ?)
        """,
        (
            received_at, col, send_delay_s, is_delayed, delay_reason,
            device_id, profile, seq, cpu, ram, disk, temp, f"hash-tel-{device_id}-{seq}",
        ),
    )


def _seed_hw(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    target_device_id: str,
    profile: str,
    seq: int,
    received_at: float,
    surface: float | None = 31.2,
    sensor_ok: int = 1,
    raw_status: str = "ok",
    is_delayed: int = 0,
    delay_reason: str | None = None,
) -> None:
    conn.execute(
        """
        INSERT INTO hardware_telemetry (
            received_at, collected_at, send_delay_s, is_delayed, delay_reason,
            device_id, target_device_id, device_profile, source, boot_id, session_id,
            seq, device_uptime_s, surface, sensor_ok, voltage, current, raw_status, payload_hash
        ) VALUES (?, ?, 0.05, ?, ?, ?, ?, ?, 'serial_bridge', 'esp-b', 'br-1', ?, 50.0, ?, ?, NULL, NULL, ?, ?)
        """,
        (
            received_at, received_at - 0.05, is_delayed, delay_reason,
            device_id, target_device_id, profile, seq, surface, sensor_ok, raw_status,
            f"hash-hw-{device_id}-{seq}",
        ),
    )


def _seed_probe(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    profile: str,
    cycle_id: str,
    seq: int,
    received_at: float,
    web_url: str = "http://127.0.0.1:8080/",
    web_status: str = "ok",
    web_http: int | None = 200,
    api_status: str = "ok",
    api_skip: str | None = None,
    is_delayed: int = 0,
    delay_reason: str | None = None,
) -> None:
    cur = conn.execute(
        """
        INSERT INTO probe_cycles (
            received_at, collected_at, send_delay_s, is_delayed, delay_reason,
            probe_cycle_id, device_id, device_profile, source, session_id, seq, payload_hash
        ) VALUES (?, ?, 0.05, ?, ?, ?, ?, ?, 'probe_runner', 'pr-1', ?, ?)
        """,
        (
            received_at, received_at - 0.05, is_delayed, delay_reason,
            cycle_id, device_id, profile, seq, f"hash-pr-{cycle_id}",
        ),
    )
    cid = cur.lastrowid
    conn.execute(
        """
        INSERT INTO probe_results (cycle_id, layer, target_url, status, ok, http_status, latency_ms, error_detail, skip_reason)
        VALUES (?, 'gateway', NULL, 'ok', 1, NULL, 12.3, NULL, NULL)
        """,
        (cid,),
    )
    conn.execute(
        """
        INSERT INTO probe_results (cycle_id, layer, target_url, status, ok, http_status, latency_ms, error_detail, skip_reason)
        VALUES (?, 'web', ?, ?, ?, ?, ?, ?, NULL)
        """,
        (
            cid,
            web_url,
            web_status,
            1 if web_status == "ok" else 0,
            web_http,
            5.5 if web_status == "ok" else 1.2,
            None if web_status == "ok" else "http_503",
        ),
    )
    if api_status == "skipped":
        conn.execute(
            """
            INSERT INTO probe_results (cycle_id, layer, target_url, status, ok, http_status, latency_ms, error_detail, skip_reason)
            VALUES (?, 'api', ?, 'skipped', NULL, NULL, NULL, NULL, ?)
            """,
            (cid, web_url.rstrip("/") + "/api/health/live", api_skip or "masked_by_web"),
        )
    else:
        conn.execute(
            """
            INSERT INTO probe_results (cycle_id, layer, target_url, status, ok, http_status, latency_ms, error_detail, skip_reason)
            VALUES (?, 'api', ?, 'ok', 1, 200, 4.1, NULL, NULL)
            """,
            (cid, web_url.rstrip("/") + "/api/health/live"),
        )
    conn.execute(
        """
        INSERT INTO probe_results (cycle_id, layer, target_url, status, ok, http_status, latency_ms, error_detail, skip_reason)
        VALUES (?, 'db', ?, 'ok', 1, 200, 3.2, NULL, NULL)
        """,
        (cid, web_url.rstrip("/") + "/api/health/db"),
    )


def _seed_ticket(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    category: str,
    status: str,
    evidence: str,
    now_ts: float,
    owner: str = "application",
) -> int:
    cur = conn.execute(
        """
        INSERT INTO tickets (
            device_id, category, severity, owner, evidence, status,
            strike_count, recovery_count, last_eval_obs_id,
            created_at, updated_at, recovered_at, closed_at, feedback_label
        ) VALUES (?, ?, 'high', ?, ?, ?, 3, 3, 1, ?, ?, ?, ?, NULL)
        """,
        (
            device_id, category, owner, evidence, status,
            now_ts - 60, now_ts - 10,
            now_ts - 10 if status in ("RECOVERED", "CLOSED") else None,
            now_ts - 2 if status == "CLOSED" else None,
        ),
    )
    tid = int(cur.lastrowid)
    conn.execute(
        """
        INSERT INTO ticket_events (ticket_id, event_time, event_type, role, evidence, obs_id)
        VALUES (?, ?, 'OPENED', 'evaluator', ?, 1)
        """,
        (tid, now_ts - 60, evidence),
    )
    conn.execute(
        """
        INSERT INTO notification_outbox (
            ticket_id, event_type, recipient_role, subject, body,
            delivery_status, attempt_count, max_attempts, next_retry_at,
            last_error, created_at, updated_at, sent_at
        ) VALUES (?, 'OPENED', ?, ?, ?, 'SENT', 1, 5, ?, NULL, ?, ?, ?)
        """,
        (tid, owner, f"[AIOps] {device_id} {category}", f"Ticket ID: {tid}", now_ts, now_ts - 60, now_ts - 59, now_ts - 59),
    )
    return tid


class _LiveServer:
    def __init__(self, app: Flask) -> None:
        self.server = make_server("127.0.0.1", 0, app, threaded=True)
        self.port = int(self.server.server_port)
        self.url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "_LiveServer":
        self.thread.start()
        return self

    def __exit__(self, *_a) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3.0)


class _HealthDbPathWrapper:
    """Test-only WSGI wrapper echoing db_path on /healthz to exercise verified-closure paths."""

    def __init__(self, inner_app: Flask, reported_db_path: Path) -> None:
        self.inner_app = inner_app
        self.reported_db_path = str(reported_db_path)

    def __call__(self, environ, start_response):
        if environ.get("PATH_INFO") == "/healthz" and environ.get("REQUEST_METHOD") == "GET":
            body = json.dumps({"ok": True, "db": "ok", "db_path": self.reported_db_path}).encode("utf-8")
            start_response(
                "200 OK",
                [("Content-Type", "application/json"), ("Content-Length", str(len(body)))],
            )
            return [body]
        return self.inner_app(environ, start_response)


class _CountingTrapProxyHandler(BaseHTTPRequestHandler):
    hits = 0

    def _hit(self) -> None:
        _CountingTrapProxyHandler.hits += 1
        self.send_response(502)
        self.end_headers()

    do_GET = _hit
    do_POST = _hit
    do_CONNECT = _hit

    def log_message(self, _fmt: str, *_args) -> None:  # noqa: D401
        return


class TestDashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.live_db = ROOT / "data" / "monitor.db"
        cls.live_db_hash_before = _sha256(cls.live_db) if cls.live_db.exists() else None

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.live_db_hash_before is None:
            assert not cls.live_db.exists(), "data/monitor.db was unexpectedly created!"
        else:
            assert cls.live_db.exists(), "data/monitor.db was removed!"
            assert _sha256(cls.live_db) == cls.live_db_hash_before, "data/monitor.db was modified!"

    def _make_db(self, path: Path) -> sqlite3.Connection:
        path.parent.mkdir(parents=True, exist_ok=True)
        lab_db.init_db(str(path))
        conn = sqlite3.connect(str(path))
        return conn

    def _write_tokens(self, path: Path) -> dict[str, str]:
        op_laptop = "tok_op_laptop_secret_test_123"
        op_pi = "tok_op_pi_secret_test_456"
        viewer = "tok_ingest_only_789"
        cfg = {
            "device_profiles": {
                "laptop-01": "laptop_rehearsal",
                "pi4-01": "pi4_prod",
                "esp32-01": "laptop_rehearsal",
            },
            "sensor_targets": {"esp32-01": "laptop-01"},
            "tokens": [
                {"name": "op-laptop", "token": op_laptop, "scopes": ["tickets:close"], "devices": ["laptop-01"]},
                {"name": "op-pi", "token": op_pi, "scopes": ["tickets:close"], "devices": ["pi4-01"]},
                {"name": "agent-only", "token": viewer, "scopes": ["metrics:write"], "devices": ["laptop-01"]},
            ],
        }
        path.write_text(json.dumps(cfg), encoding="utf-8")
        return {"op_laptop": op_laptop, "op_pi": op_pi, "agent_only": viewer}

    def test_freshness_rules_and_no_stale_healthy_display(self) -> None:
        now = time.time()
        with tempfile.TemporaryDirectory(prefix="dash_fresh_") as td:
            dbp = Path(td) / "live.db"
            conn = self._make_db(dbp)
            # Fresh device with missing CPU temp + disconnected ESP32 + skipped API layer.
            _seed_telemetry(conn, device_id="fresh-dev", profile="laptop_rehearsal", seq=1, received_at=now - 2.0, temp=None)
            _seed_hw(conn, device_id="esp-f", target_device_id="fresh-dev", profile="laptop_rehearsal", seq=1, received_at=now - 2.0, surface=None, sensor_ok=0, raw_status="sensor_disconnected")
            _seed_probe(conn, device_id="fresh-dev", profile="laptop_rehearsal", cycle_id="cyc-f", seq=1, received_at=now - 2.0, web_status="fail", web_http=503, api_status="skipped", api_skip="masked_by_web")

            # Stale device (>15s, <30s: not heartbeat expired yet, still STALE!).
            _seed_telemetry(conn, device_id="stale-20s", profile="laptop_rehearsal", seq=1, received_at=now - 20.0)
            _seed_probe(conn, device_id="stale-20s", profile="laptop_rehearsal", cycle_id="cyc-s20", seq=1, received_at=now - 20.0, web_status="ok")

            # Delayed sample with recent receipt timestamp MUST be STALE.
            _seed_telemetry(conn, device_id="delayed-dev", profile="laptop_rehearsal", seq=1, received_at=now - 1.0, is_delayed=1, delay_reason="send_delay")

            # Send delay pushing estimated age past 15s MUST be STALE.
            _seed_telemetry(conn, device_id="txdelay-dev", profile="laptop_rehearsal", seq=1, received_at=now - 2.0, send_delay_s=16.0)

            # Future-skewed row MUST be STALE.
            _seed_telemetry(conn, device_id="future-dev", profile="laptop_rehearsal", seq=1, received_at=now + 10.0)

            # Heartbeat-expired device (>30s).
            _seed_telemetry(conn, device_id="dead-dev", profile="laptop_rehearsal", seq=1, received_at=now - 45.0)
            conn.commit()
            conn.close()

            app = dashboard.create_app(db_path=dbp, api_url="http://127.0.0.1:1", data_mode="live")
            c = app.test_client()

            d = c.get("/api/dashboard?device=fresh-dev").get_json()
            self.assertEqual(d["latest_system"]["metrics"]["cpu"]["state"], "FRESH")
            self.assertEqual(d["latest_system"]["metrics"]["temp"]["state"], "UNAVAILABLE")
            self.assertEqual(d["latest_hardware"]["metric"]["state"], "UNAVAILABLE")
            layers = {x["layer"]: x for x in d["health"]["probe_layers"]}
            self.assertEqual(layers["gateway"]["freshness"], "FRESH")
            self.assertEqual(layers["gateway"]["recorded_status"], "ok")
            self.assertEqual(layers["web"]["freshness"], "FRESH")
            self.assertEqual(layers["web"]["recorded_status"], "fail")
            self.assertEqual(layers["api"]["freshness"], "UNAVAILABLE")

            d2 = c.get("/api/dashboard?device=stale-20s").get_json()
            self.assertEqual(d2["latest_system"]["metrics"]["cpu"]["state"], "STALE")
            self.assertEqual(d2["latest_system"]["metrics"]["ram"]["state"], "STALE")
            self.assertFalse(d2["latest_system"]["freshness"]["heartbeat_expired"])
            # Stale probe cycle with recorded 'ok' MUST be STALE, never FRESH.
            l2 = {x["layer"]: x for x in d2["health"]["probe_layers"]}
            self.assertEqual(l2["web"]["freshness"], "STALE")
            self.assertEqual(l2["web"]["recorded_status"], "ok")
            # API contract: latest_hardware is None when no hardware_telemetry row targets the device.
            self.assertIsNone(d2["latest_hardware"])
            self.assertFalse(any(row["stream"] == "hardware" for row in d2["devices"]))
            self.assertEqual(d2["series"]["hardware"], [])
            # Confirm dashboard HTML explicitly renders NO_DATA when latest_hardware is null.
            html_d2 = c.get("/").get_data(as_text=True)
            self.assertIn("const h = snap.latest_hardware;", html_d2)
            self.assertIn('} else {\n      kpiGrid.appendChild(makeKpi("ESP32 Surface Temp", "NO_DATA", prov, "NO DATA"', html_d2)

            d3 = c.get("/api/dashboard?device=delayed-dev").get_json()
            self.assertEqual(d3["latest_system"]["freshness"]["state"], "STALE")
            self.assertIn("delayed", d3["latest_system"]["freshness"]["reason"])

            d4 = c.get("/api/dashboard?device=txdelay-dev").get_json()
            self.assertEqual(d4["latest_system"]["freshness"]["state"], "STALE")

            d5 = c.get("/api/dashboard?device=future-dev").get_json()
            self.assertEqual(d5["latest_system"]["freshness"]["state"], "STALE")
            self.assertEqual(d5["latest_system"]["freshness"]["reason"], "future_clock_skew")

            d6 = c.get("/api/dashboard?device=dead-dev").get_json()
            self.assertEqual(d6["latest_system"]["freshness"]["state"], "STALE")
            self.assertTrue(d6["latest_system"]["freshness"]["heartbeat_expired"])

            # Verify read-only SQLite connection blocks writes.
            ro = dashboard._open_readonly_db(dbp)
            try:
                with self.assertRaises(sqlite3.OperationalError):
                    ro.execute("DELETE FROM telemetry")
            finally:
                ro.close()

    def test_provenance_not_inferred_from_device_id_and_labels_sim_replay(self) -> None:
        now = time.time()
        with tempfile.TemporaryDirectory(prefix="dash_prov_") as td:
            root = Path(td)
            # 1) Live DB containing a device named 'synth-01' -> provenance stays LIVE (not guessed from ID).
            live_db = root / "live.db"
            conn = self._make_db(live_db)
            _seed_telemetry(conn, device_id="synth-01", profile="laptop_rehearsal", seq=1, received_at=now - 2.0)
            _seed_probe(conn, device_id="synth-01", profile="laptop_rehearsal", cycle_id="cyc-sim", seq=1, received_at=now - 2.0, web_url="http://127.0.0.1:8080/")
            _seed_ticket(conn, device_id="synth-01", category="web", status="RECOVERED", evidence="cycle=cyc-sim layer=web failed", now_ts=now)
            conn.commit()
            conn.close()

            app_live = dashboard.create_app(db_path=live_db, api_url="http://127.0.0.1:1", data_mode="live")
            data = app_live.test_client().get("/api/dashboard?device=synth-01").get_json()
            self.assertEqual(data["provenance"]["db_provenance"], "LIVE")
            self.assertEqual(data["latest_system"]["metrics"]["cpu"]["state"], "FRESH")
            layers = {x["layer"]: x for x in data["health"]["probe_layers"]}
            self.assertEqual(layers["web"]["service_provenance"], "SIMULATED_SERVICE")
            self.assertEqual(data["tickets"]["items"][0]["provenance"], "SIMULATED_SERVICE")

            # Custom non-demo probe URL is NOT marked SIMULATED_SERVICE.
            app_custom = dashboard.create_app(
                db_path=live_db,
                api_url="http://127.0.0.1:1",
                data_mode="live",
                use_default_simulated_origins=False,
                simulated_probe_urls=["http://127.0.0.1:9999"],
            )
            data_c = app_custom.test_client().get("/api/dashboard?device=synth-01").get_json()
            lc = {x["layer"]: x for x in data_c["health"]["probe_layers"]}
            self.assertEqual(lc["web"]["service_provenance"], "LIVE")

            # 2) auto mode on arbitrary non-canonical DB -> UNKNOWN, closure disabled.
            app_unk = dashboard.create_app(db_path=live_db, api_url="http://127.0.0.1:1", data_mode="auto")
            du = app_unk.test_client().get("/api/dashboard").get_json()
            self.assertEqual(du["provenance"]["db_provenance"], "UNKNOWN")
            self.assertFalse(du["close_gate"]["enabled"])

            # 3) experiments/ directory forces EXPERIMENTAL even if data_mode='live'.
            exp_db = root / "experiments" / "run1" / "monitor.db"
            conn = self._make_db(exp_db)
            _seed_telemetry(conn, device_id="laptop-01", profile="laptop_rehearsal", seq=1, received_at=now - 1.0)
            conn.commit()
            conn.close()
            app_exp = dashboard.create_app(db_path=exp_db, api_url="http://127.0.0.1:1", api_db_path=exp_db, data_mode="live")
            de = app_exp.test_client().get("/api/dashboard").get_json()
            self.assertEqual(de["provenance"]["db_provenance"], "EXPERIMENTAL")
            self.assertFalse(de["close_gate"]["enabled"])

            # 4) replay DB clearly labeled REPLAY while freshness remains independently FRESH.
            rep_db = root / "replay" / "session.db"
            conn = self._make_db(rep_db)
            _seed_telemetry(conn, device_id="laptop-01", profile="laptop_rehearsal", seq=1, received_at=now - 1.0)
            conn.commit()
            conn.close()
            app_rep = dashboard.create_app(db_path=rep_db, api_url="http://127.0.0.1:1", api_db_path=rep_db, data_mode="auto")
            dr = app_rep.test_client().get("/api/dashboard").get_json()
            self.assertEqual(dr["provenance"]["db_provenance"], "REPLAY")
            self.assertEqual(dr["latest_system"]["metrics"]["cpu"]["state"], "FRESH")
            self.assertFalse(dr["close_gate"]["enabled"])

    def test_device_separation_and_esp32_target_association(self) -> None:
        now = time.time()
        with tempfile.TemporaryDirectory(prefix="dash_dev_") as td:
            dbp = Path(td) / "multi.db"
            conn = self._make_db(dbp)
            _seed_telemetry(conn, device_id="laptop-01", profile="laptop_rehearsal", seq=1, received_at=now - 2.0, cpu=11.0)
            _seed_telemetry(conn, device_id="pi4-01", profile="pi4_prod", seq=1, received_at=now - 1.0, cpu=77.0)
            _seed_hw(conn, device_id="esp32-01", target_device_id="laptop-01", profile="laptop_rehearsal", seq=1, received_at=now - 2.0, surface=29.5)
            _seed_hw(conn, device_id="esp32-02", target_device_id="pi4-01", profile="pi4_prod", seq=1, received_at=now - 1.0, surface=52.0)
            _seed_probe(conn, device_id="laptop-01", profile="laptop_rehearsal", cycle_id="cyc-lap", seq=1, received_at=now - 2.0)
            _seed_probe(conn, device_id="pi4-01", profile="pi4_prod", cycle_id="cyc-pi", seq=1, received_at=now - 1.0)
            _seed_ticket(conn, device_id="laptop-01", category="cpu", status="OPEN", evidence="lap cpu", now_ts=now, owner="system")
            _seed_ticket(conn, device_id="esp32-01", category="anomaly", status="OPEN", evidence="esp32-01 disconnect", now_ts=now, owner="hardware")
            _seed_ticket(conn, device_id="pi4-01", category="cpu", status="OPEN", evidence="pi cpu", now_ts=now, owner="system")
            conn.commit()
            conn.close()

            app = dashboard.create_app(db_path=dbp, api_url="http://127.0.0.1:1", data_mode="live")
            c = app.test_client()

            dl = c.get("/api/dashboard?device=laptop-01").get_json()
            self.assertEqual(dl["device"]["available"], ["laptop-01", "pi4-01"])
            self.assertEqual(dl["latest_system"]["cpu"], 11.0)
            self.assertEqual(dl["latest_hardware"]["device_id"], "esp32-01")
            self.assertEqual(dl["latest_hardware"]["surface"], 29.5)
            self.assertTrue(all(p["device_id"] == "laptop-01" for p in dl["series"]["system"]))
            self.assertTrue(all(p["target_device_id"] == "laptop-01" for p in dl["series"]["hardware"]))
            self.assertEqual(sorted(t["device_id"] for t in dl["tickets"]["items"]), ["esp32-01", "laptop-01"])
            self.assertEqual(sorted(n["device_id"] for n in dl["notifications"]["items"]), ["esp32-01", "laptop-01"])

            dp = c.get("/api/dashboard?device=pi4-01").get_json()
            self.assertEqual(dp["latest_system"]["cpu"], 77.0)
            self.assertEqual(dp["latest_hardware"]["device_id"], "esp32-02")
            self.assertEqual(dp["latest_hardware"]["surface"], 52.0)
            self.assertEqual([t["device_id"] for t in dp["tickets"]["items"]], ["pi4-01"])
            self.assertEqual([n["device_id"] for n in dp["notifications"]["items"]], ["pi4-01"])

            # Unknown device MUST return NO_DATA rather than falling back to laptop-01.
            dm = c.get("/api/dashboard?device=missing-01").get_json()
            self.assertFalse(dm["device"]["known"])
            self.assertIsNone(dm["latest_system"])
            self.assertIsNone(dm["latest_hardware"])
            self.assertEqual(dm["tickets"]["items"], [])

    def test_loopback_validation_and_ambient_proxy_disabled(self) -> None:
        self.assertEqual(dashboard.validate_loopback_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(dashboard.validate_loopback_host("::1"), "::1")
        self.assertEqual(dashboard.validate_loopback_url("http://127.0.0.1:5000/"), "http://127.0.0.1:5000")
        for bad_host in ("0.0.0.0", "::", "192.168.1.10", "example.com", ""):
            with self.assertRaises(ValueError):
                dashboard.validate_loopback_host(bad_host)
        for bad_url in (
            "http://0.0.0.0:5000",
            "http://example.com:5000",
            "http://user:pass@127.0.0.1:5000",
            "ftp://127.0.0.1:5000",
            "http://127.0.0.1:5000?x=1",
        ):
            with self.assertRaises(ValueError):
                dashboard.validate_loopback_url(bad_url)

        # Ensure ambient HTTP_PROXY is completely ignored on token-bearing closure requests.
        now = time.time()
        _CountingTrapProxyHandler.hits = 0
        trap = ThreadingHTTPServer(("127.0.0.1", 0), _CountingTrapProxyHandler)
        trap_url = f"http://127.0.0.1:{trap.server_port}"
        trap_thread = threading.Thread(target=trap.serve_forever, daemon=True)
        trap_thread.start()
        try:
            with tempfile.TemporaryDirectory(prefix="dash_proxy_") as td:
                root = Path(td)
                dbp = root / "live.db"
                tokp = root / "tokens.json"
                toks = self._write_tokens(tokp)
                conn = self._make_db(dbp)
                tid = _seed_ticket(conn, device_id="laptop-01", category="web", status="RECOVERED", evidence="ok", now_ts=now)
                conn.commit()
                conn.close()

                tok_cfg = json.loads(tokp.read_text(encoding="utf-8"))
                api_app = ingest_api.create_app(db_path=str(dbp), config=tok_cfg)
                with _LiveServer(_HealthDbPathWrapper(api_app, dbp)) as srv:
                    with patch.dict(
                        os.environ,
                        {"HTTP_PROXY": trap_url, "HTTPS_PROXY": trap_url, "ALL_PROXY": trap_url, "http_proxy": trap_url},
                    ):
                        dash_app = dashboard.create_app(
                            db_path=dbp, api_url=srv.url, api_db_path=dbp, data_mode="live"
                        )
                        resp = dash_app.test_client().post(
                            f"/api/tickets/{tid}/close",
                            headers={"X-CSRF-Token": dash_app.config["CSRF_TOKEN"], "X-Token": toks["op_laptop"]},
                            json={},
                        )
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(_CountingTrapProxyHandler.hits, 0)
        finally:
            trap.shutdown()
            trap.server_close()
            trap_thread.join(timeout=3.0)

    def test_auth_csrf_db_mismatch_and_ticket_closure_end_to_end(self) -> None:
        now = time.time()
        with tempfile.TemporaryDirectory(prefix="dash_close_") as td:
            root = Path(td)
            db_a = root / "live_a.db"
            db_b = root / "live_b.db"
            tokp = root / "tokens.json"
            toks = self._write_tokens(tokp)

            conn_a = self._make_db(db_a)
            tid_rec = _seed_ticket(conn_a, device_id="laptop-01", category="web", status="RECOVERED", evidence="rec", now_ts=now)
            tid_open = _seed_ticket(conn_a, device_id="laptop-01", category="cpu", status="OPEN", evidence="open", now_ts=now, owner="system")
            conn_a.commit()
            conn_a.close()

            conn_b = self._make_db(db_b)
            tid_b = _seed_ticket(conn_b, device_id="laptop-01", category="web", status="RECOVERED", evidence="other", now_ts=now)
            conn_b.commit()
            conn_b.close()

            tok_cfg = json.loads(tokp.read_text(encoding="utf-8"))

            # 1) Unmodified ingest_api (no db_path on /healthz) cannot be verified by --api-db-path.
            api_a = ingest_api.create_app(db_path=str(db_a), config=tok_cfg)
            with _LiveServer(api_a) as srv_a:
                for api_db_hint, expected_reason in (
                    (None, "unverified_api_db"),
                    (db_a, "unverified_api_db"),
                    (db_b, "api_db_mismatch"),
                ):
                    app_blk = dashboard.create_app(
                        db_path=db_a,
                        api_url=srv_a.url,
                        api_db_path=api_db_hint,
                        data_mode="live",
                    )
                    r = app_blk.test_client().post(
                        f"/api/tickets/{tid_rec}/close",
                        headers={"X-CSRF-Token": app_blk.config["CSRF_TOKEN"], "X-Token": toks["op_laptop"]},
                        json={},
                    )
                    self.assertEqual(r.status_code, 409)
                    self.assertEqual(r.get_json()["reason"], expected_reason)

            # 2) Regression: dashboard reads DB A, ingest API uses DB B, configured api_db_path is DB A.
            api_b = ingest_api.create_app(db_path=str(db_b), config=tok_cfg)
            with _LiveServer(api_b) as srv_b:
                app_cross = dashboard.create_app(
                    db_path=db_a,
                    api_url=srv_b.url,
                    api_db_path=db_a,
                    data_mode="live",
                )
                cc = app_cross.test_client()
                snap = cc.get("/api/dashboard?device=laptop-01").get_json()
                self.assertFalse(snap["close_gate"]["enabled"])
                self.assertEqual(snap["close_gate"]["reason"], "unverified_api_db")

                rc = cc.post(
                    f"/api/tickets/{tid_rec}/close",
                    headers={"X-CSRF-Token": app_cross.config["CSRF_TOKEN"], "X-Token": toks["op_laptop"]},
                    json={},
                )
                self.assertEqual(rc.status_code, 409)
                self.assertEqual(rc.get_json()["reason"], "unverified_api_db")

            for db_chk, tid_chk in ((db_a, tid_rec), (db_b, tid_b)):
                conn_chk = sqlite3.connect(str(db_chk))
                st = conn_chk.execute("SELECT status FROM tickets WHERE id = ?", (tid_chk,)).fetchone()[0]
                ev = conn_chk.execute(
                    "SELECT event_type FROM ticket_events WHERE ticket_id = ? AND event_type = 'CLOSED'",
                    (tid_chk,),
                ).fetchone()
                conn_chk.close()
                self.assertEqual(st, "RECOVERED")
                self.assertIsNone(ev)

            # 3) Verified /healthz db_path contract -> enforce CSRF, Origin, OPEN rejection, token rules, then succeed.
            with _LiveServer(_HealthDbPathWrapper(api_a, db_a)) as srv_ver:
                app_ok = dashboard.create_app(db_path=db_a, api_url=srv_ver.url, api_db_path=db_a, data_mode="live")
                c = app_ok.test_client()
                csrf = app_ok.config["CSRF_TOKEN"]

                # Verify token never appears in HTML or app.config.
                self.assertNotIn(toks["op_laptop"], json.dumps({k: str(v) for k, v in app_ok.config.items()}))
                self.assertNotIn(toks["op_laptop"], c.get("/").get_data(as_text=True))

                # Missing CSRF / cross-origin Origin
                self.assertEqual(c.post(f"/api/tickets/{tid_rec}/close", headers={"X-Token": toks["op_laptop"]}, json={}).status_code, 403)
                self.assertEqual(
                    c.post(
                        f"/api/tickets/{tid_rec}/close",
                        headers={"Origin": "http://evil.example", "X-CSRF-Token": csrf, "X-Token": toks["op_laptop"]},
                        json={},
                    ).status_code,
                    403,
                )
                # OPEN ticket rejected before forwarding
                self.assertEqual(
                    c.post(f"/api/tickets/{tid_open}/close", headers={"X-CSRF-Token": csrf, "X-Token": toks["op_laptop"]}, json={}).status_code,
                    409,
                )
                # Missing, overlong, and newline-containing tokens
                self.assertEqual(c.post(f"/api/tickets/{tid_rec}/close", headers={"X-CSRF-Token": csrf}, json={}).status_code, 401)
                bad_len = c.post(f"/api/tickets/{tid_rec}/close", headers={"X-CSRF-Token": csrf, "X-Token": "x" * 513}, json={})
                self.assertEqual(bad_len.status_code, 400)
                self.assertEqual(bad_len.get_json()["error"], "invalid_operator_token_format")
                try:
                    bad_nl = c.post(f"/api/tickets/{tid_rec}/close", headers={"X-CSRF-Token": csrf, "X-Token": "bad\ntok"}, json={})
                except ValueError:
                    # Werkzeug rejects CR/LF in test-client HTTP header values before dispatch.
                    pass
                else:
                    self.assertEqual(bad_nl.status_code, 400)
                    if bad_nl.is_json:
                        self.assertEqual(bad_nl.get_json().get("error"), "invalid_operator_token_format")
                # Wrong scope / wrong device token
                self.assertEqual(c.post(f"/api/tickets/{tid_rec}/close", headers={"X-CSRF-Token": csrf, "X-Token": toks["agent_only"]}, json={}).status_code, 403)
                self.assertEqual(c.post(f"/api/tickets/{tid_rec}/close", headers={"X-CSRF-Token": csrf, "X-Token": toks["op_pi"]}, json={}).status_code, 403)
                # Valid operator close succeeds and persists CLOSED + ticket_events row
                ok_resp = c.post(f"/api/tickets/{tid_rec}/close", headers={"X-CSRF-Token": csrf, "X-Token": toks["op_laptop"]}, json={})
                self.assertEqual(ok_resp.status_code, 200)
                self.assertEqual(ok_resp.get_json()["status"], "CLOSED")
                self.assertNotIn(toks["op_laptop"], ok_resp.get_data(as_text=True))

                conn_chk = sqlite3.connect(str(db_a))
                st = conn_chk.execute("SELECT status FROM tickets WHERE id = ?", (tid_rec,)).fetchone()[0]
                ev = conn_chk.execute("SELECT event_type FROM ticket_events WHERE ticket_id = ? AND event_type = 'CLOSED'", (tid_rec,)).fetchone()
                conn_chk.close()
                self.assertEqual(st, "CLOSED")
                self.assertIsNotNone(ev)

            # 4) Upstream /healthz returning mismatched db_path blocks closure even when --api-db-path matches.
            fake_api = Flask("fake_health_mismatch")

            @fake_api.get("/healthz")
            def _hz():
                return jsonify({"ok": True, "db": "ok", "db_path": str(db_b)}), 200

            @fake_api.post("/api/tickets/<int:tid>/close")
            def _cl(tid: int):  # pragma: no cover - must never be called
                raise AssertionError(f"must not forward token for tid={tid} when healthz mismatches")

            with _LiveServer(fake_api) as srv_fake:
                app_hm = dashboard.create_app(db_path=db_a, api_url=srv_fake.url, api_db_path=db_a, data_mode="live")
                r = app_hm.test_client().post(
                    f"/api/tickets/{tid_open}/close",
                    headers={"X-CSRF-Token": app_hm.config["CSRF_TOKEN"], "X-Token": toks["op_laptop"]},
                    json={},
                )
                self.assertEqual(r.status_code, 409)
                self.assertEqual(r.get_json()["reason"], "api_db_mismatch")

    def test_html_security_and_refresh_state_preservation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dash_ui_") as td:
            dbp = Path(td) / "ui.db"
            conn = self._make_db(dbp)
            conn.close()
            app = dashboard.create_app(db_path=dbp, api_url="http://127.0.0.1:1", data_mode="live")
            resp = app.test_client().get("/")
            self.assertEqual(resp.status_code, 200)
            html = resp.get_data(as_text=True)
            csp = resp.headers.get("Content-Security-Policy", "")
            self.assertIn("nonce-", csp)
            self.assertIn("script-src 'nonce-", csp)
            self.assertNotIn("innerHTML", html)
            self.assertNotIn("localStorage", html)
            self.assertNotIn("sessionStorage", html)
            self.assertIn("refreshInFlight", html)
            self.assertIn("AbortController", html)
            self.assertIn("ticketCards = new Map()", html)
            self.assertIn("detailsEl.open = entry.detailsOpen", html)
            self.assertIn('autocomplete: "off"', html)


if __name__ == "__main__":
    unittest.main()
