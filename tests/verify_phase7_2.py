from __future__ import annotations

import json
import os
import secrets
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

import db  # noqa: E402


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def http_req(
    method: str,
    url: str,
    body_bytes: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict, dict[str, str], float]:
    hdrs = dict(headers or {})
    req = urllib.request.Request(url, data=body_bytes, headers=hdrs, method=method)
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8")
            ms = (time.monotonic() - t0) * 1000.0
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, json.loads(raw), resp_headers, ms
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        ms = (time.monotonic() - t0) * 1000.0
        resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = {"raw": raw}
        return exc.code, payload, resp_headers, ms


def json_post(
    url: str,
    payload: dict,
    token: str | None = None,
    content_type: str = "application/json",
) -> tuple[int, dict, dict[str, str], float]:
    headers = {"Content-Type": content_type}
    if token is not None:
        headers["X-Token"] = token
    body = json.dumps(payload).encode("utf-8")
    return http_req("POST", url, body, headers)


def wait_for_health(base_url: str, proc: subprocess.Popen[str], timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"ingest_api.py exited early (rc={proc.returncode}): {err}")
        try:
            code, data, _, _ = http_req("GET", f"{base_url}/healthz")
            if code == 200 and data.get("ok") is True:
                return
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError("ingest_api.py failed to become ready in time")


def run_all() -> None:
    with tempfile.TemporaryDirectory(prefix="aiops_p72_") as tmpdir:
        db_path = os.path.join(tmpdir, "test_monitor.db")
        port = find_free_port()
        base_url = f"http://127.0.0.1:{port}"

        tok_metrics = secrets.token_hex(24)
        tok_metrics_wild = secrets.token_hex(24)
        tok_hw = secrets.token_hex(24)
        tok_probes = secrets.token_hex(24)
        tok_op = secrets.token_hex(24)
        tok_op_other = secrets.token_hex(24)

        tokens_cfg = {
            "device_profiles": {
                "laptop-01": "laptop_rehearsal",
                "esp32-01": "laptop_rehearsal",
                "pi4-01": "pi4_prod",
                "other-01": "laptop_rehearsal",
            },
            "sensor_targets": {
                "esp32-01": "laptop-01",
            },
            "tokens": [
                {"name": "t-agent", "token": tok_metrics, "scopes": ["metrics:write"], "devices": ["laptop-01"]},
                {"name": "t-wild", "token": tok_metrics_wild, "scopes": ["metrics:write"], "devices": ["*"]},
                {"name": "t-hw", "token": tok_hw, "scopes": ["hardware:write"], "devices": ["esp32-01"]},
                {"name": "t-probe", "token": tok_probes, "scopes": ["probes:write"], "devices": ["laptop-01", "pi4-01"]},
                {"name": "t-op", "token": tok_op, "scopes": ["tickets:close"], "devices": ["laptop-01"]},
                {"name": "t-op-other", "token": tok_op_other, "scopes": ["tickets:close"], "devices": ["other-01"]},
            ],
        }

        # 1. Fail-closed checks: verify exact expected errors, not just nonzero exit
        missing_path = os.path.join(tmpdir, "does_not_exist.json")
        env_bad = dict(os.environ)
        env_bad.pop("AIOPS_TOKENS_JSON", None)
        env_bad["AIOPS_TOKENS_FILE"] = missing_path
        env_bad["AIOPS_DB_PATH"] = os.path.join(tmpdir, "unused.db")
        env_bad["AIOPS_PORT"] = str(find_free_port())
        bad_proc = subprocess.run(
            [sys.executable, os.path.join(BASE_DIR, "ingest_api.py")],
            env=env_bad,
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert bad_proc.returncode != 0
        assert "Token config file not found" in bad_proc.stderr, f"Unexpected stderr: {bad_proc.stderr!r}"
        assert missing_path in bad_proc.stderr, f"Missing path absent from stderr: {bad_proc.stderr!r}"

        bad_cfg_path = os.path.join(tmpdir, "bad_tokens.json")
        with open(bad_cfg_path, "w", encoding="utf-8") as fh:
            json.dump(
                {"tokens": [{"name": "x", "token": tok_metrics, "scopes": ["metrics:write"], "devices": ["laptop-01"]}]},
                fh,
            )
        bad_proc2 = subprocess.run(
            [sys.executable, os.path.join(BASE_DIR, "ingest_api.py")],
            env=dict(env_bad, AIOPS_TOKENS_FILE=bad_cfg_path),
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert bad_proc2.returncode != 0
        assert "device_profiles" in bad_proc2.stderr, f"Unexpected stderr: {bad_proc2.stderr!r}"
        print("[PASS] Fail-closed startup verified with expected error messages")

        # 2. Launch ingest_api.py cleanly
        env = dict(os.environ)
        env["AIOPS_DB_PATH"] = db_path
        env["AIOPS_TOKENS_JSON"] = json.dumps(tokens_cfg)
        env["AIOPS_BIND_HOST"] = "127.0.0.1"
        env["AIOPS_PORT"] = str(port)
        proc = subprocess.Popen(
            [sys.executable, os.path.join(BASE_DIR, "ingest_api.py")],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_for_health(base_url, proc)
            print("[PASS] GET /healthz ready")

            # 3. Verify WAL mode, 8 tables, timeout constants, NOT NULL timing, and explicit SQLite CHECKs
            assert db.INGEST_BUSY_TIMEOUT_MS < db.COLLECTOR_HTTP_TIMEOUT_S * 1000.0
            conn = db.get_connection(db_path)
            try:
                jmode = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
                assert jmode == "wal", f"Expected wal, got {jmode}"
                tables = {
                    r["name"]
                    for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                }
                expected_tables = {
                    "telemetry", "hardware_telemetry", "probe_cycles", "probe_results",
                    "tickets", "ticket_events", "evaluator_state", "notification_outbox",
                }
                assert expected_tables.issubset(tables), f"Missing tables: {expected_tables - tables}"

                now = time.time()
                with db.write_transaction(conn):
                    open_ticket_id = conn.execute(
                        """
                        INSERT INTO tickets (device_id, category, severity, owner, evidence, status, created_at, updated_at)
                        VALUES ('laptop-01', 'ram', 'high', 'application', 'test open', 'OPEN', ?, ?)
                        """,
                        (now, now),
                    ).lastrowid

                dup_blocked = False
                try:
                    with db.write_transaction(conn):
                        conn.execute(
                            """
                            INSERT INTO tickets (device_id, category, severity, owner, evidence, status, created_at, updated_at)
                            VALUES ('laptop-01', 'ram', 'high', 'application', 'dup active', 'RECOVERED', ?, ?)
                            """,
                            (now, now),
                        )
                except sqlite3.IntegrityError:
                    dup_blocked = True
                assert dup_blocked, "Partial unique index failed to block second active ticket"

                # Timing metadata NOT NULL enforcement on all 3 collector tables
                for desc, sql in [
                    (
                        "telemetry missing timing",
                        """INSERT INTO telemetry (received_at, device_id, device_profile, source, boot_id, session_id, seq, cpu, ram, disk, disk_path, payload_hash)
                           VALUES (?, 'laptop-01', 'laptop_rehearsal', 'agent', 'b1', 's1', 1, 10, 20, 30, '/', 'h')""",
                    ),
                    (
                        "hardware missing timing",
                        """INSERT INTO hardware_telemetry (received_at, device_id, target_device_id, device_profile, source, boot_id, session_id, seq, surface, sensor_ok, raw_status, payload_hash)
                           VALUES (?, 'esp32-01', 'laptop-01', 'laptop_rehearsal', 'serial_bridge', 'b1', 's1', 1, 25.0, 1, 'ok', 'h')""",
                    ),
                    (
                        "probe_cycles missing timing",
                        """INSERT INTO probe_cycles (received_at, probe_cycle_id, device_id, device_profile, source, session_id, seq, payload_hash)
                           VALUES (?, 'sql-cyc-notime', 'laptop-01', 'laptop_rehearsal', 'probe_runner', 's1', 1, 'h')""",
                    ),
                ]:
                    raised = False
                    try:
                        with db.write_transaction(conn):
                            conn.execute(sql, (now,))
                    except sqlite3.IntegrityError:
                        raised = True
                    assert raised, f"Expected NOT NULL IntegrityError for {desc}"

                # Targeted ON CONFLICT must NOT swallow CHECK violations
                check_raised = False
                try:
                    with db.write_transaction(conn):
                        conn.execute(
                            """
                            INSERT INTO telemetry (
                                received_at, collected_at, send_delay_s, device_id, device_profile, source,
                                boot_id, session_id, seq, cpu, ram, disk, disk_path, payload_hash
                            ) VALUES (?, ?, 0.1, 'laptop-01', 'laptop_rehearsal', 'agent', 'b1', 's1', 1, 150.0, 20.0, 30.0, '/', 'h')
                            ON CONFLICT(device_id, source, session_id, seq) DO NOTHING
                            """,
                            (now, now),
                        )
                except sqlite3.IntegrityError:
                    check_raised = True
                assert check_raised, "ON CONFLICT unexpectedly swallowed CHECK violation"

                # Direct SQLite CHECK blocks inconsistent hardware sensor_ok/raw_status
                hw_check_raised = False
                try:
                    with db.write_transaction(conn):
                        conn.execute(
                            """
                            INSERT INTO hardware_telemetry (
                                received_at, collected_at, send_delay_s, device_id, target_device_id, device_profile, source,
                                boot_id, session_id, seq, surface, sensor_ok, raw_status, payload_hash
                            ) VALUES (?, ?, 0.1, 'esp32-01', 'laptop-01', 'laptop_rehearsal', 'serial_bridge', 'b1', 's1', 1, NULL, 0, 'ok', 'h')
                            """,
                            (now, now),
                        )
                except sqlite3.IntegrityError:
                    hw_check_raised = True
                assert hw_check_raised, "SQLite CHECK failed to block sensor_ok=0 with raw_status='ok'"

                # Direct SQLite CHECKs on probe_results (explicit non-NULL ok + HTTP 2xx on web/api/db)
                for idx, (layer, status, ok_val, http_st, err_det) in enumerate([
                    ("web", "ok", 1, 503, None),
                    ("web", "ok", None, 200, None),
                    ("web", "fail", None, 503, None),
                    ("web", "ok", 1, None, None),
                    ("api", "ok", 1, None, None),
                    ("db", "ok", 1, None, None),
                    ("web", "fail", 0, 200, None),
                ], start=1):
                    raised = False
                    try:
                        with db.write_transaction(conn):
                            c_id = conn.execute(
                                """
                                INSERT INTO probe_cycles (
                                    received_at, collected_at, send_delay_s, probe_cycle_id,
                                    device_id, device_profile, source, session_id, seq, payload_hash
                                ) VALUES (?, ?, 0.1, ?, 'laptop-01', 'laptop_rehearsal', 'probe_runner', 's1', ?, 'h')
                                """,
                                (now, now, f"sql-cyc-{idx}", idx),
                            ).lastrowid
                            conn.execute(
                                """
                                INSERT INTO probe_results (cycle_id, layer, status, ok, http_status, error_detail)
                                VALUES (?, ?, ?, ?, ?, ?)
                                """,
                                (c_id, layer, status, ok_val, http_st, err_det),
                            )
                    except sqlite3.IntegrityError:
                        raised = True
                    assert raised, f"SQLite CHECK failed to block probe {(layer, status, ok_val, http_st, err_det)}"

                sql_cyc_left = conn.execute(
                    "SELECT COUNT(*) FROM probe_cycles WHERE probe_cycle_id LIKE 'sql-cyc-%'"
                ).fetchone()[0]
                assert sql_cyc_left == 0, f"Expected 0 leaked probe_cycles after rollback, got {sql_cyc_left}"

                # Non-HTTP gateway check (http_status NULL) allowed by SQLite CHECK (then rolled back)
                conn.execute("BEGIN IMMEDIATE")
                try:
                    gw_cid = conn.execute(
                        """
                        INSERT INTO probe_cycles (
                            received_at, collected_at, send_delay_s, probe_cycle_id,
                            device_id, device_profile, source, session_id, seq, payload_hash
                        ) VALUES (?, ?, 0.1, 'sql-cyc-gw', 'laptop-01', 'laptop_rehearsal', 'probe_runner', 's1', 99, 'h')
                        """,
                        (now, now),
                    ).lastrowid
                    conn.execute(
                        "INSERT INTO probe_results (cycle_id, layer, status, ok, http_status) VALUES (?, 'gateway', 'ok', 1, NULL)",
                        (gw_cid,),
                    )
                finally:
                    conn.execute("ROLLBACK")

                with db.write_transaction(conn):
                    rec_ticket_id = conn.execute(
                        """
                        INSERT INTO tickets (device_id, category, severity, owner, evidence, status, created_at, updated_at, recovered_at)
                        VALUES ('laptop-01', 'web', 'high', 'application', 'recovered test', 'RECOVERED', ?, ?, ?)
                        """,
                        (now, now, now),
                    ).lastrowid
            finally:
                conn.close()
            print("[PASS] SQLite WAL, 8 tables, timing NOT NULL, partial unique index, and non-NULL probe CHECKs")

            # 4. Auth, device_profile, and ID_RE.fullmatch() regression checks
            base_ts = time.time()
            sample_metrics = {
                "device_id": "laptop-01",
                "device_profile": "laptop_rehearsal",
                "boot_id": "boot-a",
                "session_id": "sess-1",
                "seq": 1,
                "collected_at": base_ts,
                "send_delay_s": 0.05,
                "cpu": 20,
                "ram": 45.5,
                "disk": 30.0,
                "disk_path": "/",
                "temp": 48.0,
                "rx": 1000,
                "tx": 500,
            }
            assert json_post(f"{base_url}/api/metrics", sample_metrics, token=None)[0] == 401
            assert json_post(f"{base_url}/api/metrics", sample_metrics, token="wrong-token-value-123456")[0] == 401
            assert json_post(f"{base_url}/api/metrics", sample_metrics, token=tok_hw)[0] == 403
            assert json_post(f"{base_url}/api/metrics", dict(sample_metrics, device_id="pi4-01", device_profile="pi4_prod"), token=tok_metrics)[0] == 403

            code, d_prof, _, _ = json_post(f"{base_url}/api/metrics", dict(sample_metrics, device_profile="pi4_prod"), token=tok_metrics)
            assert code == 403 and d_prof["error"] == "device_profile_mismatch"

            code, d_rogue, _, _ = json_post(f"{base_url}/api/metrics", dict(sample_metrics, device_id="rogue-99"), token=tok_metrics_wild)
            assert code == 403 and d_rogue["error"] == "unknown_device_identity"

            for id_field in ("device_id", "boot_id", "session_id"):
                bad_id = dict(sample_metrics, **{id_field: sample_metrics[id_field] + "\n"})
                assert json_post(f"{base_url}/api/metrics", bad_id, token=tok_metrics)[0] == 400
            print("[PASS] Scoped auth, device_profile enforcement, wildcard fail-closed, ID_RE.fullmatch()")

            # 5. Strict JSON parsing, OverflowError, and mandatory timing metadata checks
            assert json_post(f"{base_url}/api/metrics", sample_metrics, token=tok_metrics, content_type="text/plain")[0] == 415

            huge_int_json = (
                '{"device_id":"laptop-01","device_profile":"laptop_rehearsal",'
                '"boot_id":"boot-a","session_id":"sess-1","seq":99,'
                '"collected_at":1700000000,"send_delay_s":0.1,'
                '"cpu":' + ("9" * 400) + ',"ram":10,"disk":10}'
            ).encode("utf-8")
            code, d_ovf, _, _ = http_req(
                "POST",
                f"{base_url}/api/metrics",
                huge_int_json,
                {"Content-Type": "application/json", "X-Token": tok_metrics},
            )
            assert code == 400 and d_ovf["error"] == "validation_error"

            for raw_bad in [
                b'{"device_id":"laptop-01","device_id":"laptop-01"}',
                b'{"cpu":NaN}',
                b"{not json",
            ]:
                assert http_req(
                    "POST", f"{base_url}/api/metrics", raw_bad,
                    {"Content-Type": "application/json", "X-Token": tok_metrics},
                )[0] == 400

            for mut in [
                dict(sample_metrics, cpu=101.0),
                dict(sample_metrics, ram=True),
                dict(sample_metrics, fan_rpm=1200),
                dict(sample_metrics, seq=db.MAX_SQLITE_INT + 1),
                {k: v for k, v in sample_metrics.items() if k != "collected_at"},
                {k: v for k, v in sample_metrics.items() if k != "send_delay_s"},
                dict(sample_metrics, collected_at=None),
                dict(sample_metrics, send_delay_s=None),
            ]:
                assert json_post(f"{base_url}/api/metrics", mut, token=tok_metrics)[0] == 400
            print("[PASS] Strict JSON, OverflowError (400), bounds, bool, unknown field, mandatory timing")

            # 6. Idempotency + conflict + session restart + delayed/recovery exclusion checks
            code, d1, _, _ = json_post(f"{base_url}/api/metrics", sample_metrics, token=tok_metrics)
            assert code == 200 and d1["ok"] is True and d1["duplicate"] is False and d1["is_delayed"] is False

            reordered = {
                "tx": 500, "rx": 1000, "temp": 48, "disk": 30, "ram": 45.5, "cpu": 20.0,
                "send_delay_s": 1.2, "collected_at": base_ts,
                "seq": 1, "session_id": "sess-1", "boot_id": "boot-a",
                "device_profile": "laptop_rehearsal", "device_id": "laptop-01",
            }
            code, d2, _, _ = json_post(f"{base_url}/api/metrics", reordered, token=tok_metrics)
            assert code == 200 and d2["duplicate"] is True and d2["id"] == d1["id"]

            code, d3, _, _ = json_post(f"{base_url}/api/metrics", dict(sample_metrics, cpu=99.0), token=tok_metrics)
            assert code == 409 and d3["error"] == "idempotency_conflict"

            code, d4, _, _ = json_post(f"{base_url}/api/metrics", dict(sample_metrics, session_id="sess-2", seq=1, cpu=25.0), token=tok_metrics)
            assert code == 200 and d4["duplicate"] is False and d4["id"] != d1["id"]

            delayed_sample = dict(sample_metrics, session_id="delay-1", seq=10, send_delay_s=20.0, collected_at=base_ts - 20.0)
            code, dm1, _, _ = json_post(f"{base_url}/api/metrics", delayed_sample, token=tok_metrics)
            assert code == 200 and dm1["is_delayed"] is True and dm1["delay_reason"] == "send_delay"

            code, dm2, _, _ = json_post(f"{base_url}/api/metrics", dict(delayed_sample, send_delay_s=25.0), token=tok_metrics)
            assert code == 200 and dm2["duplicate"] is True and dm2["id"] == dm1["id"]

            code, dm3, _, _ = json_post(f"{base_url}/api/metrics", dict(sample_metrics, session_id="delay-1", seq=12, send_delay_s=0.1), token=tok_metrics)
            assert code == 200 and dm3["is_delayed"] is False
            code, dm4, _, _ = json_post(f"{base_url}/api/metrics", dict(sample_metrics, session_id="delay-1", seq=11, send_delay_s=0.1), token=tok_metrics)
            assert code == 200 and dm4["is_delayed"] is True and dm4["delay_reason"] == "out_of_order"

            now_chk = time.time()
            assert db.is_fresh_for_recovery(now_chk - 2.0, 0, now_ts=now_chk) is True
            assert db.is_fresh_for_recovery(now_chk - 1.0, 1, now_ts=now_chk) is False
            assert db.is_fresh_for_recovery(now_chk - 20.0, 0, now_ts=now_chk) is False
            assert db.is_fresh_for_recovery(now_chk + 5.0, 0, now_ts=now_chk) is False
            conn = db.get_connection(db_path)
            try:
                rows = conn.execute(
                    "SELECT id, received_at, is_delayed FROM telemetry WHERE device_id='laptop-01' AND source='agent' AND session_id='delay-1'"
                ).fetchall()
                eligible = [r["id"] for r in rows if db.is_fresh_for_recovery(r["received_at"], r["is_delayed"], now_ts=time.time())]
                assert eligible == [dm3["id"]], f"Delayed rows leaked into recovery candidates: {eligible}"
            finally:
                conn.close()
            print("[PASS] Idempotent retry (200), conflict (409), session restart, delayed exclusion from recovery")

            # 7. Hardware telemetry: target_device_id, mandatory timing, bidirectional sensor_ok/raw_status
            hw_base = {
                "device_id": "esp32-01",
                "target_device_id": "laptop-01",
                "device_profile": "laptop_rehearsal",
                "boot_id": "esp-boot-1",
                "session_id": "br-1",
                "seq": 1,
                "collected_at": base_ts,
                "send_delay_s": 0.05,
                "surface": None,
                "sensor_ok": False,
                "raw_status": "sensor_disconnected",
                "voltage": None,
                "current": None,
            }
            assert json_post(f"{base_url}/api/hardware", {k: v for k, v in hw_base.items() if k != "target_device_id"}, token=tok_hw)[0] == 400
            assert json_post(f"{base_url}/api/hardware", {k: v for k, v in hw_base.items() if k != "collected_at"}, token=tok_hw)[0] == 400
            assert json_post(f"{base_url}/api/hardware", {k: v for k, v in hw_base.items() if k != "send_delay_s"}, token=tok_hw)[0] == 400
            code, d_tgt, _, _ = json_post(f"{base_url}/api/hardware", dict(hw_base, target_device_id="pi4-01"), token=tok_hw)
            assert code == 403 and d_tgt["error"] == "sensor_target_mismatch"

            for bad_hw in [
                dict(hw_base, sensor_ok=True, surface=None, raw_status="ok"),
                dict(hw_base, sensor_ok=False, surface=25.0, raw_status="sensor_disconnected"),
                dict(hw_base, sensor_ok=True, surface=25.0, raw_status="sensor_disconnected"),
                dict(hw_base, sensor_ok=False, surface=None, raw_status="ok"),
                dict(hw_base, sensor_ok=True, surface=-127.0, raw_status="ok"),
            ]:
                assert json_post(f"{base_url}/api/hardware", bad_hw, token=tok_hw)[0] == 400

            code, h1, _, _ = json_post(f"{base_url}/api/hardware", hw_base, token=tok_hw)
            assert code == 200 and h1["duplicate"] is False
            code, h2, _, _ = json_post(
                f"{base_url}/api/hardware",
                dict(hw_base, seq=2, surface=29.75, sensor_ok=True, raw_status="ok"),
                token=tok_hw,
            )
            assert code == 200 and h2["duplicate"] is False
            conn = db.get_connection(db_path)
            try:
                assert conn.execute("SELECT target_device_id FROM hardware_telemetry WHERE id = ?", (h2["id"],)).fetchone()[0] == "laptop-01"
            finally:
                conn.close()
            print("[PASS] Hardware target association, mandatory timing, bidirectional sensor_ok/raw_status")

            # 8. Probe URL validation, unknown health semantics, gateway non-masking, and atomicity
            cycle_id = f"cyc-{uuid.uuid4().hex[:12]}"
            probe_payload = {
                "device_id": "laptop-01",
                "device_profile": "laptop_rehearsal",
                "session_id": "pr-1",
                "seq": 1,
                "collected_at": base_ts,
                "send_delay_s": 0.05,
                "probe_cycle_id": cycle_id,
                "checks": [
                    {"layer": "web", "status": "ok", "ok": True, "http_status": 200, "latency_ms": 12.4, "target_url": "http://127.0.0.1:8080/"},
                    {"layer": "api", "status": "ok", "ok": True, "http_status": 200, "latency_ms": 8.2, "target_url": "http://[::1]:8000/api/health/live"},
                    {"layer": "db", "status": "skipped", "ok": None, "skip_reason": "not_configured"},
                ],
            }
            code, p1, _, _ = json_post(f"{base_url}/api/probes", probe_payload, token=tok_probes)
            assert code == 200 and p1["duplicate"] is False
            assert p1["layer_health"] == {"gateway": "unknown", "web": "healthy", "api": "healthy", "db": "unknown"}, p1

            code, p2, _, _ = json_post(
                f"{base_url}/api/probes",
                dict(probe_payload, checks=list(reversed(probe_payload["checks"])), send_delay_s=0.9),
                token=tok_probes,
            )
            assert code == 200 and p2["duplicate"] is True and p2["id"] == p1["id"]
            assert p2["layer_health"] == p1["layer_health"]

            assert json_post(f"{base_url}/api/probes", {k: v for k, v in dict(probe_payload, seq=2, probe_cycle_id="cyc-nt-1").items() if k != "collected_at"}, token=tok_probes)[0] == 400
            assert json_post(f"{base_url}/api/probes", {k: v for k, v in dict(probe_payload, seq=3, probe_cycle_id="cyc-nt-2").items() if k != "send_delay_s"}, token=tok_probes)[0] == 400
            assert json_post(f"{base_url}/api/probes", dict(probe_payload, seq=4, probe_cycle_id=cycle_id + "\n"), token=tok_probes)[0] == 400

            code, p3, _, _ = json_post(f"{base_url}/api/probes", dict(probe_payload, seq=5), token=tok_probes)
            assert code == 409 and p3["error"] == "probe_cycle_id_conflict"

            bad_urls = [
                "http://[invalid",
                "http://localhost:abc/",
                "http://localhost:99999/",
                "http://localhost:0/",
                "http://localhost:/",
                "http://:8080/",
                "http://user:pass@127.0.0.1:8080/",
                "http://127.0.0.1:8080/ bad",
                "ftp://127.0.0.1/",
                "http://bad_host.local/",
            ]
            for idx, bad_url in enumerate(bad_urls, start=10):
                bad_p = dict(
                    probe_payload, seq=idx, probe_cycle_id=f"cyc-url-{idx}",
                    checks=[{"layer": "web", "status": "ok", "ok": True, "http_status": 200, "target_url": bad_url}],
                )
                assert json_post(f"{base_url}/api/probes", bad_p, token=tok_probes)[0] == 400, bad_url

            bad_check_sets = [
                [{"layer": "web", "status": "ok", "ok": True, "http_status": 503}],
                [{"layer": "web", "status": "ok", "ok": True, "http_status": 200, "error_detail": "boom"}],
                [{"layer": "web", "status": "ok", "ok": False, "http_status": 200}],
                [{"layer": "web", "status": "ok", "ok": True}],  # missing HTTP success evidence
                [{"layer": "api", "status": "ok", "ok": True}],
                [{"layer": "db", "status": "ok", "ok": True}],
                [{"layer": "web", "status": "fail", "ok": False, "http_status": 200}],
                [{"layer": "web", "status": "fail", "ok": False}],
                [{"layer": "web", "status": "skipped", "ok": None}],
                [{"layer": "web", "status": "skipped", "ok": None, "http_status": 200, "skip_reason": "not_configured"}],
                [{"layer": "web", "status": "ok", "ok": True, "http_status": 200}, {"layer": "web", "status": "fail", "ok": False, "error_detail": "x"}],
                [{"layer": "web", "status": "fail", "ok": False, "error_detail": "conn refused"}, {"layer": "api", "status": "ok", "ok": True, "http_status": 200}],
                [{"layer": "web", "status": "ok", "ok": True, "http_status": 200}, {"layer": "api", "status": "skipped", "ok": None, "skip_reason": "masked_by_web"}],
                [{"layer": "gateway", "status": "ok", "ok": True}, {"layer": "web", "status": "skipped", "ok": None, "skip_reason": "masked_by_gateway"}],
                [{"layer": "api", "status": "skipped", "ok": None, "skip_reason": "masked_by_api"}],
            ]
            for idx, checks in enumerate(bad_check_sets, start=30):
                bad_p = dict(probe_payload, seq=idx, probe_cycle_id=f"cyc-bad-{idx}", checks=checks)
                assert json_post(f"{base_url}/api/probes", bad_p, token=tok_probes)[0] == 400, f"set #{idx}: {checks!r}"

            # Gateway-only TCP/ICMP check (http_status optional), missing app layers -> unknown
            code, p_gw, _, _ = json_post(
                f"{base_url}/api/probes",
                dict(probe_payload, seq=48, probe_cycle_id=f"cyc-gw-{uuid.uuid4().hex[:8]}", checks=[{"layer": "gateway", "status": "ok", "ok": True, "latency_ms": 2.1}]),
                token=tok_probes,
            )
            assert code == 200 and p_gw["layer_health"] == {"gateway": "healthy", "web": "unknown", "api": "unknown", "db": "unknown"}, p_gw

            # Gateway failure MUST NOT automatically mask server checks
            code, p_gw_fail, _, _ = json_post(
                f"{base_url}/api/probes",
                dict(
                    probe_payload,
                    seq=49,
                    probe_cycle_id=f"cyc-gwf-{uuid.uuid4().hex[:8]}",
                    checks=[
                        {"layer": "gateway", "status": "fail", "ok": False, "error_detail": "icmp timeout"},
                        {"layer": "web", "status": "ok", "ok": True, "http_status": 200, "latency_ms": 10.0},
                        {"layer": "api", "status": "ok", "ok": True, "http_status": 200, "latency_ms": 6.0},
                        {"layer": "db", "status": "ok", "ok": True, "http_status": 200, "latency_ms": 3.0},
                    ],
                ),
                token=tok_probes,
            )
            assert code == 200 and p_gw_fail["layer_health"] == {"gateway": "failed", "web": "healthy", "api": "healthy", "db": "healthy"}, p_gw_fail

            # Valid HTTP 200 content-mismatch failure + app-layer masking -> 200
            code, pm, _, _ = json_post(
                f"{base_url}/api/probes",
                dict(
                    probe_payload,
                    seq=50,
                    probe_cycle_id=f"cyc-mask-{uuid.uuid4().hex[:8]}",
                    checks=[
                        {"layer": "web", "status": "fail", "ok": False, "http_status": 200, "error_detail": "missing health marker"},
                        {"layer": "api", "status": "skipped", "ok": None, "skip_reason": "masked_by_web"},
                        {"layer": "db", "status": "skipped", "ok": None, "skip_reason": "masked_by_web"},
                    ],
                ),
                token=tok_probes,
            )
            assert code == 200 and pm["layer_health"] == {"gateway": "unknown", "web": "failed", "api": "unknown", "db": "unknown"}, pm
            assert db.classify_probe_cycle([{"layer": "web", "status": "ok", "ok": 1, "http_status": None}]) == {
                "gateway": "unknown", "web": "unknown", "api": "unknown", "db": "unknown"
            }
            print("[PASS] Probe URLs, HTTP 2xx evidence, missing=unknown, gateway non-masking, and masking rules")

            # 9. Ticket close lifecycle checks
            assert http_req("POST", f"{base_url}/api/tickets/99999/close", b"", {"X-Token": tok_op})[0] == 409
            assert http_req("POST", f"{base_url}/api/tickets/{open_ticket_id}/close", b"", {"X-Token": tok_op})[0] == 409
            assert http_req("POST", f"{base_url}/api/tickets/{rec_ticket_id}/close", b"", {"X-Token": tok_op_other})[0] == 403
            code, c1, _, _ = http_req("POST", f"{base_url}/api/tickets/{rec_ticket_id}/close", b"", {"X-Token": tok_op})
            assert code == 200 and c1["status"] == "CLOSED"
            assert http_req("POST", f"{base_url}/api/tickets/{rec_ticket_id}/close", b"", {"X-Token": tok_op})[0] == 409

            conn = db.get_connection(db_path)
            try:
                now = time.time()
                with db.write_transaction(conn):
                    conn.execute(
                        """
                        INSERT INTO tickets (device_id, category, severity, owner, evidence, status, created_at, updated_at)
                        VALUES ('laptop-01', 'web', 'high', 'application', 'later incident', 'OPEN', ?, ?)
                        """,
                        (now, now),
                    )
                assert conn.execute(
                    "SELECT COUNT(*) FROM ticket_events WHERE ticket_id = ? AND event_type = 'CLOSED'",
                    (rec_ticket_id,),
                ).fetchone()[0] == 1
            finally:
                conn.close()
            print("[PASS] Ticket close endpoint (409 missing/open/closed, 403 device, 200 close, new active after close)")

            # 10. SQLite busy timeout alignment check (< 3.0s collector timeout)
            lock_conn = db.get_connection(db_path, busy_timeout_ms=db.WORKER_BUSY_TIMEOUT_MS)
            try:
                lock_conn.execute("BEGIN EXCLUSIVE")
                try:
                    code, busy_body, busy_hdrs, busy_ms = json_post(
                        f"{base_url}/api/metrics",
                        dict(sample_metrics, session_id="busy-1", seq=1),
                        token=tok_metrics,
                    )
                finally:
                    if lock_conn.in_transaction:
                        lock_conn.execute("ROLLBACK")
            finally:
                lock_conn.close()
            assert code == 503 and busy_body.get("error") == "database_busy"
            assert busy_hdrs.get("retry-after") == "1"
            assert busy_ms < db.COLLECTOR_HTTP_TIMEOUT_S * 1000.0
            print(
                f"[PASS] SQLite busy fast-fail (HTTP 503 + Retry-After: 1 in {busy_ms:.1f} ms, "
                f"less than {db.COLLECTOR_HTTP_TIMEOUT_S * 1000:.0f} ms collector timeout)"
            )

            # 11. Concurrent stress test: 50 requests with up to 20 concurrent clients
            def send_one(seq_num: int) -> tuple[int, dict, float]:
                payload = dict(sample_metrics, session_id="stress-1", seq=seq_num, cpu=float(seq_num % 100))
                code_, body_, _, ms_ = json_post(f"{base_url}/api/metrics", payload, token=tok_metrics)
                return code_, body_, ms_

            with ThreadPoolExecutor(max_workers=20) as pool:
                results = list(pool.map(send_one, range(100, 150)))

            latencies = sorted(r[2] for r in results)
            errors = [(r[0], r[1]) for r in results if r[0] != 200 or r[1].get("duplicate") is not False]
            assert not errors, f"Concurrent stress errors: {errors[:5]}"

            conn = db.get_connection(db_path)
            try:
                assert conn.execute(
                    "SELECT COUNT(*) FROM telemetry WHERE device_id='laptop-01' AND source='agent' AND session_id='stress-1'"
                ).fetchone()[0] == 50
                ooo_count = conn.execute(
                    "SELECT COUNT(*) FROM telemetry WHERE device_id='laptop-01' AND source='agent' AND session_id='stress-1' AND delay_reason='out_of_order'"
                ).fetchone()[0]
                probe_row_count = conn.execute("SELECT COUNT(*) FROM probe_results").fetchone()[0]
                assert probe_row_count == 11, f"Expected 11 probe_results rows, got {probe_row_count}"
            finally:
                conn.close()

            p95 = latencies[min(len(latencies) - 1, int(len(latencies) * 0.95))]
            print(
                f"[PASS] Concurrent stress (50 requests with up to 20 concurrent clients): 50/50 HTTP 200, "
                f"out_of_order_flagged={ooo_count} | latency ms min={latencies[0]:.1f} "
                f"median={statistics.median(latencies):.1f} p95={p95:.1f} max={latencies[-1]:.1f}"
            )
            print("ALL PHASE 7.2 CHECKS PASSED")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


if __name__ == "__main__":
    run_all()
