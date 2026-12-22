from __future__ import annotations

import json
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from typing import Any

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

import db  # noqa: E402
import evaluator  # noqa: E402
import notifier  # noqa: E402


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port(port: int, proc: subprocess.Popen[str], timeout_s: float = 8.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"process exited early rc={proc.returncode}: {err}")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise RuntimeError(f"port {port} did not open in time")


def wait_http(url: str, proc: subprocess.Popen[str], timeout_s: float = 8.0) -> None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"server exited early rc={proc.returncode}: {err}")
        try:
            with opener.open(url, timeout=1.0) as r:
                if r.status == 200:
                    return
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"timed out waiting for {url}")


def discover_delay_params(conn: sqlite3.Connection, table_name: str) -> tuple[str, float]:
    """Read actual table DDL so delayed fixtures satisfy existing SQLite constraints."""
    sql = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table_name,)
    ).fetchone()["sql"]
    m_in = re.search(r"delay_reason\s+IN\s*\(([^)]+)\)", sql, re.IGNORECASE)
    if m_in:
        opts = re.findall(r"'([^']+)'", m_in.group(1))
        preferred = (
            "send_delay",
            "high_send_delay",
            "network_delay",
            "backlog",
            "late_delivery",
            "clock_skew",
            "delayed",
        )
        reason = next((o for p in preferred for o in opts if p in o.lower()), opts[0])
    else:
        reason = "send_delay_exceeded"

    m_thr = re.search(r"send_delay_s\s*>=?\s*(\d+(?:\.\d+)?)", sql, re.IGNORECASE)
    delayed_send_s = max(12.0, float(m_thr.group(1)) + 2.0) if m_thr else 12.0
    return reason, delayed_send_s


def make_db(tmp: str, name: str) -> tuple[str, sqlite3.Connection]:
    path = os.path.join(tmp, f"{name}.db")
    db.init_db(path)
    return path, db.get_connection(path, busy_timeout_ms=db.WORKER_BUSY_TIMEOUT_MS)


def insert_tel(
    conn: sqlite3.Connection,
    seq: int,
    received_at: float,
    cpu: float,
    temp: float | None = 50.0,
    *,
    device_id: str = "laptop-01",
    is_delayed: int = 0,
    send_delay_s: float | None = None,
    delay_reason: str | None = None,
) -> int:
    if is_delayed:
        auto_reason, auto_delay = discover_delay_params(conn, "telemetry")
        delay_reason = auto_reason if delay_reason is None else delay_reason
        send_delay_s = auto_delay if send_delay_s is None else send_delay_s
    else:
        send_delay_s = 0.05 if send_delay_s is None else send_delay_s
    collected_at = received_at - send_delay_s
    with db.write_transaction(conn):
        cur = conn.execute(
            """
            INSERT INTO telemetry (
                received_at, collected_at, send_delay_s, is_delayed, delay_reason,
                device_id, device_profile, source, boot_id, session_id, seq,
                cpu, ram, disk, disk_path, temp, payload_hash
            ) VALUES (?, ?, ?, ?, ?, ?, 'laptop_rehearsal', 'agent', 'b1', ?, ?, ?, 30.0, 35.0, '/', ?, ?)
            """,
            (
                received_at, collected_at, send_delay_s, is_delayed, delay_reason,
                device_id, f"s-{device_id}", seq, cpu, temp, f"h-tel-{device_id}-{seq}",
            ),
        )
        return int(cur.lastrowid)


def insert_hw(
    conn: sqlite3.Connection,
    seq: int,
    received_at: float,
    sensor_ok: int,
    raw_status: str,
    surface: float | None,
    *,
    device_id: str = "esp32-01",
    target_device_id: str = "laptop-01",
    is_delayed: int = 0,
    send_delay_s: float | None = None,
    delay_reason: str | None = None,
) -> int:
    if is_delayed:
        auto_reason, auto_delay = discover_delay_params(conn, "hardware_telemetry")
        delay_reason = auto_reason if delay_reason is None else delay_reason
        send_delay_s = auto_delay if send_delay_s is None else send_delay_s
    else:
        send_delay_s = 0.05 if send_delay_s is None else send_delay_s
    collected_at = received_at - send_delay_s
    with db.write_transaction(conn):
        cur = conn.execute(
            """
            INSERT INTO hardware_telemetry (
                received_at, collected_at, send_delay_s, is_delayed, delay_reason,
                device_id, target_device_id, device_profile, source, boot_id, session_id, seq,
                surface, sensor_ok, raw_status, payload_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'laptop_rehearsal', 'serial_bridge', 'eb1', ?, ?, ?, ?, ?, ?)
            """,
            (
                received_at, collected_at, send_delay_s, is_delayed, delay_reason,
                device_id, target_device_id, f"bs-{device_id}", seq, surface, sensor_ok, raw_status,
                f"h-hw-{device_id}-{seq}",
            ),
        )
        return int(cur.lastrowid)


def insert_probe(
    conn: sqlite3.Connection,
    seq: int,
    received_at: float,
    checks: list[dict[str, Any]],
    *,
    device_id: str = "laptop-01",
    is_delayed: int = 0,
    send_delay_s: float | None = None,
    delay_reason: str | None = None,
) -> int:
    if is_delayed:
        auto_reason, auto_delay = discover_delay_params(conn, "probe_cycles")
        delay_reason = auto_reason if delay_reason is None else delay_reason
        send_delay_s = auto_delay if send_delay_s is None else send_delay_s
    else:
        send_delay_s = 0.05 if send_delay_s is None else send_delay_s
    collected_at = received_at - send_delay_s
    with db.write_transaction(conn):
        cur = conn.execute(
            """
            INSERT INTO probe_cycles (
                received_at, collected_at, send_delay_s, is_delayed, delay_reason,
                probe_cycle_id, device_id, device_profile, source, session_id, seq, payload_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'laptop_rehearsal', 'probe_runner', 'ps1', ?, ?)
            """,
            (
                received_at, collected_at, send_delay_s, is_delayed, delay_reason,
                f"cyc-{device_id}-{seq}", device_id, seq, f"h-pr-{device_id}-{seq}",
            ),
        )
        cid = int(cur.lastrowid)
        for c in checks:
            conn.execute(
                """
                INSERT INTO probe_results (cycle_id, layer, status, ok, http_status, latency_ms, error_detail, skip_reason)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cid, c["layer"], c["status"], c.get("ok"), c.get("http_status"),
                    c.get("latency_ms"), c.get("error_detail"), c.get("skip_reason"),
                ),
            )
        return cid


def post_close(base_url: str, ticket_id: int, token: str) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        f"{base_url}/api/tickets/{ticket_id}/close",
        data=b"",
        headers={"X-Token": token},
        method="POST",
    )
    try:
        with opener.open(req, timeout=5.0) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def run_all() -> None:
    with tempfile.TemporaryDirectory(prefix="aiops_p74_rev2_") as tmp:
        _, probe_conn = make_db(tmp, "inspect")
        for t in ("telemetry", "hardware_telemetry", "probe_cycles"):
            r, d = discover_delay_params(probe_conn, t)
            print(f"[fixture] table={t} delay_reason={r!r} delayed_send_delay_s={d}")
        probe_conn.close()

        # --- Test 1: Heartbeat staleness per active device + ESP32 silence + windowed heartbeat recovery ---
        _, c_hb = make_db(tmp, "heartbeat")
        try:
            cfg = evaluator.EvalConfig(
                strikes=3, recoveries=3, recovery_window_s=10.0,
                heartbeat_timeout_s=30.0, max_sample_age_s=15.0,
            )
            t0 = time.time()
            insert_tel(c_hb, 1, t0, cpu=20.0, device_id="laptop-01")
            insert_tel(c_hb, 1, t0, cpu=20.0, device_id="laptop-02")
            insert_hw(c_hb, 1, t0, 1, "ok", 30.0, device_id="esp32-01", target_device_id="laptop-01")
            evaluator.evaluate_once(c_hb, cfg, now_ts=t0 + 0.5)

            insert_tel(c_hb, 2, t0 + 35.0, cpu=20.0, device_id="laptop-02")
            s_stale = evaluator.evaluate_once(c_hb, cfg, now_ts=t0 + 35.5)
            assert s_stale["opened"] == 2, s_stale
            t_l1 = c_hb.execute(
                "SELECT id, status, owner FROM tickets WHERE device_id='laptop-01' AND category='unreachable'"
            ).fetchone()
            t_esp = c_hb.execute(
                "SELECT id, status, owner FROM tickets WHERE device_id='esp32-01' AND category='anomaly'"
            ).fetchone()
            assert t_l1 is not None and t_l1["status"] == "OPEN" and t_l1["owner"] == "infrastructure"
            assert t_esp is not None and t_esp["status"] == "OPEN" and t_esp["owner"] == "hardware"
            assert c_hb.execute("SELECT COUNT(*) FROM tickets WHERE device_id='laptop-02'").fetchone()[0] == 0

            # Delayed telemetry must not recover heartbeat.
            insert_tel(c_hb, 2, t0 + 36.0, cpu=20.0, device_id="laptop-01", is_delayed=1)
            evaluator.evaluate_once(c_hb, cfg, now_ts=t0 + 36.5)
            assert c_hb.execute("SELECT recovery_count FROM tickets WHERE id=?", (t_l1["id"],)).fetchone()[0] == 0

            # 2 fresh rows, then gap > recovery_window_s (15s > 10s, < heartbeat_timeout 30s) expires first 2!
            insert_tel(c_hb, 3, t0 + 37.0, cpu=20.0, device_id="laptop-01")
            insert_tel(c_hb, 4, t0 + 38.0, cpu=20.0, device_id="laptop-01")
            evaluator.evaluate_once(c_hb, cfg, now_ts=t0 + 38.5)
            assert c_hb.execute("SELECT recovery_count FROM tickets WHERE id=?", (t_l1["id"],)).fetchone()[0] == 2

            insert_tel(c_hb, 5, t0 + 53.0, cpu=20.0, device_id="laptop-01")
            evaluator.evaluate_once(c_hb, cfg, now_ts=t0 + 53.5)
            hb_after_gap = c_hb.execute("SELECT status, recovery_count FROM tickets WHERE id=?", (t_l1["id"],)).fetchone()
            assert hb_after_gap["status"] == "OPEN" and hb_after_gap["recovery_count"] == 1, dict(hb_after_gap)

            # 2 more within recovery_window_s -> RECOVERED.
            insert_tel(c_hb, 6, t0 + 55.0, cpu=20.0, device_id="laptop-01")
            insert_tel(c_hb, 7, t0 + 56.0, cpu=20.0, device_id="laptop-01")
            evaluator.evaluate_once(c_hb, cfg, now_ts=t0 + 56.5)
            assert c_hb.execute("SELECT status FROM tickets WHERE id=?", (t_l1["id"],)).fetchone()[0] == "RECOVERED"

            # Silence again immediately invalidates RECOVERED -> OPEN.
            evaluator.evaluate_once(c_hb, cfg, now_ts=t0 + 92.0)
            re_l1 = c_hb.execute("SELECT status, recovered_at FROM tickets WHERE id=?", (t_l1["id"],)).fetchone()
            assert re_l1["status"] == "OPEN" and re_l1["recovered_at"] is None
            print("[PASS] Heartbeat staleness + ESP32 silence + windowed heartbeat recovery + recurrence REOPENED")
        finally:
            c_hb.close()

        # --- Test 2: Windowed non-consecutive strikes (default) + optional consecutive mode ---
        _, c_win = make_db(tmp, "window")
        try:
            cfg = evaluator.EvalConfig(
                strikes=3, strike_window_s=60.0, consecutive_strikes=False,
                recoveries=3, heartbeat_timeout_s=120.0,
            )
            t0 = time.time()
            insert_tel(c_win, 1, t0, cpu=92.0)
            insert_tel(c_win, 2, t0 + 5.0, cpu=93.0)
            assert evaluator.evaluate_once(c_win, cfg, now_ts=t0 + 5.5)["opened"] == 0

            # Jump past strike_window_s (80s > 60s): old 2 strikes expire.
            insert_tel(c_win, 3, t0 + 80.0, cpu=94.0)
            assert evaluator.evaluate_once(c_win, cfg, now_ts=t0 + 80.5)["opened"] == 0

            # Flapping within strike_window_s: bad (seq=3), good (seq=4), bad (seq=5), good (seq=6), bad (seq=7) -> OPENS!
            insert_tel(c_win, 4, t0 + 84.0, cpu=25.0)
            insert_tel(c_win, 5, t0 + 88.0, cpu=95.0)
            insert_tel(c_win, 6, t0 + 92.0, cpu=25.0)
            assert evaluator.evaluate_once(c_win, cfg, now_ts=t0 + 92.5)["opened"] == 0
            insert_tel(c_win, 7, t0 + 96.0, cpu=96.0)
            assert evaluator.evaluate_once(c_win, cfg, now_ts=t0 + 96.5)["opened"] == 1

            # Verify strict consecutive_strikes=True mode separately on laptop-02.
            cfg_cons = evaluator.EvalConfig(
                strikes=3, strike_window_s=60.0, consecutive_strikes=True,
                recoveries=3, heartbeat_timeout_s=120.0,
            )
            insert_tel(c_win, 1, t0 + 100.0, cpu=92.0, device_id="laptop-02")
            insert_tel(c_win, 2, t0 + 101.0, cpu=93.0, device_id="laptop-02")
            insert_tel(c_win, 3, t0 + 102.0, cpu=20.0, device_id="laptop-02")  # resets strikes in consecutive mode
            insert_tel(c_win, 4, t0 + 103.0, cpu=94.0, device_id="laptop-02")
            assert evaluator.evaluate_once(c_win, cfg_cons, now_ts=t0 + 103.5)["opened"] == 0
            insert_tel(c_win, 5, t0 + 104.0, cpu=95.0, device_id="laptop-02")
            insert_tel(c_win, 6, t0 + 105.0, cpu=96.0, device_id="laptop-02")
            assert evaluator.evaluate_once(c_win, cfg_cons, now_ts=t0 + 105.5)["opened"] == 1
            print("[PASS] Windowed non-consecutive strikes (flapping caught, old strikes expire) + consecutive mode")
        finally:
            c_win.close()

        # --- Test 3: Sensor-health separation + independent thermal subsignal recovery (former line 372) ---
        _, c_th = make_db(tmp, "thermal")
        try:
            cfg = evaluator.EvalConfig(
                strikes=3, strike_window_s=60.0, recoveries=3, recovery_window_s=60.0,
                heartbeat_timeout_s=120.0, max_sample_age_s=15.0,
                cpu_temp_open_threshold=85.0, cpu_temp_recover_threshold=75.0,
                surface_temp_open_threshold=45.0, surface_temp_recover_threshold=40.0,
            )
            t0 = time.time()
            # 3a: ESP32 disconnect -> (esp32-01, anomaly), NOT (laptop-01, thermal).
            for seq, dt in ((1, 0.0), (2, 1.0), (3, 2.0)):
                insert_hw(c_th, seq, t0 + dt, 0, "sensor_disconnected", None, device_id="esp32-01", target_device_id="laptop-01")
                evaluator.evaluate_once(c_th, cfg, now_ts=t0 + dt + 0.2)
            assert c_th.execute("SELECT status FROM tickets WHERE device_id='esp32-01' AND category='anomaly'").fetchone()[0] == "OPEN"
            assert c_th.execute("SELECT COUNT(*) FROM tickets WHERE device_id='laptop-01' AND category='thermal'").fetchone()[0] == 0

            # 3b: CPU overheats -> (laptop-01, thermal) OPEN; ESP32 recovery recovers anomaly ONLY.
            for seq, dt in ((1, 3.0), (2, 4.0), (3, 5.0)):
                insert_tel(c_th, seq, t0 + dt, cpu=20.0, temp=90.0, device_id="laptop-01")
                evaluator.evaluate_once(c_th, cfg, now_ts=t0 + dt + 0.2)
            for seq, dt in ((4, 6.0), (5, 7.0), (6, 8.0)):
                insert_hw(c_th, seq, t0 + dt, 1, "ok", 30.0, device_id="esp32-01", target_device_id="laptop-01")
                evaluator.evaluate_once(c_th, cfg, now_ts=t0 + dt + 0.2)
            assert c_th.execute("SELECT status FROM tickets WHERE device_id='esp32-01' AND category='anomaly'").fetchone()[0] == "RECOVERED"
            assert c_th.execute("SELECT status FROM tickets WHERE device_id='laptop-01' AND category='thermal'").fetchone()[0] == "OPEN"

            # 3c: Former line 372 failure — cooled hw_surface clears its own fault while cpu_temp is elevated,
            # then cpu_temp promotes to fault, cools 3x, and ticket recovers WITHOUT needing extra hw_surface samples!
            for seq, dt in ((1, 9.0), (2, 10.0), (3, 11.0)):
                insert_hw(c_th, seq, t0 + dt, 1, "ok", 52.0, device_id="esp32-02", target_device_id="laptop-02")
                evaluator.evaluate_once(c_th, cfg, now_ts=t0 + dt + 0.2)
            assert c_th.execute("SELECT status FROM tickets WHERE device_id='laptop-02' AND category='thermal'").fetchone()[0] == "OPEN"

            insert_tel(c_th, 1, t0 + 12.0, cpu=20.0, temp=91.0, device_id="laptop-02")
            insert_tel(c_th, 2, t0 + 13.0, cpu=20.0, temp=92.0, device_id="laptop-02")
            evaluator.evaluate_once(c_th, cfg, now_ts=t0 + 13.2)

            for seq, dt in ((4, 14.0), (5, 15.0), (6, 16.0)):
                insert_hw(c_th, seq, t0 + dt, 1, "ok", 30.0, device_id="esp32-02", target_device_id="laptop-02")
                evaluator.evaluate_once(c_th, cfg, now_ts=t0 + dt + 0.2)
            # hw_surface is now independently 'ok', yet ticket stays OPEN due to elevated cpu_temp!
            st_row = json.loads(
                c_th.execute("SELECT state_json FROM evaluator_state WHERE stream_key='shared_thermal'").fetchone()[0]
            )
            assert st_row["laptop-02"]["hw_surface"]["state"] == "ok", st_row["laptop-02"]
            assert st_row["laptop-02"]["cpu_temp"]["elevated"] is True
            assert len(st_row["laptop-02"]["cpu_temp"]["bad_obs"]) == 2
            assert c_th.execute("SELECT status FROM tickets WHERE device_id='laptop-02' AND category='thermal'").fetchone()[0] == "OPEN"

            insert_tel(c_th, 3, t0 + 17.0, cpu=20.0, temp=93.0, device_id="laptop-02")
            insert_tel(c_th, 4, t0 + 18.0, cpu=20.0, temp=80.0, device_id="laptop-02")
            evaluator.evaluate_once(c_th, cfg, now_ts=t0 + 18.2)
            assert c_th.execute("SELECT status FROM tickets WHERE device_id='laptop-02' AND category='thermal'").fetchone()[0] == "OPEN"

            for seq, dt in ((5, 19.0), (6, 20.0), (7, 21.0)):
                insert_tel(c_th, seq, t0 + dt, cpu=20.0, temp=70.0, device_id="laptop-02")
                evaluator.evaluate_once(c_th, cfg, now_ts=t0 + dt + 0.2)
            assert c_th.execute("SELECT status FROM tickets WHERE device_id='laptop-02' AND category='thermal'").fetchone()[0] == "RECOVERED"

            # Single fresh overheating observation while RECOVERED immediately invalidates RECOVERED -> OPEN!
            insert_tel(c_th, 8, t0 + 22.0, cpu=20.0, temp=89.0, device_id="laptop-02")
            s_reopen_th = evaluator.evaluate_once(c_th, cfg, now_ts=t0 + 22.2)
            assert s_reopen_th["reopened"] == 1
            assert c_th.execute("SELECT status, recovered_at FROM tickets WHERE device_id='laptop-02' AND category='thermal'").fetchone()["status"] == "OPEN"

            # 3d: Two simultaneous confirmed faults (hw_surface + cpu_temp), recovered independently.
            for seq, dt in ((1, 25.0), (2, 26.0), (3, 27.0)):
                insert_hw(c_th, seq, t0 + dt, 1, "ok", 52.0, device_id="esp32-03", target_device_id="laptop-03")
                insert_tel(c_th, seq, t0 + dt, cpu=20.0, temp=92.0, device_id="laptop-03")
                evaluator.evaluate_once(c_th, cfg, now_ts=t0 + dt + 0.2)
            for seq, dt in ((4, 28.0), (5, 29.0), (6, 30.0)):
                insert_hw(c_th, seq, t0 + dt, 1, "ok", 30.0, device_id="esp32-03", target_device_id="laptop-03")
                evaluator.evaluate_once(c_th, cfg, now_ts=t0 + dt + 0.2)
            assert c_th.execute("SELECT status FROM tickets WHERE device_id='laptop-03' AND category='thermal'").fetchone()[0] == "OPEN"
            for seq, dt in ((4, 31.0), (5, 32.0), (6, 33.0)):
                insert_tel(c_th, seq, t0 + dt, cpu=20.0, temp=70.0, device_id="laptop-03")
                evaluator.evaluate_once(c_th, cfg, now_ts=t0 + dt + 0.2)
            assert c_th.execute("SELECT status FROM tickets WHERE device_id='laptop-03' AND category='thermal'").fetchone()[0] == "RECOVERED"

            # 3e: Sole-blocker sub-threshold CPU elevation requires 3 fresh healthy samples to clear.
            for seq, dt in ((1, 35.0), (2, 36.0), (3, 37.0)):
                insert_hw(c_th, seq, t0 + dt, 1, "ok", 52.0, device_id="esp32-04", target_device_id="laptop-04")
                evaluator.evaluate_once(c_th, cfg, now_ts=t0 + dt + 0.2)
            insert_tel(c_th, 1, t0 + 38.0, cpu=20.0, temp=91.0, device_id="laptop-04")
            insert_tel(c_th, 2, t0 + 39.0, cpu=20.0, temp=92.0, device_id="laptop-04")
            evaluator.evaluate_once(c_th, cfg, now_ts=t0 + 39.2)
            for seq, dt in ((4, 40.0), (5, 41.0), (6, 42.0)):
                insert_hw(c_th, seq, t0 + dt, 1, "ok", 30.0, device_id="esp32-04", target_device_id="laptop-04")
                evaluator.evaluate_once(c_th, cfg, now_ts=t0 + dt + 0.2)
            assert c_th.execute("SELECT status FROM tickets WHERE device_id='laptop-04' AND category='thermal'").fetchone()[0] == "OPEN"
            insert_tel(c_th, 3, t0 + 43.0, cpu=20.0, temp=70.0, device_id="laptop-04")
            insert_tel(c_th, 4, t0 + 44.0, cpu=20.0, temp=70.0, device_id="laptop-04")
            evaluator.evaluate_once(c_th, cfg, now_ts=t0 + 44.2)
            assert c_th.execute("SELECT status, recovery_count FROM tickets WHERE device_id='laptop-04' AND category='thermal'").fetchone()["recovery_count"] == 2
            insert_tel(c_th, 5, t0 + 45.0, cpu=20.0, temp=70.0, device_id="laptop-04")
            evaluator.evaluate_once(c_th, cfg, now_ts=t0 + 45.2)
            assert c_th.execute("SELECT status FROM tickets WHERE device_id='laptop-04' AND category='thermal'").fetchone()[0] == "RECOVERED"
            print("[PASS] Independent thermal subsignal recovery (line 372 fixed) + sensor-health separation + immediate thermal reopen")
        finally:
            c_th.close()

        # --- Test 4: Gateway failure alone NOT unreachable + masking + unknown resets recovery + immediate probe reopen ---
        _, c_pr = make_db(tmp, "probes")
        try:
            cfg = evaluator.EvalConfig(strikes=3, recoveries=3, strike_window_s=60.0, recovery_window_s=60.0)
            t0 = time.time()
            gw_only = [
                {"layer": "gateway", "status": "fail", "ok": 0, "error_detail": "ping_timeout"},
                {"layer": "web", "status": "skipped", "ok": None, "skip_reason": "masked_by_gateway"},
                {"layer": "api", "status": "skipped", "ok": None, "skip_reason": "masked_by_gateway"},
                {"layer": "db", "status": "skipped", "ok": None, "skip_reason": "masked_by_gateway"},
            ]
            for seq in (1, 2, 3):
                insert_probe(c_pr, seq, t0 + seq, gw_only)
                evaluator.evaluate_once(c_pr, cfg, now_ts=t0 + seq + 0.2)
            assert c_pr.execute("SELECT COUNT(*) FROM tickets").fetchone()[0] == 0

            web_fail = [
                {"layer": "gateway", "status": "ok", "ok": 1, "latency_ms": 1.0},
                {"layer": "web", "status": "fail", "ok": 0, "http_status": 503, "error_detail": "http_503"},
                {"layer": "api", "status": "skipped", "ok": None, "skip_reason": "masked_by_web"},
                {"layer": "db", "status": "skipped", "ok": None, "skip_reason": "masked_by_web"},
            ]
            for seq in (4, 5, 6):
                insert_probe(c_pr, seq, t0 + seq, web_fail)
                evaluator.evaluate_once(c_pr, cfg, now_ts=t0 + seq + 0.2)
            web_t = c_pr.execute("SELECT id, status FROM tickets WHERE category='web'").fetchone()
            assert web_t is not None and web_t["status"] == "OPEN"
            assert c_pr.execute("SELECT COUNT(*) FROM tickets WHERE category IN ('api', 'db', 'unreachable')").fetchone()[0] == 0

            insert_probe(c_pr, 7, t0 + 7, [{"layer": "web", "status": "ok", "ok": 1, "http_status": 200, "latency_ms": 4.0}])
            evaluator.evaluate_once(c_pr, cfg, now_ts=t0 + 7.2)
            assert c_pr.execute("SELECT recovery_count FROM tickets WHERE id=?", (web_t["id"],)).fetchone()[0] == 1
            insert_probe(c_pr, 8, t0 + 8, [{"layer": "web", "status": "skipped", "ok": None, "skip_reason": "not_configured"}])
            evaluator.evaluate_once(c_pr, cfg, now_ts=t0 + 8.2)
            assert c_pr.execute("SELECT recovery_count FROM tickets WHERE id=?", (web_t["id"],)).fetchone()[0] == 0

            gw_fail_web_ok = [
                {"layer": "gateway", "status": "fail", "ok": 0, "error_detail": "ping_timeout"},
                {"layer": "web", "status": "ok", "ok": 1, "http_status": 200, "latency_ms": 5.0},
                {"layer": "api", "status": "ok", "ok": 1, "http_status": 200, "latency_ms": 4.0},
                {"layer": "db", "status": "ok", "ok": 1, "http_status": 200, "latency_ms": 3.0},
            ]
            for seq in (9, 10, 11):
                insert_probe(c_pr, seq, t0 + seq, gw_fail_web_ok)
                evaluator.evaluate_once(c_pr, cfg, now_ts=t0 + seq + 0.2)
            assert c_pr.execute("SELECT COUNT(*) FROM tickets WHERE category='unreachable'").fetchone()[0] == 0
            assert c_pr.execute("SELECT status FROM tickets WHERE id=?", (web_t["id"],)).fetchone()[0] == "RECOVERED"

            # Single fresh web failure while RECOVERED immediately reopens!
            insert_probe(c_pr, 12, t0 + 12, web_fail)
            s_w_re = evaluator.evaluate_once(c_pr, cfg, now_ts=t0 + 12.2)
            assert s_w_re["reopened"] == 1
            assert c_pr.execute("SELECT status FROM tickets WHERE id=?", (web_t["id"],)).fetchone()[0] == "OPEN"
            print("[PASS] Gateway non-unreachable + masking + unknown resets recovery + immediate probe reopen")
        finally:
            c_pr.close()

        # --- Test 5: Constraint check, hysteresis, bounded recovery window, immediate RECOVERED invalidation, combined age ---
        life_path, c_lf = make_db(tmp, "lifecycle")
        try:
            t0 = time.time()
            rejected = False
            try:
                with db.write_transaction(c_lf):
                    c_lf.execute(
                        """
                        INSERT INTO telemetry (
                            received_at, collected_at, send_delay_s, is_delayed, delay_reason,
                            device_id, device_profile, source, boot_id, session_id, seq,
                            cpu, ram, disk, disk_path, temp, payload_hash
                        ) VALUES (?, ?, 12.0, 1, NULL, 'laptop-01', 'laptop_rehearsal', 'agent', 'b1', 's1', 998, 10.0, 30.0, 35.0, '/', 50.0, 'h-bad')
                        """,
                        (t0, t0 - 12.0),
                    )
            except sqlite3.IntegrityError:
                rejected = True
            assert rejected, "expected SQLite CHECK constraint to reject delayed row missing delay_reason"

            cfg = evaluator.EvalConfig(
                strikes=3, strike_window_s=60.0, recoveries=3, recovery_window_s=10.0,
                max_sample_age_s=6.0, heartbeat_timeout_s=60.0,
                cpu_open_threshold=85.0, cpu_recover_threshold=75.0,
            )
            for seq, dt in ((1, 0.0), (2, 1.0), (3, 2.0)):
                insert_tel(c_lf, seq, t0 + dt, cpu=88.0)
                evaluator.evaluate_once(c_lf, cfg, now_ts=t0 + dt + 0.2)
            tid = int(c_lf.execute("SELECT id FROM tickets WHERE category='cpu' AND status='OPEN'").fetchone()[0])

            # Deadband (80%) cannot recover.
            for seq, dt in ((4, 3.0), (5, 4.0), (6, 5.0)):
                insert_tel(c_lf, seq, t0 + dt, cpu=80.0)
                evaluator.evaluate_once(c_lf, cfg, now_ts=t0 + dt + 0.2)
            assert c_lf.execute("SELECT status, recovery_count FROM tickets WHERE id=?", (tid,)).fetchone()["recovery_count"] == 0

            # Combined sample age: tx_delay=3.0 + elapsed_receipt_age=4.0 = 7.0s > max_sample_age_s=6.0.
            insert_tel(c_lf, 7, t0 + 2.0, cpu=20.0, is_delayed=0, send_delay_s=3.0)
            assert evaluator.evaluate_once(c_lf, cfg, now_ts=t0 + 6.0)["skipped_stale_or_delayed"] == 1
            insert_tel(c_lf, 8, t0 + 6.0, cpu=20.0, is_delayed=1)
            assert evaluator.evaluate_once(c_lf, cfg, now_ts=t0 + 6.2)["skipped_stale_or_delayed"] == 1
            assert c_lf.execute("SELECT recovery_count FROM tickets WHERE id=?", (tid,)).fetchone()[0] == 0

            # Bounded recovery window: 2 fresh healthy at t+7, t+8 -> gap 17s (> recovery_window_s=10s) expires them!
            insert_tel(c_lf, 9, t0 + 7.0, cpu=70.0)
            insert_tel(c_lf, 10, t0 + 8.0, cpu=70.0)
            evaluator.evaluate_once(c_lf, cfg, now_ts=t0 + 8.2)
            assert c_lf.execute("SELECT recovery_count FROM tickets WHERE id=?", (tid,)).fetchone()[0] == 2

            insert_tel(c_lf, 11, t0 + 25.0, cpu=70.0)
            evaluator.evaluate_once(c_lf, cfg, now_ts=t0 + 25.2)
            r_exp = c_lf.execute("SELECT status, recovery_count FROM tickets WHERE id=?", (tid,)).fetchone()
            assert r_exp["status"] == "OPEN" and r_exp["recovery_count"] == 1, dict(r_exp)

            # Deadband resets recovery_count back to 0.
            insert_tel(c_lf, 12, t0 + 26.0, cpu=78.0)
            evaluator.evaluate_once(c_lf, cfg, now_ts=t0 + 26.2)
            assert c_lf.execute("SELECT recovery_count FROM tickets WHERE id=?", (tid,)).fetchone()[0] == 0

            # 3 fresh healthy within recovery_window_s -> RECOVERED.
            for seq, dt in ((13, 27.0), (14, 28.0), (15, 29.0)):
                insert_tel(c_lf, seq, t0 + dt, cpu=70.0)
                evaluator.evaluate_once(c_lf, cfg, now_ts=t0 + dt + 0.2)
            assert c_lf.execute("SELECT status FROM tickets WHERE id=?", (tid,)).fetchone()[0] == "RECOVERED"

            # Deadband and delayed abnormal while RECOVERED do NOT reopen.
            insert_tel(c_lf, 16, t0 + 30.0, cpu=80.0)
            insert_tel(c_lf, 17, t0 + 31.0, cpu=95.0, is_delayed=1)
            evaluator.evaluate_once(c_lf, cfg, now_ts=t0 + 31.2)
            assert c_lf.execute("SELECT status FROM tickets WHERE id=?", (tid,)).fetchone()[0] == "RECOVERED"

            # SINGLE fresh abnormal observation immediately invalidates RECOVERED -> API close returns 409!
            insert_tel(c_lf, 18, t0 + 32.0, cpu=91.0)
            s_imm = evaluator.evaluate_once(c_lf, cfg, now_ts=t0 + 32.2)
            assert s_imm["reopened"] == 1
            re_cpu = c_lf.execute("SELECT status, recovered_at FROM tickets WHERE id=?", (tid,)).fetchone()
            assert re_cpu["status"] == "OPEN" and re_cpu["recovered_at"] is None
            assert c_lf.execute(
                "SELECT COUNT(*) FROM notification_outbox WHERE ticket_id=? AND event_type='REOPENED'", (tid,)
            ).fetchone()[0] == 1

            tok_op = secrets.token_hex(24)
            api_port = free_port()
            tokens_cfg = {
                "device_profiles": {"laptop-01": "laptop_rehearsal"},
                "sensor_targets": {},
                "tokens": [{"name": "op", "token": tok_op, "scopes": ["tickets:close"], "devices": ["laptop-01"]}],
            }
            env_api = dict(
                os.environ,
                AIOPS_DB_PATH=life_path,
                AIOPS_TOKENS_JSON=json.dumps(tokens_cfg),
                AIOPS_BIND_HOST="127.0.0.1",
                AIOPS_PORT=str(api_port),
            )
            p_api = subprocess.Popen(
                [sys.executable, os.path.join(BASE_DIR, "ingest_api.py")],
                env=env_api, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            )
            try:
                wait_http(f"http://127.0.0.1:{api_port}/healthz", p_api)
                c409, b409 = post_close(f"http://127.0.0.1:{api_port}", tid, tok_op)
                assert c409 == 409 and b409.get("error") == "ticket_not_recovered", (c409, b409)

                for seq, dt in ((19, 33.0), (20, 34.0), (21, 35.0)):
                    insert_tel(c_lf, seq, t0 + dt, cpu=20.0)
                    evaluator.evaluate_once(c_lf, cfg, now_ts=t0 + dt + 0.2)
                c200, b200 = post_close(f"http://127.0.0.1:{api_port}", tid, tok_op)
                assert c200 == 200 and b200.get("status") == "CLOSED", (c200, b200)
            finally:
                p_api.terminate()
                p_api.wait(timeout=5)

            for seq, dt in ((22, 36.0), (23, 37.0), (24, 38.0)):
                insert_tel(c_lf, seq, t0 + dt, cpu=93.0)
                evaluator.evaluate_once(c_lf, cfg, now_ts=t0 + dt + 0.2)
            t_new = c_lf.execute("SELECT id FROM tickets WHERE category='cpu' AND status='OPEN'").fetchone()
            assert t_new is not None and int(t_new["id"]) != tid
            print("[PASS] Delay constraint + hysteresis + combined age + bounded recovery window + immediate RECOVERED invalidation (409) + clean close")

        finally:
            c_lf.close()

        # --- Isolated Notifier Test A: retry/backoff (451), early-skip before backoff, SENT ---
        _, c_ntf = make_db(tmp, "notifier_retry")
        try:
            ntf_t0 = time.time()
            with db.write_transaction(c_ntf):
                ntf_tid = int(c_ntf.execute(
                    """
                    INSERT INTO tickets (
                        device_id, category, severity, owner, evidence, status,
                        strike_count, recovery_count, created_at, updated_at
                    ) VALUES ('laptop-01', 'cpu', 'high', 'system', 'retry fixture', 'OPEN', 3, 0, ?, ?)
                    """,
                    (ntf_t0, ntf_t0),
                ).lastrowid)
                retry_id = int(c_ntf.execute(
                    """
                    INSERT INTO notification_outbox (
                        ticket_id, event_type, recipient_role, subject, body,
                        delivery_status, attempt_count, max_attempts, next_retry_at, created_at, updated_at
                    ) VALUES (?, 'OPENED', 'system', 'retry test', 'body', 'PENDING', 0, 5, 0, ?, ?)
                    """,
                    (ntf_tid, ntf_t0, ntf_t0),
                ).lastrowid)

            smtp_port = free_port()
            inbox_path = os.path.join(tmp, "inbox.jsonl")
            p_smtp = subprocess.Popen(
                [sys.executable, os.path.join(BASE_DIR, "mock_smtp.py"), "--port", str(smtp_port), "--inbox", inbox_path, "--fail-first", "1"],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            )
            try:
                wait_port(smtp_port, p_smtp)
                smtp_cfg = notifier.SMTPConfig(host="127.0.0.1", port=smtp_port, retry_base_s=2.0)

                n1 = notifier.process_outbox_once(c_ntf, smtp_cfg, now_ts=ntf_t0 + 40.0, limit=1)
                assert n1 == {"recovered_stale": 0, "attempted": 1, "sent": 0, "retried": 1, "failed": 0}, n1
                r1 = c_ntf.execute(
                    "SELECT delivery_status, attempt_count, last_error FROM notification_outbox WHERE id=?",
                    (retry_id,),
                ).fetchone()
                assert r1["delivery_status"] == "PENDING" and r1["attempt_count"] == 1
                assert "451" in (r1["last_error"] or "")

                # Before retry_base_s (2.0s) expires, row must not be attempted early.
                n_early = notifier.process_outbox_once(c_ntf, smtp_cfg, now_ts=ntf_t0 + 40.5, limit=1)
                assert n_early["attempted"] == 0, n_early

                n2 = notifier.process_outbox_once(c_ntf, smtp_cfg, now_ts=ntf_t0 + 50.0, limit=1)
                assert n2 == {"recovered_stale": 0, "attempted": 1, "sent": 1, "retried": 0, "failed": 0}, n2
                r2 = c_ntf.execute(
                    "SELECT delivery_status, attempt_count, sent_at, last_error FROM notification_outbox WHERE id=?",
                    (retry_id,),
                ).fetchone()
                assert r2["delivery_status"] == "SENT" and r2["attempt_count"] == 2
                assert r2["sent_at"] is not None and r2["last_error"] is None

                with open(inbox_path, "r", encoding="utf-8") as fh:
                    msgs = [json.loads(ln) for ln in fh if ln.strip()]
                assert len(msgs) == 1 and "system@aiops.local" in msgs[0]["rcpt_to"][0]
            finally:
                p_smtp.terminate()
                p_smtp.wait(timeout=5)
        finally:
            c_ntf.close()

        # --- Isolated Notifier Test B: max-attempt FAILED + stale SENDING recovery ---
        _, c_fail = make_db(tmp, "notifier_fail")
        try:
            fail_t0 = time.time()
            dead_port = free_port()
            with db.write_transaction(c_fail):
                fail_tid = int(c_fail.execute(
                    """
                    INSERT INTO tickets (
                        device_id, category, severity, owner, evidence, status,
                        strike_count, recovery_count, created_at, updated_at
                    ) VALUES ('laptop-01', 'cpu', 'high', 'system', 'fail fixture', 'OPEN', 3, 0, ?, ?)
                    """,
                    (fail_t0, fail_t0),
                ).lastrowid)
                fail_id = int(c_fail.execute(
                    """
                    INSERT INTO notification_outbox (
                        ticket_id, event_type, recipient_role, subject, body,
                        delivery_status, attempt_count, max_attempts, next_retry_at, created_at, updated_at
                    ) VALUES (?, 'OPENED', 'system', 'fail test', 'body', 'PENDING', 0, 1, 0, ?, ?)
                    """,
                    (fail_tid, fail_t0, fail_t0),
                ).lastrowid)
                stale_retry_id = int(c_fail.execute(
                    """
                    INSERT INTO notification_outbox (
                        ticket_id, event_type, recipient_role, subject, body,
                        delivery_status, attempt_count, max_attempts, next_retry_at, created_at, updated_at
                    ) VALUES (?, 'OPENED', 'system', 'stale retry', 'body', 'SENDING', 1, 5, ?, ?, ?)
                    """,
                    (fail_tid, fail_t0, fail_t0 - 120.0, fail_t0 - 120.0),
                ).lastrowid)
                stale_fail_id = int(c_fail.execute(
                    """
                    INSERT INTO notification_outbox (
                        ticket_id, event_type, recipient_role, subject, body,
                        delivery_status, attempt_count, max_attempts, next_retry_at, created_at, updated_at
                    ) VALUES (?, 'OPENED', 'system', 'stale fail', 'body', 'SENDING', 5, 5, ?, ?, ?)
                    """,
                    (fail_tid, fail_t0, fail_t0 - 120.0, fail_t0 - 120.0),
                ).lastrowid)

            n_dead = notifier.process_outbox_once(
                c_fail, notifier.SMTPConfig(host="127.0.0.1", port=dead_port, timeout_s=1.0), now_ts=fail_t0 + 60.0, limit=1
            )
            assert n_dead == {"recovered_stale": 2, "attempted": 1, "sent": 0, "retried": 0, "failed": 1}, n_dead
            rf = c_fail.execute(
                "SELECT delivery_status, attempt_count, last_error FROM notification_outbox WHERE id=?",
                (fail_id,),
            ).fetchone()
            assert rf["delivery_status"] == "FAILED" and rf["attempt_count"] == 1 and rf["last_error"]
            rsr = c_fail.execute(
                "SELECT delivery_status, attempt_count, last_error FROM notification_outbox WHERE id=?",
                (stale_retry_id,),
            ).fetchone()
            assert rsr["delivery_status"] == "PENDING" and rsr["attempt_count"] == 1 and rsr["last_error"] == "recovered_stale_sending"
            rsf = c_fail.execute(
                "SELECT delivery_status, attempt_count, last_error FROM notification_outbox WHERE id=?",
                (stale_fail_id,),
            ).fetchone()
            assert rsf["delivery_status"] == "FAILED" and rsf["attempt_count"] == 5 and rsf["last_error"] == "stale_sending_max_attempts"
            print("[PASS] Isolated mock_smtp + notifier retry/backoff, early-skip, SENT, FAILED, and stale SENDING recovery")
        finally:
            c_fail.close()

        # --- Test 6: init_cursors_latest skips backlog & seeds heartbeat grace period once ---
        _, c_init = make_db(tmp, "backlog")
        try:
            cfg = evaluator.EvalConfig(strikes=3, recoveries=3, heartbeat_timeout_s=30.0)
            now2 = time.time()
            insert_tel(c_init, 1, now2 - 3600.0, cpu=99.0)
            insert_tel(c_init, 2, now2 - 3599.0, cpu=99.0)
            insert_tel(c_init, 3, now2 - 3598.0, cpu=99.0)
            inited = evaluator.init_cursors_latest(c_init, now_ts=now2)
            assert inited["telemetry"] == 3 and inited["heartbeats"] == 1
            assert evaluator.evaluate_once(c_init, cfg, now_ts=now2 + 1.0)["opened"] == 0
            assert evaluator.init_cursors_latest(c_init, now_ts=now2 + 2.0) == {}
            for seq, dt in ((4, 3.0), (5, 4.0), (6, 5.0)):
                insert_tel(c_init, seq, now2 + dt, cpu=99.0)
                evaluator.evaluate_once(c_init, cfg, now_ts=now2 + dt + 0.2)
            assert c_init.execute("SELECT COUNT(*) FROM tickets WHERE category='cpu' AND status='OPEN'").fetchone()[0] == 1
            print("[PASS] init_cursors_latest skips backlog & seeds heartbeat grace period once")
        finally:
            c_init.close()

        print("PHASE 7.4a (REVISED v2) ALL CHECKS PASSED")


if __name__ == "__main__":
    run_all()
