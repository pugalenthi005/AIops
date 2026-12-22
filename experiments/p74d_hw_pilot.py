"""Phase 7.4d (Scope 2): Hardware & infrastructure fault validation harness.

Scenarios (cold-start isolated temp DB + process stack per scenario trial):
1. ds18b20_disconnect         (manual: operate a prewired DS18B20 DATA disconnect switch installed while powered off)
2. esp32_usb_disconnect       (manual: ESP32 USB cable unplug/replug)
3. host_agent_heartbeat_loss  (automated: stop/restart agent.py)

Strict constraints:
- Leaves data/monitor.db, config/tokens.json, all core .py files, and prior run folders untouched.
- Never overwrites prior runs (unique experiments/runs/p74d_<kind>_.../<uuid>/ per execution).
- Persists every trial immediately to JSONL including failures, timeouts, assertions, and aborts.
- Records independent ground-truth timestamps and manual-action timing uncertainty bounds.
- Decouples ticket detection timing from SMTP outbox delivery checks.
- Treats serial_bridge.py boot_id strictly as a serial connection identifier, not confirmed MCU reboot proof.
- Documents that config/tokens.json grants operator tickets:close for laptop-01 and pi4-01 only (not esp32-01).
- Reads SQLite research evidence strictly via URI mode=ro + PRAGMA query_only=ON.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import email.parser
import email.policy
import email.utils
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import random
import re
import secrets
import signal
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable
import urllib.error
import urllib.request
import uuid

try:
    FLASK_VERSION = importlib.metadata.version("flask")
except importlib.metadata.PackageNotFoundError:
    FLASK_VERSION = "unknown"

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

import db  # noqa: E402

TOKENS_FILE = BASE_DIR / "config" / "tokens.json"
MONITOR_DB_PATH = BASE_DIR / "data" / "monitor.db"
RUNS_DIR = BASE_DIR / "experiments" / "runs"
MAIL_FROM = "aiops-lab@aiops.local"
DEFAULT_ESP32_PORT = (
    "/dev/serial/by-id/"
    "usb-Silicon_Labs_CP2102_USB_to_UART_Bridge_Controller_0001-if00-port0"
)

REQUIRED_EVALUATOR_STREAM_KEYS: set[str] = {
    "telemetry",
    "hardware_telemetry",
    "probe_cycles",
    "heartbeats",
}

STRIP_ENV_PREFIXES: tuple[str, ...] = (
    "AIOPS_SMTP_",
    "AIOPS_DEMO_",
    "AIOPS_SERIAL_",
    "AIOPS_HW_",
    "AIOPS_AGENT_",
    "AIOPS_PROBE_",
)
STRIP_ENV_EXACT: set[str] = {
    "AIOPS_DB_PATH",
    "AIOPS_BIND_HOST",
    "AIOPS_PORT",
    "AIOPS_INGEST_URL",
}

CORE_HASH_FILES: tuple[str, ...] = (
    "agent.py",
    "collector_http.py",
    "db.py",
    "demo_target.py",
    "evaluator.py",
    "ingest_api.py",
    "mock_smtp.py",
    "notifier.py",
    "probe_runner.py",
    "serial_bridge.py",
    "experiments/p74d_hw_pilot.py",
)

SCENARIO_SPECS: tuple[dict[str, Any], ...] = (
    {
        "mode": "ds18b20_disconnect",
        "manual": True,
        "target_device": "esp32-01",
        "expected_category": "anomaly",
        "expected_owner": "hardware",
        "expected_recipient": "hardware@aiops.local",
        "expected_detection_mechanism": "abnormal_sensor_observations",
        "operator_token_authorized": False,  # config/tokens.json allows laptop-01, pi4-01 only
        "expect_hw_sensor_zero_rows": True,
        "expect_same_serial_conn_id": True,
        "false_staleness_pair": ("laptop-01", "unreachable"),
    },
    {
        "mode": "esp32_usb_disconnect",
        "manual": True,
        "target_device": "esp32-01",
        "expected_category": "anomaly",
        "expected_owner": "hardware",
        "expected_recipient": "hardware@aiops.local",
        "expected_detection_mechanism": "serial_error_observations_or_hw_heartbeat_staleness",
        "operator_token_authorized": False,  # config/tokens.json allows laptop-01, pi4-01 only
        "expect_hw_sensor_zero_rows": False,  # bridge may post sensor_disconnected OR stay silent
        "expect_same_serial_conn_id": False,  # bridge generates a new UUID on serial reopen
        "false_staleness_pair": ("laptop-01", "unreachable"),
    },
    {
        "mode": "host_agent_heartbeat_loss",
        "manual": False,
        "target_device": "laptop-01",
        "expected_category": "unreachable",
        "expected_owner": "infrastructure",
        "expected_recipient": "infrastructure@aiops.local",
        "expected_detection_mechanism": "host_telemetry_heartbeat_staleness",
        "operator_token_authorized": True,
        "expect_hw_sensor_zero_rows": False,
        "expect_same_serial_conn_id": None,
        "false_staleness_pair": ("esp32-01", "anomaly"),
    },
)

EXPECTED_LIFECYCLE_OUTBOX_COUNTS: dict[str, int] = {
    "OPENED": 1,
    "REOPENED": 1,
    "RECOVERED": 2,
}

SUBJECT_TICKET_RE = re.compile(r"\(ticket #(\d+)\)")
SUBJECT_EVENT_RE = re.compile(r"\[(OPENED|RECOVERED|REOPENED)\]")

TS_PRIORITY_COLLECTED = ("collected_at", "ts", "started_at", "received_at", "created_at")
TS_PRIORITY_RECEIVED = ("received_at", "finished_at", "ended_at", "collected_at", "ts", "created_at")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def open_ro(db_path: Path, snapshot: bool = False, prefer_immutable: bool = False) -> sqlite3.Connection:
    wal_path = db_path.with_name(db_path.name + "-wal")
    wal_size = wal_path.stat().st_size if wal_path.exists() else 0
    if prefer_immutable and wal_size == 0:
        uri = db_path.resolve().as_uri() + "?mode=ro&immutable=1"
    else:
        uri = db_path.resolve().as_uri() + "?mode=ro"
    isolation = None if snapshot else ""
    conn = sqlite3.connect(uri, uri=True, timeout=5.0, isolation_level=isolation)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON")
    qo = int(conn.execute("PRAGMA query_only").fetchone()[0])
    if qo != 1:
        conn.close()
        raise RuntimeError(f"failed to enforce PRAGMA query_only=ON on {db_path}")
    return conn


def build_sanitized_env() -> tuple[dict[str, str], list[str]]:
    env = dict(os.environ)
    stripped: list[str] = []
    for k in list(env.keys()):
        if k in STRIP_ENV_EXACT or any(k.startswith(pref) for pref in STRIP_ENV_PREFIXES):
            env.pop(k, None)
            stripped.append(k)
    return env, sorted(stripped)


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=False) + "\n")
        fh.flush()


def write_json(path: Path, obj: Any) -> None:
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def wait_http(url: str, proc: subprocess.Popen[str], timeout_s: float = 10.0) -> None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited early rc={proc.returncode} waiting for {url}")
        try:
            with opener.open(url, timeout=1.0) as r:
                if r.status == 200:
                    return
        except Exception:
            pass
        time.sleep(0.15)
    raise RuntimeError(f"timed out waiting for {url}")


def wait_port(port: int, proc: subprocess.Popen[str], timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited early rc={proc.returncode} waiting for :{port}")
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.15)
    raise RuntimeError(f"timed out waiting for 127.0.0.1:{port}")


def post_close(api_port: int, ticket_id: int, op_token: str) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        f"http://127.0.0.1:{api_port}/api/tickets/{ticket_id}/close",
        data=b"",
        headers={"X-Token": op_token},
        method="POST",
    )
    try:
        with opener.open(req, timeout=5.0) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def inspect_table_schema(db_path: Path, table_name: str) -> list[dict[str, Any]]:
    conn = open_ro(db_path)
    try:
        return [dict(r) for r in conn.execute(f"PRAGMA table_info({table_name})").fetchall()]
    finally:
        conn.close()


def get_max_ids(db_path: Path) -> dict[str, int]:
    conn = open_ro(db_path)
    try:
        return {
            "telemetry": int(conn.execute("SELECT COALESCE(MAX(id), 0) FROM telemetry").fetchone()[0]),
            "hardware_telemetry": int(conn.execute("SELECT COALESCE(MAX(id), 0) FROM hardware_telemetry").fetchone()[0]),
            "probe_cycles": int(conn.execute("SELECT COALESCE(MAX(id), 0) FROM probe_cycles").fetchone()[0]),
            "tickets": int(conn.execute("SELECT COALESCE(MAX(id), 0) FROM tickets").fetchone()[0]),
            "ticket_events": int(conn.execute("SELECT COALESCE(MAX(id), 0) FROM ticket_events").fetchone()[0]),
            "notification_outbox": int(conn.execute("SELECT COALESCE(MAX(id), 0) FROM notification_outbox").fetchone()[0]),
        }
    finally:
        conn.close()


def pick_ts(row: dict[str, Any] | None, keys: tuple[str, ...]) -> float | None:
    if not row:
        return None
    for k in keys:
        v = row.get(k)
        if isinstance(v, (int, float)):
            return float(v)
    return None


def filter_rows_by_ts(
    rows: list[dict[str, Any]],
    ts_keys: tuple[str, ...],
    lo_wall: float | None,
    hi_wall: float | None,
    strict_open: bool = False,
) -> list[dict[str, Any]]:
    if lo_wall is None or hi_wall is None:
        return []
    out: list[dict[str, Any]] = []
    for r in rows:
        t = pick_ts(r, ts_keys)
        if t is None:
            continue
        if (lo_wall < t < hi_wall) if strict_open else (lo_wall <= t <= hi_wall):
            out.append(r)
    return out


def summarize_hw_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    if not rows:
        return {
            "count": 0,
            "sensor_ok_1_count": 0,
            "sensor_ok_0_count": 0,
            "raw_statuses": {},
            "serial_conn_ids": [],
            "first_id": None,
            "last_id": None,
            "last_serial_conn_id": None,
            "surface_min": None,
            "surface_max": None,
        }
    raw_counts: dict[str, int] = {}
    conn_ids: list[str] = []
    ok1 = 0
    ok0 = 0
    surfaces: list[float] = []
    for r in rows:
        so = r.get("sensor_ok")
        if so == 1:
            ok1 += 1
        elif so == 0:
            ok0 += 1
        rs = str(r.get("raw_status"))
        raw_counts[rs] = raw_counts.get(rs, 0) + 1
        cid = r.get("boot_id")  # bridge-generated serial connection UUID, not MCU reset proof
        if cid is not None and str(cid) not in conn_ids:
            conn_ids.append(str(cid))
        sf = r.get("surface")
        if isinstance(sf, (int, float)):
            surfaces.append(round(float(sf), 3))
    return {
        "count": len(rows),
        "sensor_ok_1_count": ok1,
        "sensor_ok_0_count": ok0,
        "raw_statuses": raw_counts,
        "serial_conn_ids": conn_ids,
        "first_id": int(rows[0]["id"]),
        "last_id": int(rows[-1]["id"]),
        "last_serial_conn_id": str(rows[-1]["boot_id"]) if rows[-1].get("boot_id") is not None else None,
        "surface_min": min(surfaces) if surfaces else None,
        "surface_max": max(surfaces) if surfaces else None,
    }


def wait_baseline_ready(
    db_path: Path,
    min_rows: int,
    max_sample_age_s: float,
    timeout_s: float = 45.0,
) -> dict[str, Any]:
    """Wait for fresh healthy rows across all 3 streams, zero active tickets, and evaluator cursor catch-up."""
    deadline = time.monotonic() + timeout_s
    last_snap: dict[str, Any] = {}
    while time.monotonic() < deadline:
        now = time.time()
        conn = open_ro(db_path)
        try:
            active = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, device_id, category, owner, status FROM tickets "
                    "WHERE status IN ('OPEN', 'RECOVERED') ORDER BY id"
                ).fetchall()
            ]
            tel_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM telemetry WHERE device_id = 'laptop-01' ORDER BY id DESC LIMIT ?",
                    (max(1, min_rows),),
                ).fetchall()
            ]
            hw_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM hardware_telemetry WHERE device_id = 'esp32-01' ORDER BY id DESC LIMIT ?",
                    (max(1, min_rows),),
                ).fetchall()
            ]
            pr_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM probe_cycles WHERE device_id = 'laptop-01' ORDER BY id DESC LIMIT ?",
                    (max(1, min_rows),),
                ).fetchall()
            ]
            pr_layers_ok = True
            pr_latest_layers: dict[str, str] = {}
            for pr in pr_rows:
                lr = conn.execute(
                    "SELECT layer, status FROM probe_results WHERE cycle_id = ?",
                    (int(pr["id"]),),
                ).fetchall()
                mp = {str(x["layer"]): str(x["status"]) for x in lr}
                if not pr_latest_layers:
                    pr_latest_layers = mp
                if mp.get("web") != "ok" or mp.get("api") != "ok" or mp.get("db") != "ok":
                    pr_layers_ok = False
            es_rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT stream_key, last_evaluated_id, state_json FROM evaluator_state ORDER BY stream_key"
                ).fetchall()
            ]
        finally:
            conn.close()

        tel_ok = len(tel_rows) >= min_rows
        hw_ok = len(hw_rows) >= min_rows and all(int(r.get("sensor_ok") or 0) == 1 for r in hw_rows)
        pr_ok = len(pr_rows) >= min_rows and pr_layers_ok

        def _is_fresh(r: dict[str, Any]) -> bool:
            if int(r.get("is_delayed") or 0) != 0:
                return False
            recv = pick_ts(r, TS_PRIORITY_RECEIVED)
            if recv is None:
                return True
            d_tx = max(0.0, float(r.get("send_delay_s") or 0.0))
            return (d_tx + max(0.0, now - recv)) <= max_sample_age_s

        fresh_ok = (
            tel_ok and _is_fresh(tel_rows[0])
            and hw_ok and _is_fresh(hw_rows[0])
            and pr_ok and _is_fresh(pr_rows[0])
        )

        # Match evaluator.py stream keys directly (no device IDs in stream_key)
        max_tel = int(tel_rows[0]["id"]) if tel_rows else 0
        max_hw = int(hw_rows[0]["id"]) if hw_rows else 0
        max_pr = int(pr_rows[0]["id"]) if pr_rows else 0
        stream_cursors = {str(er["stream_key"]): int(er["last_evaluated_id"]) for er in es_rows}
        cursor_checks = {
            "telemetry": stream_cursors.get("telemetry", -1) >= max_tel,
            "hardware_telemetry": stream_cursors.get("hardware_telemetry", -1) >= max_hw,
            "probe_cycles": stream_cursors.get("probe_cycles", -1) >= max_pr,
        }
        cursors_ok = all(cursor_checks.values())

        hw_chron = list(reversed(hw_rows))
        last_snap = {
            "ready": (len(active) == 0 and fresh_ok and cursors_ok),
            "checked_at_wall": round(now, 6),
            "active_tickets_count": len(active),
            "active_tickets": active,
            "telemetry_count_seen": len(tel_rows),
            "telemetry_latest_id": max_tel,
            "hardware_count_seen": len(hw_rows),
            "hardware_latest_id": max_hw,
            "hardware_summary": summarize_hw_rows(hw_chron),
            "probe_count_seen": len(pr_rows),
            "probe_latest_id": max_pr,
            "probe_latest_layers": pr_latest_layers,
            "fresh_ok": fresh_ok,
            "stream_cursors": stream_cursors,
            "cursor_checks": cursor_checks,
        }
        if last_snap["ready"]:
            return last_snap
        time.sleep(0.25)
    raise RuntimeError(f"baseline did not become ready within {timeout_s}s: {last_snap}")


def prompt_manual_action(
    step_label: str,
    instruction: str,
    rng: random.Random,
    max_pre_delay_s: float,
) -> dict[str, Any]:
    planned_pre_delay = round(rng.uniform(0.0, max_pre_delay_s), 6)
    t_d0 = time.monotonic_ns()
    time.sleep(planned_pre_delay)
    actual_pre_delay = round((time.monotonic_ns() - t_d0) / 1e9, 6)

    print("", flush=True)
    print(f"================ MANUAL ACTION: {step_label} ================", flush=True)
    print(f"  {instruction}", flush=True)
    print("  Keep the switch/cable action brief so timing uncertainty stays small.", flush=True)
    prompt_wall = time.time()
    prompt_mono_ns = time.monotonic_ns()
    ans1 = input("  >> Press ENTER immediately BEFORE you perform the action (or type 'abort'): ")
    if ans1.strip().lower() == "abort":
        raise KeyboardInterrupt(f"operator_aborted_before_{step_label}")
    pre_wall = time.time()
    pre_mono_ns = time.monotonic_ns()
    ans2 = input("  >> Perform the action NOW, then press ENTER immediately AFTER (or type 'abort'): ")
    post_mono_ns = time.monotonic_ns()
    post_wall = time.time()
    if ans2.strip().lower() == "abort":
        raise KeyboardInterrupt(f"operator_aborted_during_{step_label}")
    print(f"  [recorded] manual_uncertainty={(post_mono_ns - pre_mono_ns) / 1e9:.3f}s", flush=True)
    return {
        "action_type": "manual_operator_bracketed",
        "step": step_label,
        "planned_pre_delay_s": planned_pre_delay,
        "actual_pre_delay_s": actual_pre_delay,
        "prompt_shown_wall": round(prompt_wall, 6),
        "prompt_shown_mono_ns": prompt_mono_ns,
        "pre_wall": round(pre_wall, 6),
        "post_wall": round(post_wall, 6),
        "mid_wall": round((pre_wall + post_wall) / 2.0, 6),
        "pre_mono_ns": pre_mono_ns,
        "post_mono_ns": post_mono_ns,
        "manual_uncertainty_s": round((post_mono_ns - pre_mono_ns) / 1e9, 6),
        "action_span_ms": round((post_mono_ns - pre_mono_ns) / 1e6, 4),
    }


def stop_agent_bracketed(
    proc: subprocess.Popen[str],
    step_label: str,
    rng: random.Random,
    max_delay_s: float,
) -> dict[str, Any]:
    planned_delay = round(rng.uniform(0.0, max_delay_s), 6)
    t_d0 = time.monotonic_ns()
    time.sleep(planned_delay)
    actual_delay = round((time.monotonic_ns() - t_d0) / 1e9, 6)

    pre_wall = time.time()
    pre_mono_ns = time.monotonic_ns()
    rc: int | None = proc.poll()
    if rc is None:
        proc.send_signal(signal.SIGTERM)
        try:
            rc = proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = proc.wait(timeout=2.0)
    post_mono_ns = time.monotonic_ns()
    post_wall = time.time()
    return {
        "action_type": "automated_sigterm_agent",
        "step": step_label,
        "planned_pre_delay_s": planned_delay,
        "actual_pre_delay_s": actual_delay,
        "pre_wall": round(pre_wall, 6),
        "post_wall": round(post_wall, 6),
        "mid_wall": round((pre_wall + post_wall) / 2.0, 6),
        "pre_mono_ns": pre_mono_ns,
        "post_mono_ns": post_mono_ns,
        "manual_uncertainty_s": None,
        "action_span_ms": round((post_mono_ns - pre_mono_ns) / 1e6, 4),
        "exit_code": rc,
    }


def start_agent_bracketed(
    start_fn: Callable[[], subprocess.Popen[str]],
    step_label: str,
    rng: random.Random,
    max_delay_s: float,
) -> tuple[subprocess.Popen[str], dict[str, Any]]:
    planned_delay = round(rng.uniform(0.0, max_delay_s), 6)
    t_d0 = time.monotonic_ns()
    time.sleep(planned_delay)
    actual_delay = round((time.monotonic_ns() - t_d0) / 1e9, 6)

    pre_wall = time.time()
    pre_mono_ns = time.monotonic_ns()
    proc = start_fn()
    post_mono_ns = time.monotonic_ns()
    post_wall = time.time()
    return proc, {
        "action_type": "automated_spawn_agent",
        "step": step_label,
        "planned_pre_delay_s": planned_delay,
        "actual_pre_delay_s": actual_delay,
        "pre_wall": round(pre_wall, 6),
        "post_wall": round(post_wall, 6),
        "mid_wall": round((pre_wall + post_wall) / 2.0, 6),
        "pre_mono_ns": pre_mono_ns,
        "post_mono_ns": post_mono_ns,
        "manual_uncertainty_s": None,
        "action_span_ms": round((post_mono_ns - pre_mono_ns) / 1e6, 4),
        "pid": proc.pid,
    }


def latency_bounds(event_ts: float | None, action_ts: dict[str, Any] | None) -> dict[str, float | None]:
    if event_ts is None or action_ts is None:
        return {"lower_s": None, "mid_s": None, "upper_s": None}
    return {
        "lower_s": round(float(event_ts) - float(action_ts["post_wall"]), 4),
        "mid_s": round(float(event_ts) - float(action_ts["mid_wall"]), 4),
        "upper_s": round(float(event_ts) - float(action_ts["pre_wall"]), 4),
    }


def duration_bounds(onset_ts: dict[str, Any] | None, clear_ts: dict[str, Any] | None) -> dict[str, float | None]:
    if onset_ts is None or clear_ts is None:
        return {"lower_s": None, "mid_s": None, "upper_s": None}
    return {
        "lower_s": round(float(clear_ts["pre_wall"]) - float(onset_ts["post_wall"]), 4),
        "mid_s": round(float(clear_ts["mid_wall"]) - float(onset_ts["mid_wall"]), 4),
        "upper_s": round(float(clear_ts["post_wall"]) - float(onset_ts["pre_wall"]), 4),
    }


def parse_smtp_inbox(inbox_file: Path) -> list[dict[str, Any]]:
    if not inbox_file.exists():
        return []
    parser = email.parser.Parser(policy=email.policy.default)
    parsed_list: list[dict[str, Any]] = []
    for line_no, ln in enumerate(inbox_file.read_text(encoding="utf-8").splitlines(), 1):
        if not ln.strip():
            continue
        raw = json.loads(ln)
        raw_data = str(raw.get("data", ""))
        msg = parser.parsestr(raw_data)
        subj = str(msg.get("Subject", "")).strip()
        from_hdr = str(msg.get("From", "")).strip()
        from_addr = email.utils.parseaddr(from_hdr)[1].strip().lower()
        to_hdrs = [str(v) for v in msg.get_all("To", [])]
        to_addrs = [addr.strip().lower() for _, addr in email.utils.getaddresses(to_hdrs) if addr.strip()]
        rcpt_addrs = [email.utils.parseaddr(str(r))[1].strip().lower() for r in (raw.get("rcpt_to") or [])]
        tid_m = SUBJECT_TICKET_RE.search(subj)
        ev_m = SUBJECT_EVENT_RE.search(subj)
        parsed_list.append({
            "inbox_line": line_no,
            "envelope_ts": raw.get("ts"),
            "mail_from_envelope": email.utils.parseaddr(str(raw.get("mail_from", "")))[1].strip().lower(),
            "rcpt_to_envelope": rcpt_addrs,
            "from_header": from_hdr,
            "from_addr": from_addr,
            "to_headers": to_hdrs,
            "to_addrs": to_addrs,
            "subject": subj,
            "parsed_ticket_id": int(tid_m.group(1)) if tid_m else None,
            "parsed_event_type": ev_m.group(1) if ev_m else None,
        })
    return parsed_list


def verify_lifecycle_notifications(
    inbox_file: Path,
    ticket_id: int | None,
    expected_recipient: str,
    outbox_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    exp_rcpt = expected_recipient.strip().lower()
    all_msgs = parse_smtp_inbox(inbox_file)
    by_event_ob: dict[str, list[dict[str, Any]]] = {}
    for ob in outbox_rows:
        et = str(ob["event_type"])
        by_event_ob.setdefault(et, []).append(ob)

    result: dict[str, Any] = {}
    total_ok = True
    for ev_type, expected_count in EXPECTED_LIFECYCLE_OUTBOX_COUNTS.items():
        matched = [
            m for m in all_msgs
            if ticket_id is not None and m["parsed_ticket_id"] == ticket_id and m["parsed_event_type"] == ev_type
        ]
        ob_list = by_event_ob.get(ev_type, [])
        observed = len(matched)
        missing_messages = max(0, expected_count - observed)
        duplicate_messages = max(0, observed - expected_count)

        details: list[dict[str, Any]] = []
        correctly_captured = 0
        for idx, m in enumerate(matched):
            exp_subj = (
                str(ob_list[idx]["subject"]).strip()
                if idx < len(ob_list)
                else (str(ob_list[0]["subject"]).strip() if ob_list else None)
            )
            subj_ok = (m["subject"] == exp_subj) if exp_subj is not None else (
                f"[{ev_type}]" in m["subject"] and f"(ticket #{ticket_id})" in m["subject"]
            )
            rcpt_ok = (exp_rcpt in m["to_addrs"]) and (m["rcpt_to_envelope"] == [exp_rcpt])
            from_ok = (m["from_addr"] == MAIL_FROM.lower())
            if subj_ok and rcpt_ok and from_ok:
                correctly_captured += 1
            details.append({
                "inbox_line": m["inbox_line"],
                "subject": m["subject"],
                "expected_subject": exp_subj,
                "subject_verified": subj_ok,
                "to_addrs": m["to_addrs"],
                "rcpt_to_envelope": m["rcpt_to_envelope"],
                "expected_recipient": exp_rcpt,
                "recipient_verified": rcpt_ok,
                "from_addr": m["from_addr"],
                "from_verified": from_ok,
                "envelope_ts": m["envelope_ts"],
            })

        header_mismatch = max(0, observed - correctly_captured)
        ev_passed = (
            missing_messages == 0
            and duplicate_messages == 0
            and header_mismatch == 0
            and correctly_captured == expected_count
        )
        if not ev_passed:
            total_ok = False
        result[ev_type] = {
            "expected": expected_count,
            "observed": observed,
            "correctly_captured": correctly_captured,
            "missing_messages": missing_messages,
            "duplicate_messages": duplicate_messages,
            "header_mismatch_messages": header_mismatch,
            "outbox_rows_count": len(ob_list),
            "outbox_delivery_statuses": [str(o["delivery_status"]) for o in ob_list],
            "outbox_attempt_counts": [int(o["attempt_count"]) for o in ob_list],
            "passed": ev_passed,
            "messages": details,
        }

    result["all_passed"] = total_ok
    return result


def backup_sqlite_snapshot(src_db: Path, dst_db: Path) -> dict[str, Any]:
    dst_db.parent.mkdir(parents=True, exist_ok=True)
    if dst_db.exists():
        dst_db.unlink()
    src_conn = open_ro(src_db)
    dst_conn = sqlite3.connect(str(dst_db))
    try:
        src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()
    chk_conn = open_ro(dst_db, prefer_immutable=True)
    try:
        ic = [str(r[0]) for r in chk_conn.execute("PRAGMA integrity_check").fetchall()]
    finally:
        chk_conn.close()
    return {
        "snapshot_file": dst_db.name,
        "bytes": dst_db.stat().st_size,
        "sha256": sha256_file(dst_db),
        "integrity_check": ic[0] if len(ic) == 1 else str(ic),
        "integrity_ok": (ic == ["ok"]),
    }


def export_frozen_trace(
    snapshot_db: Path,
    trace_path: Path,
    gt_record: dict[str, Any],
    scenario_meta: dict[str, Any],
) -> tuple[str, dict[str, int]]:
    conn = open_ro(snapshot_db, snapshot=True, prefer_immutable=True)
    try:
        conn.execute("BEGIN")
        try:
            payload: dict[str, Any] = {
                "scenario_metadata": scenario_meta,
                "ground_truth": [gt_record],
                "telemetry": [dict(r) for r in conn.execute("SELECT * FROM telemetry ORDER BY id").fetchall()],
                "hardware_telemetry": [
                    dict(r) for r in conn.execute("SELECT * FROM hardware_telemetry ORDER BY id").fetchall()
                ],
                "probe_cycles": [dict(r) for r in conn.execute("SELECT * FROM probe_cycles ORDER BY id").fetchall()],
                "probe_results": [
                    dict(r) for r in conn.execute("SELECT * FROM probe_results ORDER BY cycle_id, layer").fetchall()
                ],
                "tickets": [dict(r) for r in conn.execute("SELECT * FROM tickets ORDER BY id").fetchall()],
                "ticket_events": [dict(r) for r in conn.execute("SELECT * FROM ticket_events ORDER BY id").fetchall()],
                "notification_outbox": [
                    dict(r) for r in conn.execute("SELECT * FROM notification_outbox ORDER BY id").fetchall()
                ],
                "evaluator_state": [
                    dict(r) for r in conn.execute("SELECT * FROM evaluator_state ORDER BY stream_key").fetchall()
                ],
            }
        finally:
            conn.execute("ROLLBACK")
    finally:
        conn.close()

    write_json(trace_path, payload)
    counts = {k: len(v) for k, v in payload.items() if isinstance(v, list)}
    return sha256_file(trace_path), counts


def wait_for_open_ticket(
    db_path: Path,
    spec: dict[str, Any],
    timeout_s: float,
) -> tuple[int, int, int]:
    """Capture matching OPEN ticket and OPENED event immediately, independent of SMTP status."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        conn = open_ro(db_path)
        try:
            tickets = [
                dict(r)
                for r in conn.execute("SELECT id, device_id, category, owner, status FROM tickets ORDER BY id").fetchall()
            ]
            if tickets:
                match = next(
                    (
                        t for t in tickets
                        if t["device_id"] == spec["target_device"]
                        and t["category"] == spec["expected_category"]
                        and t["owner"] == spec["expected_owner"]
                    ),
                    None,
                )
                if match is None:
                    raise AssertionError(
                        f"expected ({spec['target_device']}, {spec['expected_category']}, {spec['expected_owner']}), "
                        f"got {tickets}"
                    )
                if match["status"] == "OPEN":
                    tid = int(match["id"])
                    ev = conn.execute(
                        "SELECT id FROM ticket_events WHERE ticket_id=? AND event_type='OPENED' ORDER BY id LIMIT 1",
                        (tid,),
                    ).fetchone()
                    if ev is not None:
                        return tid, int(ev["id"]), time.monotonic_ns()
        finally:
            conn.close()
        time.sleep(0.15)
    raise TimeoutError(f"timed out after {timeout_s:.1f}s waiting for OPEN ticket + OPENED event")


def wait_for_ticket_event(
    db_path: Path,
    ticket_id: int,
    expected_ticket_status: str,
    event_type: str,
    after_ev_id: int,
    timeout_s: float,
) -> tuple[int, int]:
    """Capture ticket status transition + ticket_events row immediately, independent of SMTP status."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        conn = open_ro(db_path)
        try:
            t = conn.execute("SELECT status FROM tickets WHERE id=?", (ticket_id,)).fetchone()
            ev = conn.execute(
                "SELECT id FROM ticket_events WHERE ticket_id=? AND event_type=? AND id>? ORDER BY id LIMIT 1",
                (ticket_id, event_type, after_ev_id),
            ).fetchone()
            if t is not None and t["status"] == expected_ticket_status and ev is not None:
                return int(ev["id"]), time.monotonic_ns()
        finally:
            conn.close()
        time.sleep(0.15)
    raise TimeoutError(
        f"timed out after {timeout_s:.1f}s waiting for ticket #{ticket_id} "
        f"status={expected_ticket_status} event={event_type}"
    )


def wait_for_outbox_delivery(
    db_path: Path,
    ticket_id: int,
    event_type: str,
    seen_ob_ids: set[int],
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    """Observe matching notification_outbox delivery separately without blocking or discarding ticket detection."""
    deadline = time.monotonic() + timeout_s
    last_row: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        conn = open_ro(db_path)
        try:
            rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, delivery_status, attempt_count, last_error, created_at, sent_at "
                    "FROM notification_outbox WHERE ticket_id=? AND event_type=? ORDER BY id",
                    (ticket_id, event_type),
                ).fetchall()
            ]
        finally:
            conn.close()
        cand = next((r for r in rows if int(r["id"]) not in seen_ob_ids), None)
        if cand is not None:
            last_row = cand
            st = str(cand["delivery_status"])
            if st in ("SENT", "FAILED"):
                ob_id = int(cand["id"])
                seen_ob_ids.add(ob_id)
                return {
                    "outbox_id": ob_id,
                    "event_type": event_type,
                    "delivery_status": st,
                    "attempt_count": int(cand["attempt_count"]),
                    "last_error": cand["last_error"],
                    "timed_out": False,
                    "harness_observed_mono_ns": time.monotonic_ns(),
                }
        time.sleep(0.15)

    if last_row is not None:
        ob_id = int(last_row["id"])
        seen_ob_ids.add(ob_id)
        return {
            "outbox_id": ob_id,
            "event_type": event_type,
            "delivery_status": str(last_row["delivery_status"]),
            "attempt_count": int(last_row["attempt_count"]),
            "last_error": last_row["last_error"],
            "timed_out": True,
            "harness_observed_mono_ns": None,
        }
    return {
        "outbox_id": None,
        "event_type": event_type,
        "delivery_status": "MISSING",
        "attempt_count": 0,
        "last_error": f"no_outbox_row_within_{timeout_s:.1f}s",
        "timed_out": True,
        "harness_observed_mono_ns": None,
    }


def build_summary(
    run_id: str,
    run_meta: dict[str, Any],
    trial_records: list[dict[str, Any]],
    selected_modes: list[str],
    run_aborted: bool,
    abort_reason: str | None,
) -> dict[str, Any]:
    def agg(sub: list[dict[str, Any]]) -> dict[str, Any]:
        total = len(sub)
        passed = sum(1 for r in sub if r["outcome"] == "PASS")
        false_thermal = sum(1 for r in sub if r.get("false_thermal_tickets_count", 0) > 0)
        false_stale = sum(1 for r in sub if r.get("false_source_staleness_tickets_count", 0) > 0)
        stray = sum(1 for r in sub if r.get("unexpected_tickets_count", 0) > 0)
        snap_fail = sum(
            1 for r in sub
            if not (r.get("snapshot") and r["snapshot"].get("integrity_check") == "ok")
        )
        timeouts = sum(1 for r in sub if str(r.get("failure_stage") or "").startswith("wait_"))
        missing_total = 0
        dup_total = 0
        cap_total = 0
        mismatch_total = 0
        for r in sub:
            nt = r.get("notifications")
            if isinstance(nt, dict):
                for ev in ("OPENED", "REOPENED", "RECOVERED"):
                    ed = nt.get(ev)
                    if isinstance(ed, dict):
                        missing_total += int(ed.get("missing_messages", 0))
                        dup_total += int(ed.get("duplicate_messages", 0))
                        cap_total += int(ed.get("correctly_captured", 0))
                        mismatch_total += int(ed.get("header_mismatch_messages", 0))

        def vals(getter: Callable[[dict[str, Any]], Any]) -> list[float]:
            out: list[float] = []
            for r in sub:
                v = getter(r)
                if isinstance(v, (int, float)):
                    out.append(float(v))
            return out

        def tiny_stats(vs: list[float]) -> dict[str, Any]:
            if not vs:
                return {"n": 0, "values": []}
            return {
                "n": len(vs),
                "values": [round(x, 4) for x in vs],
                "min": round(min(vs), 4),
                "median": round(statistics.median(vs), 4),
                "mean": round(statistics.fmean(vs), 4),
                "sd": round(statistics.stdev(vs), 4) if len(vs) >= 2 else None,
                "max": round(max(vs), 4),
            }

        return {
            "total_attempted": total,
            "passed_trials": passed,
            "failed_trials": total - passed,
            "pass_rate_all_attempted": round(passed / total, 4) if total > 0 else None,
            "timeout_trials": timeouts,
            "snapshot_integrity_failures": snap_fail,
            "false_thermal_trials": false_thermal,
            "false_source_staleness_trials": false_stale,
            "unexpected_ticket_trials": stray,
            "notifications_correctly_captured": cap_total,
            "notifications_missing": missing_total,
            "notifications_duplicate": dup_total,
            "notifications_header_mismatch": mismatch_total,
            "latencies_mid_s": {
                "fault_to_detection_s": tiny_stats(vals(lambda r: (r.get("latencies") or {}).get("fault_to_detection", {}).get("mid_s"))),
                "fault_to_recovery1_s": tiny_stats(vals(lambda r: (r.get("latencies") or {}).get("fault_to_recovery1", {}).get("mid_s"))),
                "recurrence_to_reopen_s": tiny_stats(vals(lambda r: (r.get("latencies") or {}).get("recurrence_to_reopen", {}).get("mid_s"))),
                "clear2_to_recovery2_s": tiny_stats(vals(lambda r: (r.get("latencies") or {}).get("clear2_to_recovery2", {}).get("mid_s"))),
                "manual_onset1_uncertainty_s": tiny_stats(vals(lambda r: (r.get("actions", {}).get("onset1") or {}).get("manual_uncertainty_s"))),
                "manual_clear1_uncertainty_s": tiny_stats(vals(lambda r: (r.get("actions", {}).get("clear1") or {}).get("manual_uncertainty_s"))),
                "manual_onset2_uncertainty_s": tiny_stats(vals(lambda r: (r.get("actions", {}).get("onset2") or {}).get("manual_uncertainty_s"))),
                "manual_clear2_uncertainty_s": tiny_stats(vals(lambda r: (r.get("actions", {}).get("clear2") or {}).get("manual_uncertainty_s"))),
            },
        }

    return {
        "run_id": run_id,
        "run_status": (
            "ABORTED"
            if run_aborted
            else ("PASS" if trial_records and all(r["outcome"] == "PASS" for r in trial_records) else "FAIL")
        ),
        "run_aborted": run_aborted,
        "abort_reason": abort_reason,
        "study_design": {
            "mode": "cold_start_per_scenario_isolated_db",
            "smoke_test": run_meta["trials_per_scenario"] == 1,
            "statistical_significance_claimed": False,
            "manual_action_note": (
                "ds18b20_disconnect (operated via a prewired DATA-line switch installed while powered off) "
                "and esp32_usb_disconnect involve manual actions; latencies are reported as "
                "[lower_s, mid_s, upper_s] intervals from operator Enter-key brackets (manual_uncertainty_s)."
            ),
            "serial_connection_id_note": (
                "serial_bridge.py generates a new UUID (stored in DB column boot_id) whenever a serial "
                "connection opens. It is treated here strictly as a serial connection identifier, "
                "not confirmed proof of an ESP32 hardware reboot."
            ),
            "operator_token_note": (
                "Under current config/tokens.json, the operator token grants tickets:close only for "
                "laptop-01 and pi4-01, NOT esp32-01. esp32-01 close attempts are explicitly checked "
                "for HTTP 403 forbidden_device, and esp32-01 tickets intentionally remain in RECOVERED "
                "status inside their isolated temp DB."
            ),
            "detection_mechanism_note": (
                "ds18b20_disconnect expects abnormal sensor observations (sensor_ok=0). "
                "esp32_usb_disconnect may trigger via explicit serial/sensor error observations "
                "(e.g., sensor_disconnected) OR via hardware heartbeat staleness; the observed trigger "
                "is recorded per phase. host_agent_heartbeat_loss expects host telemetry heartbeat staleness."
            ),
        },
        "denominator_note": "All rates and failure counts use total_attempted (including timeouts, assertions, and aborts).",
        "overall": agg(trial_records),
        "by_scenario": {m: agg([r for r in trial_records if r["scenario"] == m]) for m in selected_modes},
        "run_metadata": run_meta,
    }


def run_single_scenario(
    *,
    run_id: str,
    run_dir: Path,
    trial_seq: int,
    total_planned: int,
    mode_trial: int,
    spec: dict[str, Any],
    args: argparse.Namespace,
    rng: random.Random,
    seed: int,
    sanitized_env: dict[str, str],
    op_token: str,
) -> tuple[dict[str, Any], dict[str, Any], bool, str | None]:
    mode = str(spec["mode"])
    scen_dir = run_dir / "scenarios" / f"t{trial_seq:02d}_{mode}_m{mode_trial}"
    logs_dir = scen_dir / "logs"
    scen_dir.mkdir(parents=True, exist_ok=False)
    logs_dir.mkdir(parents=True, exist_ok=False)
    snapshot_db_path = scen_dir / "pilot.db"
    trace_path = scen_dir / "trace.json"
    inbox_file = logs_dir / "mock_smtp_inbox.jsonl"

    api_port = free_port()
    demo_port = free_port()
    smtp_port = free_port()

    procs: list[tuple[str, subprocess.Popen[str], object]] = []
    agent_spawn_count = 0
    agent_proc: subprocess.Popen[str] | None = None

    actions: dict[str, dict[str, Any] | None] = {
        "onset1": None,
        "clear1": None,
        "onset2": None,
        "clear2": None,
    }
    baseline_snap: dict[str, Any] | None = None
    ids_pre: dict[str, int] | None = None

    tid: int | None = None
    ev_open_id = 0
    ev_rec1_id = 0
    ev_reopen_id = 0
    ev_rec2_id = 0
    seen_ob_ids: set[int] = set()
    outbox_waits: dict[str, dict[str, Any] | None] = {
        "OPENED": None,
        "RECOVERED_1": None,
        "REOPENED": None,
        "RECOVERED_2": None,
    }
    harness_open_mono_ns: int | None = None
    harness_rec1_mono_ns: int | None = None
    harness_reopen_mono_ns: int | None = None
    harness_rec2_mono_ns: int | None = None

    close_open_resp: dict[str, Any] | None = None
    close_reopen_resp: dict[str, Any] | None = None
    close_final_resp: dict[str, Any] | None = None

    outcome = "FAIL"
    stage = "setup"
    failure_stage: str | None = None
    failure_type: str | None = None
    failure_reason: str | None = None
    fatal_abort = False
    fatal_reason: str | None = None
    schemas: dict[str, list[dict[str, Any]]] = {}

    open_wait_s = max(60.0, args.heartbeat_timeout * 2.5 + 15.0)
    rec_wait_s = max(60.0, args.hw_interval * 20.0)
    smtp_wait_s = 15.0

    print("", flush=True)
    print("==================================================================", flush=True)
    print(
        f"[scenario {trial_seq}/{total_planned}] {mode} (#{mode_trial}) "
        f"api=:{api_port} demo=:{demo_port} smtp=:{smtp_port}",
        flush=True,
    )
    if mode == "ds18b20_disconnect":
        print(
            "  [safety] Requires a prewired disconnect switch on DS18B20 DATA (installed while powered off). "
            "Do NOT pull live GPIO wires while powered.",
            flush=True,
        )
    print("==================================================================", flush=True)

    with tempfile.TemporaryDirectory(prefix=f"aiops_p74d_{mode}_") as tmp:
        run_tmp = Path(tmp)
        live_db = run_tmp / "pilot.db"
        demo_db = run_tmp / "demo_target.db"
        fault_file = run_tmp / "demo_fault.mode"

        def start_proc(name: str, cmd_args: list[str], env_extra: dict[str, str] | None = None) -> subprocess.Popen[str]:
            env = dict(sanitized_env)
            if env_extra:
                env.update(env_extra)
            fh = open(logs_dir / f"{name}.log", "w", encoding="utf-8")
            p = subprocess.Popen(
                [sys.executable, "-u"] + cmd_args,
                cwd=str(BASE_DIR),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=fh,
                stderr=subprocess.STDOUT,
                text=True,
            )
            procs.append((name, p, fh))
            return p

        def spawn_agent() -> subprocess.Popen[str]:
            nonlocal agent_spawn_count
            agent_spawn_count += 1
            return start_proc(
                f"agent_{agent_spawn_count}",
                [
                    "agent.py",
                    "--url", f"http://127.0.0.1:{api_port}",
                    "--device-id", "laptop-01",
                    "--token-name", "laptop-agent",
                    "--interval", str(args.agent_interval),
                ],
            )

        def stop_all_procs() -> None:
            for _, p, _ in reversed(procs):
                if p.poll() is None:
                    p.send_signal(signal.SIGTERM)
            deadline = time.monotonic() + 5.0
            for _, p, _ in reversed(procs):
                if p.poll() is None:
                    rem = max(0.2, deadline - time.monotonic())
                    try:
                        p.wait(timeout=rem)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait(timeout=2.0)
            for _, _, fh in procs:
                try:
                    fh.close()
                except Exception:
                    pass

        try:
            db.init_db(str(live_db))
            for tbl in ("telemetry", "hardware_telemetry", "probe_cycles", "probe_results", "tickets", "ticket_events", "notification_outbox", "evaluator_state"):
                schemas[tbl] = inspect_table_schema(live_db, tbl)

            p_api = start_proc(
                "ingest_api",
                ["ingest_api.py"],
                {"AIOPS_DB_PATH": str(live_db), "AIOPS_BIND_HOST": "127.0.0.1", "AIOPS_PORT": str(api_port)},
            )
            p_demo = start_proc(
                "demo_target",
                ["demo_target.py"],
                {
                    "AIOPS_DEMO_HOST": "127.0.0.1",
                    "AIOPS_DEMO_PORT": str(demo_port),
                    "AIOPS_DEMO_DB": str(demo_db),
                    "AIOPS_DEMO_FAULT_FILE": str(fault_file),
                },
            )
            p_smtp = start_proc(
                "mock_smtp",
                ["mock_smtp.py", "--host", "127.0.0.1", "--port", str(smtp_port), "--inbox", str(inbox_file)],
            )
            wait_http(f"http://127.0.0.1:{api_port}/healthz", p_api)
            wait_http(f"http://127.0.0.1:{demo_port}/api/health/live", p_demo)
            wait_port(smtp_port, p_smtp)

            start_proc(
                "evaluator",
                [
                    "evaluator.py",
                    "--db", str(live_db),
                    "--init-cursors-latest",
                    "--strikes", "3",
                    "--strike-window", "60",
                    "--recoveries", "3",
                    "--recovery-window", "60",
                    "--max-sample-age", str(args.max_sample_age),
                    "--heartbeat-timeout", str(args.heartbeat_timeout),
                    "--poll-interval", str(args.poll_interval),
                ],
            )
            start_proc(
                "notifier",
                [
                    "notifier.py",
                    "--db", str(live_db),
                    "--smtp-host", "127.0.0.1",
                    "--smtp-port", str(smtp_port),
                    "--tls-mode", "none",
                    "--mail-from", MAIL_FROM,
                    "--recipients-file", "",
                    "--poll-interval", str(args.poll_interval),
                ],
            )

            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                c = open_ro(live_db)
                try:
                    keys = {str(r[0]) for r in c.execute("SELECT stream_key FROM evaluator_state").fetchall()}
                finally:
                    c.close()
                if REQUIRED_EVALUATOR_STREAM_KEYS.issubset(keys):
                    break
                time.sleep(0.15)
            else:
                raise RuntimeError(f"evaluator did not initialize required stream keys {sorted(REQUIRED_EVALUATOR_STREAM_KEYS)}")

            agent_proc = spawn_agent()
            start_proc(
                "serial_bridge",
                [
                    "serial_bridge.py",
                    "--port", args.serial_port,
                    "--baud", str(args.baud),
                    "--url", f"http://127.0.0.1:{api_port}",
                    "--device-id", "esp32-01",
                    "--token-name", "esp32-bridge",
                    "--interval", str(args.hw_interval),
                    "--silence-timeout", "5.0",
                    "--reconnect-delay", "1.5",
                ],
            )
            start_proc(
                "probe_runner",
                [
                    "probe_runner.py",
                    "--url", f"http://127.0.0.1:{api_port}",
                    "--device-id", "laptop-01",
                    "--token-name", "probe-runner",
                    "--web-url", f"http://127.0.0.1:{demo_port}/",
                    "--api-url", f"http://127.0.0.1:{demo_port}/api/health/live",
                    "--db-url", f"http://127.0.0.1:{demo_port}/api/health/db",
                    "--web-expect", "AIOPS_DEMO_WEB_OK",
                    "--expect-json-ok",
                    "--skip-gateway",
                    "--interval", str(args.probe_interval),
                ],
            )

            stage = "baseline_wait"
            print("[baseline] waiting for fresh healthy telemetry, ESP32 DS18B20, probe cycles, and evaluator cursors...", flush=True)
            baseline_snap = wait_baseline_ready(
                live_db,
                min_rows=2,
                max_sample_age_s=args.max_sample_age,
                timeout_s=45.0,
            )
            ids_pre = get_max_ids(live_db)
            print(
                f"[baseline] READY tel_id={ids_pre['telemetry']} hw_id={ids_pre['hardware_telemetry']} "
                f"probe_id={ids_pre['probe_cycles']} cursors={baseline_snap['stream_cursors']} "
                f"serial_conn_id={baseline_snap['hardware_summary']['last_serial_conn_id']}",
                flush=True,
            )

            # ---- Phase 1: Fault Onset #1 ----
            stage = "onset1"
            if mode == "ds18b20_disconnect":
                actions["onset1"] = prompt_manual_action(
                    "DS18B20 SWITCH OPEN (#1)",
                    "Open the prewired DS18B20 DATA-line disconnect switch (do NOT pull live GPIO wires).",
                    rng,
                    args.hw_interval,
                )
            elif mode == "esp32_usb_disconnect":
                actions["onset1"] = prompt_manual_action(
                    "ESP32 USB UNPLUG (#1)",
                    "Unplug the ESP32 USB cable from the laptop.",
                    rng,
                    args.hw_interval,
                )
            else:
                assert agent_proc is not None
                actions["onset1"] = stop_agent_bracketed(agent_proc, "agent_stop_1", rng, args.agent_interval)
                print(f"[automated] stopped agent.py rc={actions['onset1']['exit_code']}", flush=True)

            stage = "wait_open_ticket"
            print(f"[wait] waiting up to {open_wait_s:.0f}s for {spec['target_device']} {spec['expected_category']} OPEN ticket...", flush=True)
            tid, ev_open_id, harness_open_mono_ns = wait_for_open_ticket(live_db, spec, open_wait_s)
            print(f"[opened] ticket #{tid} ev_id={ev_open_id} (detected independently of SMTP)", flush=True)
            outbox_waits["OPENED"] = wait_for_outbox_delivery(live_db, tid, "OPENED", seen_ob_ids, smtp_wait_s)
            print(f"[smtp OPENED] status={outbox_waits['OPENED']['delivery_status']} outbox_id={outbox_waits['OPENED']['outbox_id']}", flush=True)

            stage = "close_guard_open"
            c_open, b_open = post_close(api_port, tid, op_token)
            close_open_resp = {"http_status": c_open, "body": b_open}
            if spec["operator_token_authorized"]:
                assert c_open == 409 and b_open.get("error") == "ticket_not_recovered", close_open_resp
                print(f"[guard] premature close rejected while OPEN: http={c_open} error={b_open.get('error')}", flush=True)
            else:
                assert c_open == 403 and b_open.get("error") == "forbidden_device", close_open_resp
                print(f"[acl] expected operator restriction on esp32-01 confirmed: http={c_open} error={b_open.get('error')}", flush=True)

            # ---- Phase 2: Fault Clear #1 -> RECOVERED #1 ----
            stage = "clear1"
            if mode == "ds18b20_disconnect":
                actions["clear1"] = prompt_manual_action(
                    "DS18B20 SWITCH CLOSE (#1)",
                    "Close the prewired DS18B20 DATA-line disconnect switch to restore the sensor.",
                    rng,
                    args.hw_interval,
                )
            elif mode == "esp32_usb_disconnect":
                actions["clear1"] = prompt_manual_action(
                    "ESP32 USB REPLUG (#1)",
                    "Plug the ESP32 USB cable back into the laptop.",
                    rng,
                    args.hw_interval,
                )
            else:
                agent_proc, actions["clear1"] = start_agent_bracketed(spawn_agent, "agent_restart_1", rng, args.agent_interval)
                print(f"[automated] restarted agent.py pid={agent_proc.pid}", flush=True)

            stage = "wait_recovered1_event"
            print(f"[wait] waiting up to {rec_wait_s:.0f}s for ticket #{tid} RECOVERED (#1)...", flush=True)
            ev_rec1_id, harness_rec1_mono_ns = wait_for_ticket_event(
                live_db, tid, "RECOVERED", "RECOVERED", ev_open_id, rec_wait_s
            )
            print(f"[recovered #1] ticket #{tid} ev_id={ev_rec1_id} (NOT closing; testing recurrence)", flush=True)
            outbox_waits["RECOVERED_1"] = wait_for_outbox_delivery(live_db, tid, "RECOVERED", seen_ob_ids, smtp_wait_s)
            print(f"[smtp RECOVERED #1] status={outbox_waits['RECOVERED_1']['delivery_status']} outbox_id={outbox_waits['RECOVERED_1']['outbox_id']}", flush=True)

            # ---- Phase 3: Recurrence Onset #2 -> REOPENED ----
            stage = "onset2"
            if mode == "ds18b20_disconnect":
                actions["onset2"] = prompt_manual_action(
                    "DS18B20 SWITCH OPEN (#2 - RECURRENCE)",
                    "Open the prewired DS18B20 DATA-line disconnect switch again while ticket is RECOVERED.",
                    rng,
                    args.hw_interval,
                )
            elif mode == "esp32_usb_disconnect":
                actions["onset2"] = prompt_manual_action(
                    "ESP32 USB UNPLUG (#2 - RECURRENCE)",
                    "Unplug the ESP32 USB cable again while ticket is RECOVERED.",
                    rng,
                    args.hw_interval,
                )
            else:
                assert agent_proc is not None
                actions["onset2"] = stop_agent_bracketed(agent_proc, "agent_stop_2_recurrence", rng, args.agent_interval)
                print(f"[automated] stopped agent.py again rc={actions['onset2']['exit_code']}", flush=True)

            stage = "wait_reopened_event"
            print(f"[wait] waiting up to {open_wait_s:.0f}s for ticket #{tid} REOPENED...", flush=True)
            ev_reopen_id, harness_reopen_mono_ns = wait_for_ticket_event(
                live_db, tid, "OPEN", "REOPENED", ev_rec1_id, open_wait_s
            )
            print(f"[reopened] ticket #{tid} ev_id={ev_reopen_id} (detected independently of SMTP)", flush=True)
            outbox_waits["REOPENED"] = wait_for_outbox_delivery(live_db, tid, "REOPENED", seen_ob_ids, smtp_wait_s)
            print(f"[smtp REOPENED] status={outbox_waits['REOPENED']['delivery_status']} outbox_id={outbox_waits['REOPENED']['outbox_id']}", flush=True)

            stage = "close_guard_reopen"
            c_re, b_re = post_close(api_port, tid, op_token)
            close_reopen_resp = {"http_status": c_re, "body": b_re}
            if spec["operator_token_authorized"]:
                assert c_re == 409 and b_re.get("error") == "ticket_not_recovered", close_reopen_resp
                print(f"[guard] close rejected while REOPENED: http={c_re} error={b_re.get('error')}", flush=True)
            else:
                assert c_re == 403 and b_re.get("error") == "forbidden_device", close_reopen_resp
                print(f"[acl] expected 403 confirmed while REOPENED: http={c_re} error={b_re.get('error')}", flush=True)

            # ---- Phase 4: Fault Clear #2 -> RECOVERED #2 -> Final Close ----
            stage = "clear2"
            if mode == "ds18b20_disconnect":
                actions["clear2"] = prompt_manual_action(
                    "DS18B20 SWITCH CLOSE (#2 - FINAL RECOVERY)",
                    "Close the prewired DS18B20 DATA-line disconnect switch to restore the sensor.",
                    rng,
                    args.hw_interval,
                )
            elif mode == "esp32_usb_disconnect":
                actions["clear2"] = prompt_manual_action(
                    "ESP32 USB REPLUG (#2 - FINAL RECOVERY)",
                    "Plug the ESP32 USB cable back into the laptop.",
                    rng,
                    args.hw_interval,
                )
            else:
                agent_proc, actions["clear2"] = start_agent_bracketed(spawn_agent, "agent_restart_2", rng, args.agent_interval)
                print(f"[automated] restarted agent.py pid={agent_proc.pid}", flush=True)

            stage = "wait_recovered2_event"
            print(f"[wait] waiting up to {rec_wait_s:.0f}s for ticket #{tid} RECOVERED (#2)...", flush=True)
            ev_rec2_id, harness_rec2_mono_ns = wait_for_ticket_event(
                live_db, tid, "RECOVERED", "RECOVERED", ev_reopen_id, rec_wait_s
            )
            print(f"[recovered #2] ticket #{tid} ev_id={ev_rec2_id}", flush=True)
            outbox_waits["RECOVERED_2"] = wait_for_outbox_delivery(live_db, tid, "RECOVERED", seen_ob_ids, smtp_wait_s)
            print(f"[smtp RECOVERED #2] status={outbox_waits['RECOVERED_2']['delivery_status']} outbox_id={outbox_waits['RECOVERED_2']['outbox_id']}", flush=True)

            stage = "final_close"
            if spec["operator_token_authorized"]:
                c_fin, b_fin = post_close(api_port, tid, op_token)
                close_final_resp = {"http_status": c_fin, "body": b_fin}
                assert c_fin == 200 and b_fin.get("status") == "CLOSED", close_final_resp
                print(f"[closed] operator close succeeded: http={c_fin} status={b_fin.get('status')}", flush=True)
            else:
                close_final_resp = {
                    "skipped": True,
                    "reason": "operator_token_cannot_close_esp32-01_under_current_tokens_json_confirmed_403",
                }
                print("[final] esp32-01 ticket remains RECOVERED (operator token lacks esp32-01 scope)", flush=True)

            outcome = "PASS"

        except KeyboardInterrupt as exc:
            failure_stage = stage
            failure_type = type(exc).__name__
            failure_reason = str(exc) or "interrupted_by_user"
            fatal_abort = True
            fatal_reason = failure_reason
        except Exception as exc:
            failure_stage = stage
            failure_type = type(exc).__name__
            failure_reason = str(exc)
        finally:
            stop_all_procs()

            snapshot_meta: dict[str, Any] | None = None
            if live_db.exists():
                snapshot_meta = backup_sqlite_snapshot(live_db, snapshot_db_path)

            all_tickets: list[dict[str, Any]] = []
            ev_rows: list[dict[str, Any]] = []
            ob_rows: list[dict[str, Any]] = []
            tel_all: list[dict[str, Any]] = []
            hw_all: list[dict[str, Any]] = []
            pr_all: list[dict[str, Any]] = []
            pr_layers_map: dict[int, dict[str, str]] = {}
            obs_lookup: dict[str, dict[int, dict[str, Any]]] = {"telemetry": {}, "hardware_telemetry": {}}

            if snapshot_db_path.exists():
                conn = open_ro(snapshot_db_path, prefer_immutable=True)
                try:
                    all_tickets = [dict(r) for r in conn.execute("SELECT * FROM tickets ORDER BY id").fetchall()]
                    if tid is not None:
                        ev_rows = [
                            dict(r)
                            for r in conn.execute("SELECT * FROM ticket_events WHERE ticket_id=? ORDER BY id", (tid,)).fetchall()
                        ]
                        ob_rows = [
                            dict(r)
                            for r in conn.execute("SELECT * FROM notification_outbox WHERE ticket_id=? ORDER BY id", (tid,)).fetchall()
                        ]
                    tel_all = [dict(r) for r in conn.execute("SELECT * FROM telemetry ORDER BY id").fetchall()]
                    hw_all = [dict(r) for r in conn.execute("SELECT * FROM hardware_telemetry ORDER BY id").fetchall()]
                    pr_all = [dict(r) for r in conn.execute("SELECT * FROM probe_cycles ORDER BY id").fetchall()]
                    for pr_lr in conn.execute("SELECT cycle_id, layer, status FROM probe_results").fetchall():
                        pr_layers_map.setdefault(int(pr_lr["cycle_id"]), {})[str(pr_lr["layer"])] = str(pr_lr["status"])
                    obs_lookup["telemetry"] = {int(r["id"]): r for r in tel_all}
                    obs_lookup["hardware_telemetry"] = {int(r["id"]): r for r in hw_all}
                finally:
                    conn.close()

            def _count_healthy_probes(rows: list[dict[str, Any]]) -> int:
                n = 0
                for pr in rows:
                    mp = pr_layers_map.get(int(pr["id"]), {})
                    if mp.get("web") == "ok" and mp.get("api") == "ok" and mp.get("db") == "ok":
                        n += 1
                return n

            def _analyze_fault_window(onset: dict[str, Any] | None, clear: dict[str, Any] | None) -> dict[str, Any]:
                if onset is None:
                    return {"available": False}
                end_outer = float(clear["post_wall"]) if clear is not None else time.time()
                end_inner = float(clear["pre_wall"]) if clear is not None else time.time()

                tel_outer = filter_rows_by_ts(tel_all, TS_PRIORITY_COLLECTED, float(onset["pre_wall"]), end_outer)
                tel_inner = filter_rows_by_ts(tel_all, TS_PRIORITY_COLLECTED, float(onset["post_wall"]), end_inner, strict_open=True)
                hw_outer = filter_rows_by_ts(hw_all, TS_PRIORITY_COLLECTED, float(onset["pre_wall"]), end_outer)
                hw_inner = filter_rows_by_ts(hw_all, TS_PRIORITY_COLLECTED, float(onset["post_wall"]), end_inner, strict_open=True)
                pr_outer = filter_rows_by_ts(pr_all, TS_PRIORITY_RECEIVED, float(onset["pre_wall"]), end_outer)
                pr_inner = filter_rows_by_ts(pr_all, TS_PRIORITY_RECEIVED, float(onset["post_wall"]), end_inner, strict_open=True)
                return {
                    "available": True,
                    "telemetry_outer_count": len(tel_outer),
                    "telemetry_strict_inner_count": len(tel_inner),
                    "probe_cycles_outer_count": len(pr_outer),
                    "probe_healthy_outer_count": _count_healthy_probes(pr_outer),
                    "probe_healthy_strict_inner_count": _count_healthy_probes(pr_inner),
                    "hardware_outer": summarize_hw_rows(hw_outer),
                    "hardware_strict_inner": summarize_hw_rows(hw_inner),
                }

            def _analyze_rec_window(clear: dict[str, Any] | None, end_wall: float | None) -> dict[str, Any]:
                if clear is None or end_wall is None:
                    return {"available": False}
                hw_rec = filter_rows_by_ts(hw_all, TS_PRIORITY_COLLECTED, float(clear["pre_wall"]), end_wall)
                return {"available": True, "hardware": summarize_hw_rows(hw_rec)}

            target_ticket = next((t for t in all_tickets if tid is not None and int(t["id"]) == tid), None)
            unexpected_tickets = [
                t for t in all_tickets
                if not (
                    tid is not None
                    and int(t["id"]) == tid
                    and t["device_id"] == spec["target_device"]
                    and t["category"] == spec["expected_category"]
                    and t["owner"] == spec["expected_owner"]
                )
            ]
            false_thermal = [t for t in all_tickets if t["category"] == "thermal"]
            fs_dev, fs_cat = spec["false_staleness_pair"]
            false_source_stale = [t for t in all_tickets if t["device_id"] == fs_dev and t["category"] == fs_cat]

            ev_open = next((e for e in ev_rows if int(e["id"]) == ev_open_id), None)
            ev_rec1 = next((e for e in ev_rows if int(e["id"]) == ev_rec1_id), None)
            ev_reopen = next((e for e in ev_rows if int(e["id"]) == ev_reopen_id), None)
            ev_rec2 = next((e for e in ev_rows if int(e["id"]) == ev_rec2_id), None)

            open_ts = float(target_ticket["created_at"]) if target_ticket else None
            rec1_ts = float(ev_rec1["event_time"]) if ev_rec1 else None
            reopen_ts = float(ev_reopen["event_time"]) if ev_reopen else None
            rec2_ts = float(ev_rec2["event_time"]) if ev_rec2 else None

            fw1 = _analyze_fault_window(actions["onset1"], actions["clear1"])
            fw2 = _analyze_fault_window(actions["onset2"], actions["clear2"])
            rw1 = _analyze_rec_window(actions["clear1"], rec1_ts)
            rw2 = _analyze_rec_window(actions["clear2"], rec2_ts)

            base_conn_id = baseline_snap["hardware_summary"]["last_serial_conn_id"] if baseline_snap else None
            all_conn_ids_post_base: list[str] = []
            hw_post_base = [r for r in hw_all if ids_pre is not None and int(r["id"]) > ids_pre["hardware_telemetry"]]
            for r in hw_post_base:
                cid = r.get("boot_id")
                if cid is not None and str(cid) not in all_conn_ids_post_base:
                    all_conn_ids_post_base.append(str(cid))
            conn_id_changed_any = (
                base_conn_id is not None and any(cid != base_conn_id for cid in all_conn_ids_post_base)
            )

            notif_ev = verify_lifecycle_notifications(
                inbox_file,
                ticket_id=tid,
                expected_recipient=str(spec["expected_recipient"]),
                outbox_rows=ob_rows,
            )

            # ---- Protocol invariant verification (both initial AND recurrence windows) ----
            protocol_violations: list[str] = []
            if snapshot_meta is None or snapshot_meta.get("integrity_check") != "ok":
                protocol_violations.append(
                    f"snapshot_integrity_not_ok={snapshot_meta.get('integrity_check') if snapshot_meta else 'missing'}"
                )
            if unexpected_tickets:
                protocol_violations.append(
                    f"unexpected_tickets={[(t['id'], t['device_id'], t['category'], t['owner']) for t in unexpected_tickets]}"
                )
            if false_thermal:
                protocol_violations.append(f"false_thermal_tickets={[t['id'] for t in false_thermal]}")
            if false_source_stale:
                protocol_violations.append(f"false_source_staleness_tickets={[t['id'] for t in false_source_stale]}")

            for label, fw in (("fault1", fw1), ("fault2", fw2)):
                if not fw.get("available"):
                    protocol_violations.append(f"{label}_window_missing")
                    continue
                if fw["probe_healthy_outer_count"] < 1:
                    protocol_violations.append(f"no_healthy_probe_cycles_during_{label}")
                if mode == "host_agent_heartbeat_loss":
                    if fw["hardware_outer"]["sensor_ok_1_count"] < 1:
                        protocol_violations.append(f"no_healthy_esp32_rows_during_{label}")
                    if fw["telemetry_strict_inner_count"] > 0:
                        protocol_violations.append(
                            f"host_telemetry_collected_during_stopped_{label}={fw['telemetry_strict_inner_count']}"
                        )
                else:
                    if fw["telemetry_outer_count"] < 1:
                        protocol_violations.append(f"no_host_telemetry_during_{label}")
                    if spec["expect_hw_sensor_zero_rows"] and fw["hardware_outer"]["sensor_ok_0_count"] < 1:
                        protocol_violations.append(f"expected_sensor_ok_0_rows_during_{label}_none_seen")

            if spec["expect_same_serial_conn_id"] and conn_id_changed_any:
                protocol_violations.append(
                    f"unexpected_serial_connection_id_change_during_ds18b20_disconnect: "
                    f"base={base_conn_id} seen={all_conn_ids_post_base} (serial_conn_id_only_not_confirmed_reboot)"
                )

            if outcome == "PASS":
                exp_seq = (
                    ["OPENED", "RECOVERED", "REOPENED", "RECOVERED", "CLOSED"]
                    if spec["operator_token_authorized"]
                    else ["OPENED", "RECOVERED", "REOPENED", "RECOVERED"]
                )
                state_events = {"OPENED", "RECOVERED", "REOPENED", "CLOSED"}
                full_seq = [str(e["event_type"]) for e in ev_rows]
                obs_seq = [ev for ev in full_seq if ev in state_events]
                if obs_seq != exp_seq:
                    protocol_violations.append(
                        f"ticket_event_seq_mismatch: expected={exp_seq} got={obs_seq} full_audit={full_seq}"
                    )

            for k, ow in outbox_waits.items():
                if ow is not None and ow["delivery_status"] != "SENT":
                    protocol_violations.append(f"outbox_{k}_{ow['delivery_status']}")
            if not notif_ev["all_passed"]:
                protocol_violations.append("smtp_lifecycle_header_or_count_mismatch")

            obs_tbl = "hardware_telemetry" if spec["target_device"] == "esp32-01" else "telemetry"

            def _get_obs(ev_row: dict[str, Any] | None) -> dict[str, Any] | None:
                if ev_row is None or ev_row.get("obs_id") is None:
                    return None
                return obs_lookup.get(obs_tbl, {}).get(int(ev_row["obs_id"]))

            open_obs_row = _get_obs(ev_open)
            rec1_obs_row = _get_obs(ev_rec1)
            reopen_obs_row = _get_obs(ev_reopen)
            rec2_obs_row = _get_obs(ev_rec2)

            def _trig_mech(ev_row: dict[str, Any] | None) -> str | None:
                if ev_row is None:
                    return None
                return "observation_strikes" if ev_row.get("obs_id") is not None else "heartbeat_staleness_or_no_obs"

            def _diff(a: Any, b: Any) -> float | None:
                return round(float(a) - float(b), 4) if (a is not None and b is not None) else None

            def _find_ob(ob_wait_key: str) -> dict[str, Any] | None:
                ow = outbox_waits.get(ob_wait_key)
                if not ow or ow.get("outbox_id") is None:
                    return None
                oid = int(ow["outbox_id"])
                return next((o for o in ob_rows if int(o["id"]) == oid), None)

            ob_open = _find_ob("OPENED")
            ob_rec1 = _find_ob("RECOVERED_1")
            ob_reopen = _find_ob("REOPENED")
            ob_rec2 = _find_ob("RECOVERED_2")

            latencies = {
                "fault_to_detection": latency_bounds(open_ts, actions["onset1"]),
                "harness_detect_upper_from_pre_s": (
                    round((harness_open_mono_ns - actions["onset1"]["pre_mono_ns"]) / 1e9, 4)
                    if (harness_open_mono_ns is not None and actions["onset1"] is not None) else None
                ),
                "trigger_open_proc_from_collected_s": _diff(open_ts, pick_ts(open_obs_row, TS_PRIORITY_COLLECTED)),
                "trigger_open_proc_from_received_s": _diff(open_ts, pick_ts(open_obs_row, ("received_at",))),
                "open_alert_delivery_s": _diff(ob_open["sent_at"], ob_open["created_at"]) if (ob_open and ob_open.get("sent_at") is not None) else None,
                "fault_to_open_alert": latency_bounds(ob_open["sent_at"] if ob_open else None, actions["onset1"]),
                "fault1_duration": duration_bounds(actions["onset1"], actions["clear1"]),
                "fault_to_recovery1": latency_bounds(rec1_ts, actions["clear1"]),
                "harness_rec1_upper_from_pre_s": (
                    round((harness_rec1_mono_ns - actions["clear1"]["pre_mono_ns"]) / 1e9, 4)
                    if (harness_rec1_mono_ns is not None and actions["clear1"] is not None) else None
                ),
                "trigger_rec1_proc_from_collected_s": _diff(rec1_ts, pick_ts(rec1_obs_row, TS_PRIORITY_COLLECTED)),
                "trigger_rec1_proc_from_received_s": _diff(rec1_ts, pick_ts(rec1_obs_row, ("received_at",))),
                "rec1_alert_delivery_s": _diff(ob_rec1["sent_at"], ob_rec1["created_at"]) if (ob_rec1 and ob_rec1.get("sent_at") is not None) else None,
                "clear1_to_rec1_alert": latency_bounds(ob_rec1["sent_at"] if ob_rec1 else None, actions["clear1"]),
                "recurrence_to_reopen": latency_bounds(reopen_ts, actions["onset2"]),
                "harness_reopen_upper_from_pre_s": (
                    round((harness_reopen_mono_ns - actions["onset2"]["pre_mono_ns"]) / 1e9, 4)
                    if (harness_reopen_mono_ns is not None and actions["onset2"] is not None) else None
                ),
                "trigger_reopen_proc_from_collected_s": _diff(reopen_ts, pick_ts(reopen_obs_row, TS_PRIORITY_COLLECTED)),
                "reopen_alert_delivery_s": _diff(ob_reopen["sent_at"], ob_reopen["created_at"]) if (ob_reopen and ob_reopen.get("sent_at") is not None) else None,
                "onset2_to_reopen_alert": latency_bounds(ob_reopen["sent_at"] if ob_reopen else None, actions["onset2"]),
                "fault2_duration": duration_bounds(actions["onset2"], actions["clear2"]),
                "clear2_to_recovery2": latency_bounds(rec2_ts, actions["clear2"]),
                "harness_rec2_upper_from_pre_s": (
                    round((harness_rec2_mono_ns - actions["clear2"]["pre_mono_ns"]) / 1e9, 4)
                    if (harness_rec2_mono_ns is not None and actions["clear2"] is not None) else None
                ),
                "trigger_rec2_proc_from_collected_s": _diff(rec2_ts, pick_ts(rec2_obs_row, TS_PRIORITY_COLLECTED)),
                "rec2_alert_delivery_s": _diff(ob_rec2["sent_at"], ob_rec2["created_at"]) if (ob_rec2 and ob_rec2.get("sent_at") is not None) else None,
                "clear2_to_rec2_alert": latency_bounds(ob_rec2["sent_at"] if ob_rec2 else None, actions["clear2"]),
            }

            gt_rec = {
                "run_id": run_id,
                "trial_seq": trial_seq,
                "mode_trial": mode_trial,
                "scenario": mode,
                "manual": bool(spec["manual"]),
                "rng_seed": seed,
                "expected_device": spec["target_device"],
                "expected_category": spec["expected_category"],
                "expected_owner": spec["expected_owner"],
                "expected_detection_mechanism": spec["expected_detection_mechanism"],
                "operator_token_authorized": bool(spec["operator_token_authorized"]),
                "baseline_ids": ids_pre,
                "baseline_serial_conn_id": base_conn_id,
                "actions": actions,
                "outcome": outcome,
                "failure_stage": failure_stage,
            }

            scen_meta = {
                "run_id": run_id,
                "trial_seq": trial_seq,
                "scenario": mode,
                "mode_trial": mode_trial,
                "ports": {"ingest_api": api_port, "demo_target": demo_port, "mock_smtp": smtp_port},
                "serial_port": args.serial_port,
                "baud": args.baud,
                "heartbeat_timeout_s": args.heartbeat_timeout,
                "agent_interval_s": args.agent_interval,
                "hw_interval_s": args.hw_interval,
                "probe_interval_s": args.probe_interval,
                "poll_interval_s": args.poll_interval,
                "schemas": schemas,
                "snapshot": snapshot_meta,
            }

            trace_sha = None
            trace_counts: dict[str, int] = {}
            if snapshot_db_path.exists():
                trace_sha, trace_counts = export_frozen_trace(snapshot_db_path, trace_path, gt_rec, scen_meta)
            if not trace_sha:
                protocol_violations.append("trace_export_missing")

            if outcome == "PASS" and protocol_violations:
                outcome = "FAIL"
                failure_stage = "protocol_verification"
                failure_type = "AssertionError"
                failure_reason = "; ".join(protocol_violations)
                gt_rec["outcome"] = outcome
                gt_rec["failure_stage"] = failure_stage

            log_hashes = {
                lp.name: sha256_file(lp)
                for lp in sorted(logs_dir.iterdir())
                if lp.is_file()
            }

            trial_rec = {
                "run_id": run_id,
                "trial_seq": trial_seq,
                "mode_trial": mode_trial,
                "scenario": mode,
                "manual": bool(spec["manual"]),
                "rng_seed": seed,
                "scenario_dir": str(scen_dir.relative_to(run_dir)),
                "outcome": outcome,
                "failure_stage": failure_stage,
                "failure_type": failure_type,
                "failure_reason": failure_reason,
                "protocol_violations": protocol_violations,
                "ticket_id": tid,
                "observed_ticket": {
                    "device_id": target_ticket["device_id"],
                    "category": target_ticket["category"],
                    "owner": target_ticket["owner"],
                    "severity": target_ticket["severity"],
                    "status": target_ticket["status"],
                    "strike_count": target_ticket["strike_count"],
                    "recovery_count": target_ticket["recovery_count"],
                } if target_ticket else None,
                "trigger_mechanism_open": _trig_mech(ev_open),
                "trigger_mechanism_reopen": _trig_mech(ev_reopen),
                "open_obs_id": ev_open.get("obs_id") if ev_open else None,
                "open_evidence": ev_open.get("evidence") if ev_open else None,
                "reopen_obs_id": ev_reopen.get("obs_id") if ev_reopen else None,
                "reopen_evidence": ev_reopen.get("evidence") if ev_reopen else None,
                "ticket_events_sequence": [
                    {"id": int(e["id"]), "event_type": e["event_type"], "role": e["role"], "obs_id": e["obs_id"]}
                    for e in ev_rows
                ],
                "unexpected_tickets_count": len(unexpected_tickets),
                "unexpected_tickets": [
                    {"id": t["id"], "device_id": t["device_id"], "category": t["category"], "owner": t["owner"], "status": t["status"], "evidence": t["evidence"]}
                    for t in unexpected_tickets
                ],
                "false_thermal_tickets_count": len(false_thermal),
                "false_source_staleness_tickets_count": len(false_source_stale),
                "source_isolation_evidence": {
                    "fault1": fw1,
                    "recovery1": rw1,
                    "fault2_recurrence": fw2,
                    "recovery2": rw2,
                    "baseline_serial_conn_id": base_conn_id,
                    "serial_conn_ids_post_baseline": all_conn_ids_post_base,
                    "serial_conn_id_changed_post_baseline": conn_id_changed_any,
                    "serial_conn_id_note": "bridge-generated UUID per serial open; not confirmed ESP32 hardware reboot",
                },
                "close_checks": {
                    "while_open": close_open_resp,
                    "while_reopened": close_reopen_resp,
                    "final": close_final_resp,
                },
                "outbox_waits": outbox_waits,
                "actions": actions,
                "latencies": latencies,
                "notifications": notif_ev,
                "baseline_snapshot": baseline_snap,
                "snapshot": snapshot_meta,
                "trace_sha256": trace_sha,
                "trace_row_counts": trace_counts,
                "logs_sha256": log_hashes,
            }

            print(
                f"[result {trial_seq}/{total_planned}] {outcome} scenario={mode} "
                f"open_trig={trial_rec['trigger_mechanism_open']} reopen_trig={trial_rec['trigger_mechanism_reopen']} "
                f"tid={tid} det_mid={latencies['fault_to_detection']['mid_s']}s "
                f"rec1_mid={latencies['fault_to_recovery1']['mid_s']}s "
                f"reopen_mid={latencies['recurrence_to_reopen']['mid_s']}s "
                f"rec2_mid={latencies['clear2_to_recovery2']['mid_s']}s "
                f"false_therm={len(false_thermal)} stray={len(unexpected_tickets)} "
                f"snap_ok={bool(snapshot_meta and snapshot_meta.get('integrity_check') == 'ok')} "
                f"smtp_ok={notif_ev['all_passed']}"
                + (f" FAIL={failure_stage}:{failure_reason}" if outcome != "PASS" else ""),
                flush=True,
            )

    return trial_rec, gt_rec, fatal_abort, fatal_reason


def main() -> int:
    ap = argparse.ArgumentParser(description="Phase 7.4d (Scope 2) hardware & infrastructure fault validation")
    ap.add_argument("--trials", type=int, default=1, help="Trials per scenario (default: 1 smoke trial each)")
    ap.add_argument(
        "--scenarios",
        default=",".join(s["mode"] for s in SCENARIO_SPECS),
        help="Comma-separated subset of scenarios",
    )
    ap.add_argument("--seed", type=int, default=None, help="Seed for reproducible RNG")
    ap.add_argument("--serial-port", default=DEFAULT_ESP32_PORT)
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--agent-interval", type=float, default=2.0)
    ap.add_argument("--hw-interval", type=float, default=2.0)
    ap.add_argument("--probe-interval", type=float, default=2.0)
    ap.add_argument("--poll-interval", type=float, default=0.5)
    ap.add_argument("--heartbeat-timeout", type=float, default=30.0)
    ap.add_argument("--max-sample-age", type=float, default=15.0)
    args = ap.parse_args()

    if args.trials < 1:
        raise SystemExit("--trials must be >= 1")
    spec_by_mode = {s["mode"]: s for s in SCENARIO_SPECS}
    selected_modes = [m.strip() for m in args.scenarios.split(",") if m.strip()]
    if not selected_modes or any(m not in spec_by_mode for m in selected_modes):
        raise SystemExit(f"invalid --scenarios; choose from {list(spec_by_mode)}")

    if not Path(args.serial_port).exists():
        raise SystemExit(f"ESP32 serial port not found: {args.serial_port}")

    seed = int(args.seed) if args.seed is not None else int(secrets.randbits(32))
    rng = random.Random(seed)
    run_kind = "smoke" if args.trials == 1 else "pilot"
    utc_stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = f"p74d_{run_kind}_{utc_stamp}_t{args.trials}_s{seed}_{uuid.uuid4().hex[:8]}"

    run_dir = RUNS_DIR / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    (run_dir / "scenarios").mkdir(parents=True, exist_ok=False)

    trials_jsonl = run_dir / "trials.jsonl"
    gt_jsonl = run_dir / "ground_truth.jsonl"
    summary_path = run_dir / "summary.json"
    manifest_path = run_dir / "manifest.json"

    schedule: list[dict[str, Any]] = []
    mode_counts = {m: 0 for m in selected_modes}
    for _ in range(args.trials):
        block = [spec_by_mode[m] for m in selected_modes]
        rng.shuffle(block)
        for sp in block:
            mode_counts[sp["mode"]] += 1
            schedule.append({
                "trial_seq": len(schedule) + 1,
                "mode_trial": mode_counts[sp["mode"]],
                "spec": sp,
            })

    monitor_exists = MONITOR_DB_PATH.exists()
    monitor_sha_before = sha256_file(MONITOR_DB_PATH) if monitor_exists else None
    source_hashes = {
        rel: sha256_file(BASE_DIR / rel)
        for rel in CORE_HASH_FILES
        if (BASE_DIR / rel).exists()
    }
    p74c_dirs = sorted(p.name for p in RUNS_DIR.glob("p74c_*") if p.is_dir())

    tokens_data = json.loads(TOKENS_FILE.read_text(encoding="utf-8"))
    op_entry = next(
        t for t in tokens_data.get("tokens", [])
        if t.get("name") == "operator" and "tickets:close" in (t.get("scopes") or [])
    )
    op_token = str(op_entry["token"])
    op_devices_redacted = list(op_entry.get("devices") or [])

    sanitized_env, stripped_env_keys = build_sanitized_env()

    run_meta: dict[str, Any] = {
        "run_id": run_id,
        "run_kind": run_kind,
        "started_utc": utc_stamp,
        "os": platform.platform(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "python": sys.version.split()[0],
        "sqlite": sqlite3.sqlite_version,
        "flask": FLASK_VERSION,
        "rng_seed": seed,
        "trials_per_scenario": args.trials,
        "selected_scenarios": selected_modes,
        "scenario_schedule": [
            {"trial_seq": x["trial_seq"], "scenario": x["spec"]["mode"], "mode_trial": x["mode_trial"]}
            for x in schedule
        ],
        "serial_port": args.serial_port,
        "baud": args.baud,
        "agent_interval_s": args.agent_interval,
        "hw_interval_s": args.hw_interval,
        "probe_interval_s": args.probe_interval,
        "poll_interval_s": args.poll_interval,
        "heartbeat_timeout_s": args.heartbeat_timeout,
        "max_sample_age_s": args.max_sample_age,
        "strikes": 3,
        "strike_window_s": 60.0,
        "recoveries": 3,
        "recovery_window_s": 60.0,
        "smtp_tls_mode": "none",
        "smtp_mail_from": MAIL_FROM,
        "smtp_recipients_file": "",
        "operator_token_devices": op_devices_redacted,
        "stripped_env_keys": stripped_env_keys,
        "source_sha256": source_hashes,
        "prior_p74c_run_dirs_present": p74c_dirs,
        "monitor_db_untouched_check": {
            "exists": monitor_exists,
            "sha256_before": monitor_sha_before,
        },
    }

    print(f"[run] id={run_id}", flush=True)
    print(f"[run] dir={run_dir}", flush=True)
    print(f"[run] seed={seed} schedule={run_meta['scenario_schedule']}", flush=True)
    print(f"[acl] operator token authorized devices under current config/tokens.json: {op_devices_redacted}", flush=True)

    t0 = time.monotonic()
    trial_records: list[dict[str, Any]] = []
    run_aborted = False
    abort_reason: str | None = None

    for item in schedule:
        trial_rec, gt_rec, fatal_abort, fatal_reason = run_single_scenario(
            run_id=run_id,
            run_dir=run_dir,
            trial_seq=int(item["trial_seq"]),
            total_planned=len(schedule),
            mode_trial=int(item["mode_trial"]),
            spec=item["spec"],
            args=args,
            rng=rng,
            seed=seed,
            sanitized_env=sanitized_env,
            op_token=op_token,
        )
        append_jsonl(gt_jsonl, gt_rec)
        append_jsonl(trials_jsonl, trial_rec)
        trial_records.append(trial_rec)
        if fatal_abort:
            run_aborted = True
            abort_reason = fatal_reason or "fatal_abort"
            break

    run_meta["total_elapsed_s"] = round(time.monotonic() - t0, 2)
    monitor_sha_after = sha256_file(MONITOR_DB_PATH) if monitor_exists else None
    run_meta["monitor_db_untouched_check"]["sha256_after"] = monitor_sha_after
    run_meta["monitor_db_untouched_check"]["unchanged"] = (monitor_sha_before == monitor_sha_after)

    summary = build_summary(
        run_id=run_id,
        run_meta=run_meta,
        trial_records=trial_records,
        selected_modes=selected_modes,
        run_aborted=run_aborted,
        abort_reason=abort_reason,
    )
    write_json(summary_path, summary)

    artifact_hashes = {
        p.name: sha256_file(p)
        for p in (trials_jsonl, gt_jsonl, summary_path)
        if p.exists()
    }
    scenario_hashes = {
        r["scenario_dir"]: {
            "snapshot": r.get("snapshot"),
            "trace_sha256": r.get("trace_sha256"),
            "logs_sha256": r.get("logs_sha256"),
        }
        for r in trial_records
    }
    manifest = {
        "run_id": run_id,
        "run_dir": str(run_dir),
        "run_status": summary["run_status"],
        "run_aborted": run_aborted,
        "abort_reason": abort_reason,
        "artifacts_sha256": artifact_hashes,
        "scenarios": scenario_hashes,
        "run_metadata": run_meta,
    }
    write_json(manifest_path, manifest)

    ov = summary["overall"]
    print("", flush=True)
    print(f"=== PHASE 7.4d SUMMARY ({run_id}) ===", flush=True)
    print(
        f"status={summary['run_status']} attempted={ov['total_attempted']}/{len(schedule)} "
        f"passed={ov['passed_trials']} failed={ov['failed_trials']} "
        f"snap_fail={ov['snapshot_integrity_failures']} "
        f"false_thermal={ov['false_thermal_trials']} false_stale={ov['false_source_staleness_trials']} "
        f"smtp_ok={ov['notifications_correctly_captured']} missing={ov['notifications_missing']} "
        f"dup={ov['notifications_duplicate']} mismatch={ov['notifications_header_mismatch']}",
        flush=True,
    )
    print(f"monitor_db_unchanged={run_meta['monitor_db_untouched_check']['unchanged']}", flush=True)
    print(f"artifacts_dir={run_dir}", flush=True)
    if abort_reason:
        print(f"abort_reason={abort_reason}", flush=True)

    return 0 if (
        summary["run_status"] == "PASS"
        and run_meta["monitor_db_untouched_check"]["unchanged"]
        and ov["snapshot_integrity_failures"] == 0
    ) else 1


if __name__ == "__main__":
    raise SystemExit(main())
