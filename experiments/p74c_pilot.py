"""Phase 7.4c pilot harness (revised): isolated HTTP fault trials with full provenance.

Strict constraints:
- Leaves data/monitor.db and all core production/lab source modules untouched.
- Never overwrites prior runs (unique experiments/runs/<run_id>/ per execution).
- Persists every trial incrementally to JSONL, including failures, timeouts, and assertions.
- Extracts all research evidence using SQLite URI mode=ro + PRAGMA query_only=ON.
- Separates fault-to-detection/recovery latencies from triggering-observation processing delays.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import email.parser
import email.policy
import email.utils
import hashlib
import json
import math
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
from typing import Any
import urllib.error
import urllib.request
import uuid

try:
    import flask as _flask_mod
    FLASK_VERSION = str(getattr(_flask_mod, "__version__", "unknown"))
except Exception:
    FLASK_VERSION = "unknown"

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

import db  # noqa: E402

TOKENS_FILE = BASE_DIR / "config" / "tokens.json"
MONITOR_DB_PATH = BASE_DIR / "data" / "monitor.db"
RUNS_DIR = BASE_DIR / "experiments" / "runs"
MAIL_FROM = "aiops-lab@aiops.local"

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
    "experiments/p74c_pilot.py",
)

FAULT_SPECS: tuple[dict[str, Any], ...] = (
    {
        "mode": "web_fail",
        "expected_category": "web",
        "expected_owner": "application",
        "target_layer": "web",
        "expected_healthy_layers": (),
        "expected_masked_layers": {"api": "masked_by_web", "db": "masked_by_web"},
    },
    {
        "mode": "web_bad_body",
        "expected_category": "web",
        "expected_owner": "application",
        "target_layer": "web",
        "expected_healthy_layers": (),
        "expected_masked_layers": {"api": "masked_by_web", "db": "masked_by_web"},
    },
    {
        "mode": "api_fail",
        "expected_category": "api",
        "expected_owner": "application",
        "target_layer": "api",
        "expected_healthy_layers": ("web",),
        "expected_masked_layers": {"db": "masked_by_api"},
    },
    {
        "mode": "db_fail",
        "expected_category": "db",
        "expected_owner": "database",
        "target_layer": "db",
        "expected_healthy_layers": ("web", "api"),
        "expected_masked_layers": {},
    },
)

# Two-sided 95% Student's t critical values (alpha = 0.05) for exploratory planning only.
T_CRIT_95_TWO_SIDED: dict[int, float] = {
    1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571,
    6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228,
    11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131,
    16: 2.120, 17: 2.110, 18: 2.101, 19: 2.093, 20: 2.086,
    21: 2.080, 22: 2.074, 23: 2.069, 24: 2.064, 25: 2.060,
    26: 2.056, 27: 2.052, 28: 2.048, 29: 2.045, 30: 2.042,
}

SUBJECT_TICKET_RE = re.compile(r"\(ticket #(\d+)\)")
SUBJECT_EVENT_RE = re.compile(r"\[(OPENED|RECOVERED|REOPENED)\]")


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


def open_ro(db_path: Path, snapshot: bool = False) -> sqlite3.Connection:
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
        if k.startswith("AIOPS_SMTP_") or k.startswith("AIOPS_DEMO_"):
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


def write_fault_bracketed(fault_file: Path, mode: str) -> dict[str, Any]:
    """Atomic fault-mode replacement bracketed with wall-clock and monotonic timestamps.

    No fsync() is performed on the simulated fault file (visibility experiment, not crash durability).
    """
    tmp = fault_file.with_suffix(".mode.tmp")
    tmp.write_text(mode + "\n", encoding="utf-8")
    pre_wall = time.time()
    pre_mono_ns = time.monotonic_ns()
    os.replace(tmp, fault_file)
    post_mono_ns = time.monotonic_ns()
    post_wall = time.time()
    return {
        "action": "atomic_os_replace",
        "pre_wall": round(pre_wall, 6),
        "post_wall": round(post_wall, 6),
        "mid_wall": round((pre_wall + post_wall) / 2.0, 6),
        "pre_mono_ns": pre_mono_ns,
        "post_mono_ns": post_mono_ns,
        "write_span_ms": round((post_mono_ns - pre_mono_ns) / 1e6, 4),
    }


def clear_fault_bracketed(fault_file: Path, context: str) -> dict[str, Any]:
    if not fault_file.exists():
        now_w = time.time()
        now_m = time.monotonic_ns()
        return {
            "action": "already_absent",
            "context": context,
            "pre_wall": round(now_w, 6),
            "post_wall": round(now_w, 6),
            "mid_wall": round(now_w, 6),
            "pre_mono_ns": now_m,
            "post_mono_ns": now_m,
            "write_span_ms": 0.0,
        }
    pre_wall = time.time()
    pre_mono_ns = time.monotonic_ns()
    fault_file.unlink()
    post_mono_ns = time.monotonic_ns()
    post_wall = time.time()
    return {
        "action": "unlink",
        "context": context,
        "pre_wall": round(pre_wall, 6),
        "post_wall": round(post_wall, 6),
        "mid_wall": round((pre_wall + post_wall) / 2.0, 6),
        "pre_mono_ns": pre_mono_ns,
        "post_mono_ns": post_mono_ns,
        "write_span_ms": round((post_mono_ns - pre_mono_ns) / 1e6, 4),
    }


def inspect_table_schema(db_path: Path, table_name: str) -> list[dict[str, Any]]:
    conn = open_ro(db_path)
    try:
        return [dict(r) for r in conn.execute(f"PRAGMA table_info({table_name})").fetchall()]
    finally:
        conn.close()


def extract_skip_reason(row_dict: dict[str, Any]) -> tuple[str | None, str]:
    if "skip_reason" in row_dict:
        val = row_dict["skip_reason"]
        return (None if val is None else str(val)), "skip_reason"
    if "reason" in row_dict:
        val = row_dict["reason"]
        return (None if val is None else str(val)), "reason"
    val = row_dict.get("error")
    return (None if val is None else str(val)), "error_fallback"


def inspect_evaluator_state_residual(state_obj: Any, path: str = "", in_non_ok_state: bool = False) -> tuple[list[str], list[str]]:
    """Return (blocking_issues, informational_items) from parsed evaluator state_json."""
    blocking: list[str] = []
    info: list[str] = []
    if isinstance(state_obj, dict):
        local_state = state_obj.get("state")
        local_non_ok = in_non_ok_state or (
            isinstance(local_state, str) and local_state.lower() != "ok"
        )
        for k, v in state_obj.items():
            kl = str(k).lower()
            sub = f"{path}.{k}" if path else str(k)
            if kl == "state" and isinstance(v, str) and v.lower() in ("fault", "open", "degraded", "bad"):
                blocking.append(f"{sub}={v!r}")
            elif any(tok in kl for tok in ("strike", "bad_obs", "bad_ts", "bad_count", "elevated")):
                if isinstance(v, (list, dict, set)) and len(v) > 0:
                    blocking.append(f"{sub}:len={len(v)}")
                elif isinstance(v, bool) and v:
                    blocking.append(f"{sub}=True")
                elif isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0:
                    blocking.append(f"{sub}={v}")
            elif any(tok in kl for tok in ("good_obs", "good_ts", "recovery_obs", "recovery_ts", "recovery_count")):
                non_empty = (
                    (isinstance(v, (list, dict, set)) and len(v) > 0)
                    or (isinstance(v, bool) and v)
                    or (isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0)
                )
                if non_empty:
                    desc = f"{sub}:len={len(v)}" if isinstance(v, (list, dict, set)) else f"{sub}={v}"
                    if local_non_ok:
                        blocking.append(desc)
                    else:
                        info.append(desc)
            else:
                b, i = inspect_evaluator_state_residual(v, sub, local_non_ok)
                blocking.extend(b)
                info.extend(i)
    elif isinstance(state_obj, list):
        for idx, item in enumerate(state_obj):
            b, i = inspect_evaluator_state_residual(item, f"{path}[{idx}]", in_non_ok_state)
            blocking.extend(b)
            info.extend(i)
    return blocking, info


def evaluate_baseline_snapshot(
    db_path: Path,
    require_cycle_gt: int | None,
    max_sample_age_s: float,
) -> dict[str, Any]:
    """Read-only baseline check covering unresolved tickets, fresh healthy layers, cursor, and residual state."""
    now = time.time()
    conn = open_ro(db_path)
    try:
        active_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT id, device_id, category, status FROM tickets WHERE status IN ('OPEN', 'RECOVERED') ORDER BY id"
            ).fetchall()
        ]
        if require_cycle_gt is not None:
            cyc = conn.execute(
                "SELECT * FROM probe_cycles WHERE id > ? ORDER BY id DESC LIMIT 1",
                (require_cycle_gt,),
            ).fetchone()
        else:
            cyc = conn.execute("SELECT * FROM probe_cycles ORDER BY id DESC LIMIT 1").fetchone()

        cyc_dict = dict(cyc) if cyc is not None else None
        by_layer: dict[str, dict[str, Any]] = {}
        age_s: float | None = None
        is_delayed = None
        if cyc_dict is not None:
            cid = int(cyc_dict["id"])
            rows = conn.execute(
                "SELECT * FROM probe_results WHERE cycle_id = ? ORDER BY layer",
                (cid,),
            ).fetchall()
            for r in rows:
                rd = dict(r)
                by_layer[str(rd["layer"])] = rd
            send_delay = max(0.0, float(cyc_dict.get("send_delay_s") or 0.0))
            recv_at = float(cyc_dict.get("received_at") or now)
            age_s = round(send_delay + max(0.0, now - recv_at), 4)
            is_delayed = int(cyc_dict.get("is_delayed") or 0)

        es_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT stream_key, last_evaluated_id, state_json, updated_at FROM evaluator_state ORDER BY stream_key"
            ).fetchall()
        ]
    finally:
        conn.close()

    probe_es = [r for r in es_rows if "probe" in str(r["stream_key"]).lower() and "laptop-01" in str(r["stream_key"]).lower()]
    if not probe_es:
        probe_es = [r for r in es_rows if "probe" in str(r["stream_key"]).lower()]

    layers_status = {k: str(v.get("status")) for k, v in by_layer.items()}
    healthy_layers = (
        layers_status.get("web") == "ok"
        and layers_status.get("api") == "ok"
        and layers_status.get("db") == "ok"
    )
    fresh_ok = (
        cyc_dict is not None
        and (is_delayed == 0)
        and (age_s is not None and age_s <= max_sample_age_s)
    )
    cursor_val = max((int(r["last_evaluated_id"]) for r in probe_es), default=-1)
    cursor_ok = (cyc_dict is not None) and (cursor_val >= int(cyc_dict["id"]))

    blocking_residual: list[str] = []
    info_residual: list[str] = []
    parsed_states: dict[str, Any] = {}
    for r in probe_es:
        sk = str(r["stream_key"])
        try:
            st = json.loads(str(r["state_json"] or "{}"))
        except json.JSONDecodeError as exc:
            blocking_residual.append(f"{sk}:invalid_state_json({exc})")
            continue
        parsed_states[sk] = st
        b, i = inspect_evaluator_state_residual(st, sk)
        blocking_residual.extend(b)
        info_residual.extend(i)

    ready = (
        len(active_rows) == 0
        and cyc_dict is not None
        and healthy_layers
        and fresh_ok
        and cursor_ok
        and len(blocking_residual) == 0
    )
    reasons: list[str] = []
    if active_rows:
        reasons.append(f"unresolved_tickets={active_rows}")
    if cyc_dict is None:
        reasons.append("no_matching_probe_cycle")
    else:
        if not healthy_layers:
            reasons.append(f"unhealthy_layers={layers_status}")
        if not fresh_ok:
            reasons.append(f"not_fresh(age_s={age_s},is_delayed={is_delayed})")
        if not cursor_ok:
            reasons.append(f"cursor_behind(cursor={cursor_val},cycle_id={cyc_dict['id']})")
    if blocking_residual:
        reasons.append(f"residual_state={blocking_residual}")

    return {
        "ready": ready,
        "reasons": reasons,
        "checked_at_wall": round(now, 6),
        "unresolved_tickets_count": len(active_rows),
        "unresolved_tickets": active_rows,
        "cycle_id": int(cyc_dict["id"]) if cyc_dict is not None else None,
        "cycle_uid": cyc_dict.get("cycle_id") if cyc_dict is not None else None,
        "est_age_s": age_s,
        "is_delayed": is_delayed,
        "layer_statuses": layers_status,
        "probe_stream_keys": [str(r["stream_key"]) for r in probe_es],
        "probe_cursor_id": cursor_val,
        "blocking_residual_issues": blocking_residual,
        "informational_recovery_state": info_residual,
        "probe_state_snapshot": parsed_states,
    }


def wait_baseline_ready(
    db_path: Path,
    after_cycle_id: int,
    max_sample_age_s: float,
    timeout_s: float,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    last_snap: dict[str, Any] = {}
    while time.monotonic() < deadline:
        last_snap = evaluate_baseline_snapshot(db_path, require_cycle_gt=after_cycle_id, max_sample_age_s=max_sample_age_s)
        if last_snap["ready"]:
            return last_snap
        time.sleep(0.2)
    raise RuntimeError(f"baseline did not become ready after cycle {after_cycle_id}: {last_snap.get('reasons')}")


def recheck_baseline_immediately(
    db_path: Path,
    max_sample_age_s: float,
    cursor_grace_s: float,
) -> dict[str, Any]:
    """Recheck latest baseline immediately after randomized delay.

    Allows a brief wait solely for the evaluator cursor to catch up to an already-healthy cycle.
    Fails immediately if unresolved tickets, unhealthy layers, stale samples, or residual faults appear.
    """
    deadline = time.monotonic() + cursor_grace_s
    while True:
        snap = evaluate_baseline_snapshot(db_path, require_cycle_gt=None, max_sample_age_s=max_sample_age_s)
        if snap["ready"]:
            return snap
        only_cursor_lag = (
            snap["unresolved_tickets_count"] == 0
            and snap["cycle_id"] is not None
            and all(
                snap["layer_statuses"].get(l) == "ok" for l in ("web", "api", "db")
            )
            and snap["is_delayed"] == 0
            and (snap["est_age_s"] is not None and snap["est_age_s"] <= max_sample_age_s)
            and len(snap["blocking_residual_issues"]) == 0
            and snap["probe_cursor_id"] < snap["cycle_id"]
        )
        if only_cursor_lag and time.monotonic() < deadline:
            time.sleep(0.1)
            continue
        return snap


def verify_downstream_masking(
    db_path: Path,
    spec: dict[str, Any],
    after_cycle_id: int,
    up_to_wall: float,
    open_obs_id: int | None,
) -> dict[str, Any]:
    """Directly query probe_results across failing cycles in the fault window."""
    conn = open_ro(db_path)
    try:
        cycles = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM probe_cycles WHERE id > ? AND (collected_at <= ? OR (? IS NOT NULL AND id <= ?)) ORDER BY id",
                (after_cycle_id, up_to_wall, open_obs_id, open_obs_id),
            ).fetchall()
        ]
        fault_cycles: list[dict[str, Any]] = []
        non_failing_cycles: list[dict[str, Any]] = []
        violations: list[str] = []
        reason_sources: set[str] = set()
        target = str(spec["target_layer"])
        exp_healthy: tuple[str, ...] = tuple(spec["expected_healthy_layers"])
        exp_masked: dict[str, str] = dict(spec["expected_masked_layers"])

        for cyc in cycles:
            cid = int(cyc["id"])
            raw_layers = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM probe_results WHERE cycle_id = ? ORDER BY layer",
                    (cid,),
                ).fetchall()
            ]
            by_layer: dict[str, dict[str, Any]] = {}
            for lr in raw_layers:
                sr, src_col = extract_skip_reason(lr)
                reason_sources.add(src_col)
                by_layer[str(lr["layer"])] = {
                    "status": str(lr.get("status")),
                    "skip_reason": sr,
                    "skip_reason_source": src_col,
                    "raw": lr,
                }

            rec = {
                "cycle_db_id": cid,
                "cycle_uid": cyc.get("cycle_id"),
                "collected_at": cyc.get("collected_at"),
                "received_at": cyc.get("received_at"),
                "send_delay_s": cyc.get("send_delay_s"),
                "is_delayed": cyc.get("is_delayed"),
                "layers": {
                    lname: {
                        "status": lobj["status"],
                        "skip_reason": lobj["skip_reason"],
                        "skip_reason_source": lobj["skip_reason_source"],
                        "http_status": lobj["raw"].get("http_status"),
                        "error": lobj["raw"].get("error"),
                        "latency_ms": lobj["raw"].get("latency_ms"),
                    }
                    for lname, lobj in by_layer.items()
                },
            }

            t_entry = by_layer.get(target)
            if t_entry is None or t_entry["status"] == "ok":
                non_failing_cycles.append(rec)
                continue

            fault_cycles.append(rec)
            cycle_errs: list[str] = []
            for hl in exp_healthy:
                h_entry = by_layer.get(hl)
                if h_entry is None:
                    cycle_errs.append(f"cycle={cid} layer={hl} missing (expected ok)")
                elif h_entry["status"] != "ok":
                    cycle_errs.append(
                        f"cycle={cid} layer={hl} status={h_entry['status']!r} skip_reason={h_entry['skip_reason']!r} (expected ok)"
                    )
            for ml, exp_reason in exp_masked.items():
                m_entry = by_layer.get(ml)
                if m_entry is None:
                    cycle_errs.append(f"cycle={cid} layer={ml} missing (expected {exp_reason})")
                else:
                    if m_entry["status"] == "ok":
                        cycle_errs.append(
                            f"cycle={cid} layer={ml} status='ok' (expected masked with {exp_reason})"
                        )
                    if m_entry["skip_reason"] != exp_reason:
                        cycle_errs.append(
                            f"cycle={cid} layer={ml} skip_reason={m_entry['skip_reason']!r} (expected {exp_reason!r}, source={m_entry['skip_reason_source']})"
                        )
            violations.extend(cycle_errs)
    finally:
        conn.close()

    if not fault_cycles:
        violations.append(f"no failing cycles observed for target layer {target!r} after cycle {after_cycle_id}")
    if open_obs_id is not None and not any(fc["cycle_db_id"] == open_obs_id for fc in fault_cycles):
        violations.append(f"open_obs_id={open_obs_id} not found among verified fault cycles")

    return {
        "passed": len(violations) == 0,
        "target_layer": target,
        "expected_healthy_layers": list(exp_healthy),
        "expected_masked_layers": exp_masked,
        "skip_reason_sources": sorted(reason_sources),
        "fault_cycles_checked": len(fault_cycles),
        "non_failing_cycles_in_window": len(non_failing_cycles),
        "violations": violations,
        "fault_cycles": fault_cycles,
        "non_failing_cycles": non_failing_cycles,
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


def verify_ticket_notifications(
    inbox_file: Path,
    ticket_id: int | None,
    expected_recipient: str,
    outbox_rows: list[dict[str, Any]],
    expect_opened: bool = True,
    expect_recovered: bool = True,
) -> dict[str, Any]:
    exp_rcpt = expected_recipient.strip().lower()
    all_msgs = parse_smtp_inbox(inbox_file)
    by_event_ob: dict[str, dict[str, Any]] = {}
    for ob in outbox_rows:
        et = str(ob["event_type"])
        if et not in by_event_ob:
            by_event_ob[et] = ob

    result: dict[str, Any] = {}
    total_ok = True
    for ev_type, expected_count in (("OPENED", 1 if expect_opened else 0), ("RECOVERED", 1 if expect_recovered else 0)):
        matched = [
            m for m in all_msgs
            if ticket_id is not None and m["parsed_ticket_id"] == ticket_id and m["parsed_event_type"] == ev_type
        ]
        observed = len(matched)
        missing_messages = max(0, expected_count - observed)
        duplicate_messages = max(0, observed - expected_count)
        ob = by_event_ob.get(ev_type)
        ob_subj = str(ob["subject"]).strip() if ob is not None else None

        details: list[dict[str, Any]] = []
        correctly_captured = 0
        for m in matched:
            subj_ok = (m["subject"] == ob_subj) if ob_subj is not None else (
                f"[{ev_type}]" in m["subject"] and f"(ticket #{ticket_id})" in m["subject"]
            )
            rcpt_ok = (exp_rcpt in m["to_addrs"]) and (m["rcpt_to_envelope"] == [exp_rcpt])
            from_ok = (m["from_addr"] == MAIL_FROM.lower())
            if subj_ok and rcpt_ok and from_ok:
                correctly_captured += 1
            details.append({
                "inbox_line": m["inbox_line"],
                "subject": m["subject"],
                "expected_subject": ob_subj,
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
            "outbox_delivery_status": ob["delivery_status"] if ob is not None else None,
            "outbox_attempt_count": int(ob["attempt_count"]) if ob is not None else None,
            "subject_verified": all(d["subject_verified"] for d in details) if details else False,
            "recipient_verified": all(d["recipient_verified"] for d in details) if details else False,
            "passed": ev_passed,
            "messages": details,
        }

    result["all_passed"] = total_ok
    return result


def quantile_linear(sorted_vals: list[float], p: float) -> float:
    n = len(sorted_vals)
    if n == 1:
        return sorted_vals[0]
    pos = (n - 1) * p
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return sorted_vals[lo]
    frac = pos - lo
    return sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo])


def stats_block(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"n": 0, "values": []}
    s = sorted(values)
    n = len(s)
    mean_v = statistics.fmean(s)
    med_v = statistics.median(s)
    sd_v = statistics.stdev(s) if n >= 2 else None
    q25 = quantile_linear(s, 0.25) if n >= 2 else None
    q75 = quantile_linear(s, 0.75) if n >= 2 else None
    iqr_v = (q75 - q25) if (q25 is not None and q75 is not None) else None
    p95_v = quantile_linear(s, 0.95) if n >= 2 else None

    ci95_half_t = None
    t_crit = None
    exp_n_05 = None
    exp_n_025 = None
    if sd_v is not None and sd_v > 0.0:
        df = n - 1
        t_crit = T_CRIT_95_TWO_SIDED.get(df, 1.96)
        ci95_half_t = t_crit * sd_v / math.sqrt(n)
        exp_n_05 = max(2, math.ceil(((t_crit * sd_v) / 0.5) ** 2))
        exp_n_025 = max(2, math.ceil(((t_crit * sd_v) / 0.25) ** 2))

    return {
        "n": n,
        "values": [round(v, 4) for v in values],
        "min": round(s[0], 4),
        "median": round(med_v, 4),
        "mean": round(mean_v, 4),
        "sd": round(sd_v, 4) if sd_v is not None else None,
        "max": round(s[-1], 4),
        "iqr_exploratory": round(iqr_v, 4) if iqr_v is not None else None,
        "p95_exploratory": round(p95_v, 4) if p95_v is not None else None,
        "p95_qualification": (
            "exploratory_unreliable_for_small_n" if n < 20 else "empirical_linear_interpolation"
        ),
        "exploratory_t_crit_95": t_crit,
        "exploratory_ci95_halfwidth_t": round(ci95_half_t, 4) if ci95_half_t is not None else None,
        "exploratory_est_n_halfwidth_0.5s": exp_n_05,
        "exploratory_est_n_halfwidth_0.25s": exp_n_025,
        "sample_size_warning": "exploratory_only_do_not_autosize_from_pilot",
    }


def backup_sqlite_snapshot(src_db: Path, dst_db: Path) -> dict[str, Any]:
    """Create a consistent SQLite snapshot after all writer processes have exited."""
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
    chk_conn = open_ro(dst_db)
    try:
        chk = str(chk_conn.execute("PRAGMA integrity_check").fetchone()[0])
    finally:
        chk_conn.close()
    return {
        "snapshot_file": dst_db.name,
        "bytes": dst_db.stat().st_size,
        "sha256": sha256_file(dst_db),
        "integrity_check": chk,
    }


def export_frozen_trace(
    snapshot_db: Path,
    trace_path: Path,
    ground_truth_records: list[dict[str, Any]],
    run_meta: dict[str, Any],
) -> tuple[str, dict[str, int]]:
    """Export all tables inside a single read snapshot from the stopped pilot.db."""
    conn = open_ro(snapshot_db, snapshot=True)
    try:
        conn.execute("BEGIN")
        try:
            payload: dict[str, Any] = {
                "run_metadata": run_meta,
                "ground_truth": ground_truth_records,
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


def build_summary(
    run_id: str,
    run_meta: dict[str, Any],
    trial_records: list[dict[str, Any]],
    run_aborted: bool,
    abort_reason: str | None,
    inbox_total_msgs: int,
    unassociated_msgs: int,
) -> dict[str, Any]:
    def aggregate(sub: list[dict[str, Any]]) -> dict[str, Any]:
        total = len(sub)
        passed = sum(1 for r in sub if r["outcome"] == "PASS")
        failed = total - passed
        timeout_or_missed = sum(1 for r in sub if r.get("failure_stage") in ("wait_open_sent", "wait_recovered_sent"))
        misclassified = sum(1 for r in sub if r.get("failure_stage") == "incorrect_classification")
        stray_trials = sum(1 for r in sub if (r.get("stray_tickets") or 0) > 0)
        masking_failed = sum(
            1 for r in sub if isinstance(r.get("masking_verification"), dict) and not r["masking_verification"].get("passed", False)
        )
        smtp_failed = sum(
            1 for r in sub if isinstance(r.get("notifications"), dict) and not r["notifications"].get("all_passed", False)
        )

        missing_total = 0
        duplicate_total = 0
        captured_total = 0
        mismatch_total = 0
        for r in sub:
            notifs = r.get("notifications")
            if isinstance(notifs, dict):
                for ev in ("OPENED", "RECOVERED"):
                    ev_d = notifs.get(ev)
                    if isinstance(ev_d, dict):
                        missing_total += int(ev_d.get("missing_messages", 0))
                        duplicate_total += int(ev_d.get("duplicate_messages", 0))
                        captured_total += int(ev_d.get("correctly_captured", 0))
                        mismatch_total += int(ev_d.get("header_mismatch_messages", 0))

        def vals(key: str) -> list[float]:
            return [float(r[key]) for r in sub if r.get(key) is not None]

        return {
            "total_attempted": total,
            "passed_trials": passed,
            "failed_trials": failed,
            "pass_rate_all_attempted": round(passed / total, 4) if total > 0 else None,
            "timeout_or_missed_trials": timeout_or_missed,
            "incorrect_classification_trials": misclassified,
            "unexpected_ticket_trials": stray_trials,
            "masking_failure_trials": masking_failed,
            "smtp_failure_trials": smtp_failed,
            "notifications_correctly_captured": captured_total,
            "notifications_missing": missing_total,
            "notifications_duplicate": duplicate_total,
            "notifications_header_mismatch": mismatch_total,
            "metrics": {
                "fault_to_detection_s": stats_block(vals("fault_to_detection_s")),
                "harness_detect_upper_s": stats_block(vals("harness_detect_upper_s")),
                "trigger_open_proc_from_collected_s": stats_block(vals("trigger_open_proc_from_collected_s")),
                "trigger_open_proc_from_received_s": stats_block(vals("trigger_open_proc_from_received_s")),
                "fault_to_recovery_s": stats_block(vals("fault_to_recovery_s")),
                "harness_recovery_upper_s": stats_block(vals("harness_recovery_upper_s")),
                "trigger_rec_proc_from_collected_s": stats_block(vals("trigger_rec_proc_from_collected_s")),
                "trigger_rec_proc_from_received_s": stats_block(vals("trigger_rec_proc_from_received_s")),
                "open_alert_delivery_s": stats_block(vals("open_alert_delivery_s")),
                "rec_alert_delivery_s": stats_block(vals("rec_alert_delivery_s")),
                "fault_to_open_alert_s": stats_block(vals("fault_to_open_alert_s")),
                "clear_to_rec_alert_s": stats_block(vals("clear_to_rec_alert_s")),
            },
        }

    by_mode = {
        spec["mode"]: aggregate([r for r in trial_records if r["fault_mode"] == spec["mode"]])
        for spec in FAULT_SPECS
    }

    return {
        "run_id": run_id,
        "run_status": "ABORTED" if run_aborted else ("PASS" if all(r["outcome"] == "PASS" for r in trial_records) and trial_records else "FAIL"),
        "run_aborted": run_aborted,
        "abort_reason": abort_reason,
        "study_design": {
            "mode": "sequential_pilot_shared_db",
            "independence_note": (
                "Sequential pilot trials share running processes and pilot.db. "
                "Although baseline health, evaluator cursor advancement, and residual strike state "
                "are verified before each trial, these are NOT fully independent cold-start statistical trials. "
                "Main-study experiments should use fresh process/DB state or a verified reset protocol per trial."
            ),
            "statistical_significance_claimed": False,
        },
        "denominator_note": (
            "All pass rates and failure counts use total_attempted (including timeouts, missed incidents, "
            "misclassifications, masking failures, unexpected tickets, and SMTP mismatches) in the denominator."
        ),
        "sample_size_note": (
            "Small-sample Student's t CI half-widths and est_n values are exploratory calculations only "
            "and are highly uncertain at pilot sample sizes (especially n=3). Periodic probing induces "
            "bounded, non-Gaussian phase-offset latencies; prioritize individual values, min/median/mean/SD/max, "
            "and do not treat pilot p95 as a reliable tail-latency estimate."
        ),
        "masking_ablation_limitation": (
            "The captured masked probe dataset cannot independently support a masked-versus-unmasked ablation "
            "because skipped downstream responses were never observed. Future ablation requires either "
            "(a) independent unmasked capture across all layers replayed under baseline and masked algorithms, "
            "or (b) matched live experiments under equivalent controlled faults."
        ),
        "smtp_inbox_audit": {
            "total_messages_in_inbox": inbox_total_msgs,
            "unassociated_messages": unassociated_msgs,
        },
        "overall": aggregate(trial_records),
        "by_mode": by_mode,
        "run_metadata": run_meta,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Phase 7.4c revised pilot harness")
    ap.add_argument("--trials", type=int, default=1, help="Trials per fault mode (1=4-trial smoke test, 3=12-trial pilot)")
    ap.add_argument("--seed", type=int, default=None, help="Seed for reproducible RNG (generated if omitted)")
    ap.add_argument("--probe-interval", type=float, default=2.0)
    ap.add_argument("--poll-interval", type=float, default=0.5)
    ap.add_argument("--max-sample-age", type=float, default=15.0)
    args = ap.parse_args()
    if args.trials < 1:
        raise SystemExit("--trials must be >= 1")
    if args.probe_interval <= 0 or args.poll_interval <= 0:
        raise SystemExit("--probe-interval and --poll-interval must be > 0")

    seed = int(args.seed) if args.seed is not None else int(secrets.randbits(32))
    rng = random.Random(seed)
    run_kind = "smoke" if args.trials == 1 else "pilot"
    utc_stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = f"p74c_{run_kind}_{utc_stamp}_t{args.trials}_s{seed}_{uuid.uuid4().hex[:8]}"

    run_dir = RUNS_DIR / run_id
    logs_dir = run_dir / "logs"
    run_dir.mkdir(parents=True, exist_ok=False)
    logs_dir.mkdir(parents=True, exist_ok=False)

    trials_jsonl = run_dir / "trials.jsonl"
    gt_jsonl = run_dir / "ground_truth.jsonl"
    summary_path = run_dir / "summary.json"
    trace_path = run_dir / "trace.json"
    manifest_path = run_dir / "manifest.json"
    snapshot_db_path = run_dir / "pilot.db"
    inbox_file = logs_dir / "mock_smtp_inbox.jsonl"

    # Build reproducible block-shuffled scenario schedule
    schedule: list[dict[str, Any]] = []
    mode_counts: dict[str, int] = {s["mode"]: 0 for s in FAULT_SPECS}
    for _round_idx in range(args.trials):
        block = list(FAULT_SPECS)
        rng.shuffle(block)
        for spec in block:
            mode_counts[spec["mode"]] += 1
            schedule.append({
                "trial_seq": len(schedule) + 1,
                "mode_trial": mode_counts[spec["mode"]],
                "spec": spec,
            })

    # Verify data/monitor.db untouched via raw byte hash only (never opened via SQLite)
    monitor_db_exists = MONITOR_DB_PATH.exists()
    monitor_db_sha_before = sha256_file(MONITOR_DB_PATH) if monitor_db_exists else None

    source_hashes = {
        rel: sha256_file(BASE_DIR / rel)
        for rel in CORE_HASH_FILES
        if (BASE_DIR / rel).exists()
    }

    tokens_data = json.loads(TOKENS_FILE.read_text(encoding="utf-8"))
    op_token = next(
        t["token"]
        for t in tokens_data.get("tokens", [])
        if t.get("name") == "operator" and "tickets:close" in (t.get("scopes") or [])
    )

    sanitized_env, stripped_env_keys = build_sanitized_env()
    api_port = free_port()
    demo_port = free_port()
    smtp_port = free_port()

    wait_timeout_s = max(35.0, args.probe_interval * 12.0)
    procs: list[tuple[str, subprocess.Popen[str], object]] = []
    trial_records: list[dict[str, Any]] = []
    ground_truth_records: list[dict[str, Any]] = []
    run_aborted = False
    abort_reason: str | None = None
    snapshot_meta: dict[str, Any] | None = None
    probe_cycles_schema: list[dict[str, Any]] = []
    probe_results_schema: list[dict[str, Any]] = []
    t_run_start_mono = time.monotonic()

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
        "trials_per_mode": args.trials,
        "planned_total_trials": len(schedule),
        "scenario_schedule": [
            {"trial_seq": s["trial_seq"], "mode": s["spec"]["mode"], "mode_trial": s["mode_trial"]}
            for s in schedule
        ],
        "probe_interval_s": args.probe_interval,
        "evaluator_poll_s": args.poll_interval,
        "notifier_poll_s": args.poll_interval,
        "max_sample_age_s": args.max_sample_age,
        "strikes": 3,
        "strike_window_s": 60.0,
        "recoveries": 3,
        "recovery_window_s": 60.0,
        "heartbeat_timeout_s": 30.0,
        "skip_gateway": True,
        "smtp_tls_mode": "none",
        "smtp_mail_from": MAIL_FROM,
        "smtp_recipients_file": "",
        "stripped_env_keys": stripped_env_keys,
        "ports": {"ingest_api": api_port, "demo_target": demo_port, "mock_smtp": smtp_port},
        "source_sha256": source_hashes,
        "monitor_db_untouched_check": {
            "exists": monitor_db_exists,
            "sha256_before": monitor_db_sha_before,
        },
    }

    print(f"[run] id={run_id} dir={run_dir} seed={seed} planned_trials={len(schedule)}", flush=True)

    with tempfile.TemporaryDirectory(prefix=f"aiops_{run_id}_") as tmp:
        run_tmp = Path(tmp)
        live_db = run_tmp / "pilot.db"
        demo_db = run_tmp / "demo_target.db"
        fault_file = run_tmp / "demo_fault.mode"

        def start(name: str, cmd_args: list[str], env_extra: dict[str, str] | None = None) -> subprocess.Popen[str]:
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
            probe_cycles_schema = inspect_table_schema(live_db, "probe_cycles")
            probe_results_schema = inspect_table_schema(live_db, "probe_results")

            p_api = start(
                "ingest_api",
                ["ingest_api.py"],
                {"AIOPS_DB_PATH": str(live_db), "AIOPS_BIND_HOST": "127.0.0.1", "AIOPS_PORT": str(api_port)},
            )
            p_demo = start(
                "demo_target",
                ["demo_target.py"],
                {
                    "AIOPS_DEMO_HOST": "127.0.0.1",
                    "AIOPS_DEMO_PORT": str(demo_port),
                    "AIOPS_DEMO_DB": str(demo_db),
                    "AIOPS_DEMO_FAULT_FILE": str(fault_file),
                },
            )
            p_smtp = start(
                "mock_smtp",
                ["mock_smtp.py", "--host", "127.0.0.1", "--port", str(smtp_port), "--inbox", str(inbox_file)],
            )
            wait_http(f"http://127.0.0.1:{api_port}/healthz", p_api)
            wait_http(f"http://127.0.0.1:{demo_port}/api/health/live", p_demo)
            wait_port(smtp_port, p_smtp)

            start(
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
                    "--heartbeat-timeout", "30",
                    "--poll-interval", str(args.poll_interval),
                ],
            )
            start(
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
                    n_cur = int(c.execute("SELECT COUNT(*) FROM evaluator_state").fetchone()[0])
                finally:
                    c.close()
                if n_cur >= 4:
                    break
                time.sleep(0.15)
            else:
                raise RuntimeError("evaluator did not initialize cursors in time")

            start(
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

            last_cycle_floor = 0
            for item in schedule:
                trial_seq = int(item["trial_seq"])
                mode_trial = int(item["mode_trial"])
                spec = item["spec"]
                mode = str(spec["mode"])
                exp_cat = str(spec["expected_category"])
                exp_owner = str(spec["expected_owner"])
                exp_rcpt = f"{exp_owner}@aiops.local"

                fault_active = False
                stage = "baseline_wait"
                onset_ts: dict[str, Any] | None = None
                cleared_ts: dict[str, Any] | None = None
                baseline_before: dict[str, Any] | None = None
                baseline_after: dict[str, Any] | None = None
                planned_delay_s = round(rng.uniform(0.0, args.probe_interval), 6)
                actual_delay_s: float | None = None
                pre_max_tid = 0
                tid: int | None = None
                harness_open_seen_mono_ns: int | None = None
                harness_rec_seen_mono_ns: int | None = None
                c409: int | None = None
                b409: dict[str, Any] = {}
                c200: int | None = None
                b200: dict[str, Any] = {}
                masking_ev: dict[str, Any] | None = None
                notif_ev: dict[str, Any] | None = None
                outcome = "FAIL"
                failure_stage: str | None = None
                failure_type: str | None = None
                failure_reason: str | None = None
                fatal_for_continuation = False

                trial_rec: dict[str, Any] = {
                    "run_id": run_id,
                    "trial_seq": trial_seq,
                    "mode_trial": mode_trial,
                    "fault_mode": mode,
                    "expected_category": exp_cat,
                    "expected_owner": exp_owner,
                    "expected_recipient": exp_rcpt,
                    "rng_seed": seed,
                    "planned_injection_delay_s": planned_delay_s,
                    "actual_injection_delay_s": None,
                    "outcome": "FAIL",
                    "failure_stage": None,
                    "failure_type": None,
                    "failure_reason": None,
                }

                try:
                    # 1. Fresh healthy baseline + evaluator cursor + zero residual fault state
                    baseline_before = wait_baseline_ready(
                        live_db,
                        after_cycle_id=last_cycle_floor,
                        max_sample_age_s=args.max_sample_age,
                        timeout_s=max(20.0, args.probe_interval * 8.0),
                    )

                    # 2. Seeded randomized delay across one probe interval
                    stage = "randomized_delay"
                    t_d0 = time.monotonic_ns()
                    time.sleep(planned_delay_s)
                    actual_delay_s = round((time.monotonic_ns() - t_d0) / 1e9, 6)

                    # 3. Immediate baseline recheck right before fault injection
                    stage = "baseline_recheck"
                    baseline_after = recheck_baseline_immediately(
                        live_db,
                        max_sample_age_s=args.max_sample_age,
                        cursor_grace_s=max(2.0, args.poll_interval * 4.0),
                    )
                    if not baseline_after["ready"]:
                        fatal_for_continuation = True
                        raise RuntimeError(f"immediate baseline recheck failed: {baseline_after['reasons']}")

                    c_pre = open_ro(live_db)
                    try:
                        pre_max_tid = int(c_pre.execute("SELECT COALESCE(MAX(id), 0) FROM tickets").fetchone()[0])
                    finally:
                        c_pre.close()
                    pre_inject_cycle_id = int(baseline_after["cycle_id"])

                    # 4. Inject fault with bracketed timestamps (no fsync)
                    stage = "fault_inject"
                    fault_active = True
                    onset_ts = write_fault_bracketed(fault_file, mode)

                    # 5. Wait for OPEN ticket + outbox SENT
                    stage = "wait_open_sent"
                    deadline = time.monotonic() + wait_timeout_s
                    while time.monotonic() < deadline:
                        c = open_ro(live_db)
                        try:
                            new_tickets = [
                                dict(r)
                                for r in c.execute(
                                    "SELECT id, category, owner, status FROM tickets WHERE id > ? ORDER BY id",
                                    (pre_max_tid,),
                                ).fetchall()
                            ]
                            if new_tickets:
                                if harness_open_seen_mono_ns is None:
                                    harness_open_seen_mono_ns = time.monotonic_ns()
                                match = next(
                                    (t for t in new_tickets if t["category"] == exp_cat and t["owner"] == exp_owner),
                                    None,
                                )
                                if match is not None and match["status"] == "OPEN":
                                    ob = c.execute(
                                        "SELECT delivery_status, last_error FROM notification_outbox "
                                        "WHERE ticket_id=? AND event_type='OPENED' ORDER BY id DESC LIMIT 1",
                                        (int(match["id"]),),
                                    ).fetchone()
                                    if ob is not None and ob["delivery_status"] == "SENT":
                                        tid = int(match["id"])
                                        break
                                    if ob is not None and ob["delivery_status"] == "FAILED":
                                        tid = int(match["id"])
                                        raise RuntimeError(f"OPENED outbox FAILED: {ob['last_error']}")
                                elif match is None:
                                    tid = int(new_tickets[0]["id"])
                                    stage = "incorrect_classification"
                                    raise AssertionError(
                                        f"expected ({exp_cat}, {exp_owner}) ticket, got {new_tickets}"
                                    )
                        finally:
                            c.close()
                        time.sleep(0.1)
                    if tid is None:
                        raise TimeoutError(f"timed out after {wait_timeout_s:.1f}s waiting for OPEN + SENT")

                    # 6. Guard: premature close while OPEN must return 409
                    stage = "premature_close_guard"
                    c409, b409 = post_close(api_port, tid, op_token)
                    assert c409 == 409 and b409.get("error") == "ticket_not_recovered", (c409, b409)

                    # 7. Clear fault with bracketed timestamps
                    stage = "fault_clear"
                    cleared_ts = clear_fault_bracketed(fault_file, context="normal")
                    fault_active = False

                    # 8. Wait for RECOVERED + outbox SENT
                    stage = "wait_recovered_sent"
                    rec_done = False
                    deadline = time.monotonic() + wait_timeout_s
                    while time.monotonic() < deadline:
                        c = open_ro(live_db)
                        try:
                            t_stat = c.execute("SELECT status FROM tickets WHERE id=?", (tid,)).fetchone()
                            if t_stat is not None and t_stat["status"] == "RECOVERED":
                                if harness_rec_seen_mono_ns is None:
                                    harness_rec_seen_mono_ns = time.monotonic_ns()
                                ob = c.execute(
                                    "SELECT delivery_status, last_error FROM notification_outbox "
                                    "WHERE ticket_id=? AND event_type='RECOVERED' ORDER BY id DESC LIMIT 1",
                                    (tid,),
                                ).fetchone()
                                if ob is not None and ob["delivery_status"] == "SENT":
                                    rec_done = True
                                    break
                                if ob is not None and ob["delivery_status"] == "FAILED":
                                    raise RuntimeError(f"RECOVERED outbox FAILED: {ob['last_error']}")
                        finally:
                            c.close()
                        time.sleep(0.1)
                    if not rec_done:
                        raise TimeoutError(f"timed out after {wait_timeout_s:.1f}s waiting for RECOVERED + SENT")

                    # 9. Authenticated operator close -> 200 CLOSED
                    stage = "final_close"
                    c200, b200 = post_close(api_port, tid, op_token)
                    assert c200 == 200 and b200.get("status") == "CLOSED", (c200, b200)

                    # 10. Validate masking, stray tickets, and SMTP headers
                    stage = "evidence_verification"
                    c_ro = open_ro(live_db)
                    try:
                        evs = c_ro.execute(
                            "SELECT event_type, obs_id FROM ticket_events WHERE ticket_id=? ORDER BY id",
                            (tid,),
                        ).fetchall()
                        open_obs_id = next((int(e["obs_id"]) for e in evs if e["event_type"] == "OPENED" and e["obs_id"] is not None), None)
                        ob_rows = [
                            dict(r)
                            for r in c_ro.execute(
                                "SELECT id, event_type, recipient_role, delivery_status, attempt_count, subject, last_error, created_at, sent_at "
                                "FROM notification_outbox WHERE ticket_id=? ORDER BY id",
                                (tid,),
                            ).fetchall()
                        ]
                        stray_rows = [
                            dict(r)
                            for r in c_ro.execute(
                                "SELECT id, device_id, category, owner, status FROM tickets WHERE id > ? AND id != ? ORDER BY id",
                                (pre_max_tid, tid),
                            ).fetchall()
                        ]
                    finally:
                        c_ro.close()

                    masking_ev = verify_downstream_masking(
                        live_db,
                        spec,
                        after_cycle_id=pre_inject_cycle_id,
                        up_to_wall=float(cleared_ts["pre_wall"]),
                        open_obs_id=open_obs_id,
                    )
                    notif_ev = verify_ticket_notifications(
                        inbox_file,
                        ticket_id=tid,
                        expected_recipient=exp_rcpt,
                        outbox_rows=ob_rows,
                        expect_opened=True,
                        expect_recovered=True,
                    )

                    if stray_rows:
                        stage = "unexpected_tickets"
                        raise AssertionError(f"unexpected stray tickets detected: {stray_rows}")
                    if not masking_ev["passed"]:
                        stage = "masking_verification"
                        raise AssertionError(f"downstream masking check failed: {masking_ev['violations']}")
                    if not notif_ev["all_passed"]:
                        stage = "smtp_verification"
                        raise AssertionError("SMTP header/count verification failed")

                    outcome = "PASS"

                except KeyboardInterrupt as exc:
                    failure_stage = stage
                    failure_type = type(exc).__name__
                    failure_reason = "interrupted_by_user"
                    run_aborted = True
                    abort_reason = "KeyboardInterrupt"
                    fatal_for_continuation = True
                except Exception as exc:
                    failure_stage = stage
                    failure_type = type(exc).__name__
                    failure_reason = str(exc)
                finally:
                    if fault_active:
                        cleared_ts = clear_fault_bracketed(fault_file, context="error_cleanup")
                        fault_active = False

                    # Read-only extraction of whatever evidence exists for this trial (pass or fail)
                    c_ro = open_ro(live_db)
                    try:
                        max_cid_now = int(c_ro.execute("SELECT COALESCE(MAX(id), 0) FROM probe_cycles").fetchone()[0])
                        all_new_tickets = [
                            dict(r)
                            for r in c_ro.execute(
                                "SELECT id, device_id, category, owner, severity, status, strike_count, recovery_count, "
                                "created_at, recovered_at, closed_at FROM tickets WHERE id > ? ORDER BY id",
                                (pre_max_tid,),
                            ).fetchall()
                        ]
                        t_row = next((t for t in all_new_tickets if tid is not None and int(t["id"]) == tid), None)
                        stray_list = [t for t in all_new_tickets if tid is None or int(t["id"]) != tid]

                        open_obs = None
                        rec_obs = None
                        open_obs_id_fin = None
                        rec_obs_id_fin = None
                        ob_rows_fin: list[dict[str, Any]] = []
                        if tid is not None:
                            evs_fin = c_ro.execute(
                                "SELECT event_type, obs_id FROM ticket_events WHERE ticket_id=? ORDER BY id",
                                (tid,),
                            ).fetchall()
                            open_obs_id_fin = next(
                                (int(e["obs_id"]) for e in evs_fin if e["event_type"] == "OPENED" and e["obs_id"] is not None),
                                None,
                            )
                            rec_obs_id_fin = next(
                                (int(e["obs_id"]) for e in evs_fin if e["event_type"] == "RECOVERED" and e["obs_id"] is not None),
                                None,
                            )
                            if open_obs_id_fin is not None:
                                rr = c_ro.execute("SELECT * FROM probe_cycles WHERE id=?", (open_obs_id_fin,)).fetchone()
                                open_obs = dict(rr) if rr is not None else None
                            if rec_obs_id_fin is not None:
                                rr = c_ro.execute("SELECT * FROM probe_cycles WHERE id=?", (rec_obs_id_fin,)).fetchone()
                                rec_obs = dict(rr) if rr is not None else None
                            ob_rows_fin = [
                                dict(r)
                                for r in c_ro.execute(
                                    "SELECT id, event_type, recipient_role, delivery_status, attempt_count, subject, last_error, created_at, sent_at "
                                    "FROM notification_outbox WHERE ticket_id=? ORDER BY id",
                                    (tid,),
                                ).fetchall()
                            ]
                        active_after = int(
                            c_ro.execute("SELECT COUNT(*) FROM tickets WHERE status IN ('OPEN', 'RECOVERED')").fetchone()[0]
                        )
                    finally:
                        c_ro.close()

                    if masking_ev is None and onset_ts is not None and cleared_ts is not None and baseline_after is not None:
                        masking_ev = verify_downstream_masking(
                            live_db,
                            spec,
                            after_cycle_id=int(baseline_after["cycle_id"]),
                            up_to_wall=float(cleared_ts["pre_wall"]),
                            open_obs_id=open_obs_id_fin,
                        )
                    if notif_ev is None and onset_ts is not None:
                        notif_ev = verify_ticket_notifications(
                            inbox_file,
                            ticket_id=tid,
                            expected_recipient=exp_rcpt,
                            outbox_rows=ob_rows_fin,
                            expect_opened=True,
                            expect_recovered=True,
                        )

                    ob_open = next((o for o in ob_rows_fin if o["event_type"] == "OPENED"), None)
                    ob_rec = next((o for o in ob_rows_fin if o["event_type"] == "RECOVERED"), None)

                    def _diff(a: Any, b: Any) -> float | None:
                        return round(float(a) - float(b), 4) if (a is not None and b is not None) else None

                    trial_rec.update({
                        "actual_injection_delay_s": actual_delay_s,
                        "outcome": outcome,
                        "failure_stage": failure_stage,
                        "failure_type": failure_type,
                        "failure_reason": failure_reason,
                        "ticket_id": tid,
                        "observed_category": str(t_row["category"]) if t_row else None,
                        "observed_owner": str(t_row["owner"]) if t_row else None,
                        "observed_severity": str(t_row["severity"]) if t_row else None,
                        "observed_status": str(t_row["status"]) if t_row else None,
                        "strike_count": int(t_row["strike_count"]) if t_row else None,
                        "recovery_count": int(t_row["recovery_count"]) if t_row else None,
                        "stray_tickets": len(stray_list),
                        "stray_ticket_details": stray_list,
                        "premature_close_http": c409,
                        "premature_close_error": b409.get("error") if b409 else None,
                        "final_close_http": c200,
                        "final_close_status": b200.get("status") if b200 else None,
                        "baseline_before_delay": baseline_before,
                        "baseline_recheck_before_inject": baseline_after,
                        "onset_timestamps": onset_ts,
                        "cleared_timestamps": cleared_ts,
                        "open_obs_id": open_obs_id_fin,
                        "open_obs_cycle_uid": open_obs.get("cycle_id") if open_obs else None,
                        "open_obs_send_delay_s": open_obs.get("send_delay_s") if open_obs else None,
                        "open_obs_collected_at": open_obs.get("collected_at") if open_obs else None,
                        "open_obs_received_at": open_obs.get("received_at") if open_obs else None,
                        "rec_obs_id": rec_obs_id_fin,
                        "rec_obs_cycle_uid": rec_obs.get("cycle_id") if rec_obs else None,
                        "rec_obs_send_delay_s": rec_obs.get("send_delay_s") if rec_obs else None,
                        "rec_obs_collected_at": rec_obs.get("collected_at") if rec_obs else None,
                        "rec_obs_received_at": rec_obs.get("received_at") if rec_obs else None,
                        "fault_to_detection_s": _diff(t_row["created_at"], onset_ts["mid_wall"]) if (t_row and onset_ts) else None,
                        "fault_to_detection_from_pre_s": _diff(t_row["created_at"], onset_ts["pre_wall"]) if (t_row and onset_ts) else None,
                        "fault_to_detection_from_post_s": _diff(t_row["created_at"], onset_ts["post_wall"]) if (t_row and onset_ts) else None,
                        "harness_detect_upper_s": (
                            round((harness_open_seen_mono_ns - onset_ts["pre_mono_ns"]) / 1e9, 4)
                            if (harness_open_seen_mono_ns is not None and onset_ts is not None) else None
                        ),
                        "harness_detect_from_post_upper_s": (
                            round((harness_open_seen_mono_ns - onset_ts["post_mono_ns"]) / 1e9, 4)
                            if (harness_open_seen_mono_ns is not None and onset_ts is not None) else None
                        ),
                        "trigger_open_proc_from_collected_s": _diff(t_row["created_at"], open_obs["collected_at"]) if (t_row and open_obs) else None,
                        "trigger_open_proc_from_received_s": _diff(t_row["created_at"], open_obs["received_at"]) if (t_row and open_obs) else None,
                        "fault_to_recovery_s": _diff(t_row["recovered_at"], cleared_ts["mid_wall"]) if (t_row and cleared_ts and t_row["recovered_at"] is not None) else None,
                        "fault_to_recovery_from_pre_s": _diff(t_row["recovered_at"], cleared_ts["pre_wall"]) if (t_row and cleared_ts and t_row["recovered_at"] is not None) else None,
                        "fault_to_recovery_from_post_s": _diff(t_row["recovered_at"], cleared_ts["post_wall"]) if (t_row and cleared_ts and t_row["recovered_at"] is not None) else None,
                        "harness_recovery_upper_s": (
                            round((harness_rec_seen_mono_ns - cleared_ts["pre_mono_ns"]) / 1e9, 4)
                            if (harness_rec_seen_mono_ns is not None and cleared_ts is not None) else None
                        ),
                        "harness_recovery_from_post_upper_s": (
                            round((harness_rec_seen_mono_ns - cleared_ts["post_mono_ns"]) / 1e9, 4)
                            if (harness_rec_seen_mono_ns is not None and cleared_ts is not None) else None
                        ),
                        "trigger_rec_proc_from_collected_s": _diff(t_row["recovered_at"], rec_obs["collected_at"]) if (t_row and rec_obs and t_row["recovered_at"] is not None) else None,
                        "trigger_rec_proc_from_received_s": _diff(t_row["recovered_at"], rec_obs["received_at"]) if (t_row and rec_obs and t_row["recovered_at"] is not None) else None,
                        "open_outbox_id": int(ob_open["id"]) if ob_open else None,
                        "open_outbox_status": ob_open["delivery_status"] if ob_open else None,
                        "open_outbox_attempt_count": int(ob_open["attempt_count"]) if ob_open else None,
                        "open_alert_delivery_s": _diff(ob_open["sent_at"], ob_open["created_at"]) if (ob_open and ob_open["sent_at"] is not None) else None,
                        "rec_outbox_id": int(ob_rec["id"]) if ob_rec else None,
                        "rec_outbox_status": ob_rec["delivery_status"] if ob_rec else None,
                        "rec_outbox_attempt_count": int(ob_rec["attempt_count"]) if ob_rec else None,
                        "rec_alert_delivery_s": _diff(ob_rec["sent_at"], ob_rec["created_at"]) if (ob_rec and ob_rec["sent_at"] is not None) else None,
                        "fault_to_open_alert_s": _diff(ob_open["sent_at"], onset_ts["mid_wall"]) if (ob_open and ob_open["sent_at"] is not None and onset_ts) else None,
                        "fault_to_open_alert_from_pre_s": _diff(ob_open["sent_at"], onset_ts["pre_wall"]) if (ob_open and ob_open["sent_at"] is not None and onset_ts) else None,
                        "fault_to_open_alert_from_post_s": _diff(ob_open["sent_at"], onset_ts["post_wall"]) if (ob_open and ob_open["sent_at"] is not None and onset_ts) else None,
                        "clear_to_rec_alert_s": _diff(ob_rec["sent_at"], cleared_ts["mid_wall"]) if (ob_rec and ob_rec["sent_at"] is not None and cleared_ts) else None,
                        "masking_verification": masking_ev,
                        "notifications": notif_ev,
                    })

                    gt_rec = {
                        "run_id": run_id,
                        "trial_seq": trial_seq,
                        "mode_trial": mode_trial,
                        "fault_mode": mode,
                        "expected_category": exp_cat,
                        "expected_owner": exp_owner,
                        "expected_healthy_layers": list(spec["expected_healthy_layers"]),
                        "expected_masked_layers": spec["expected_masked_layers"],
                        "rng_seed": seed,
                        "planned_injection_delay_s": planned_delay_s,
                        "actual_injection_delay_s": actual_delay_s,
                        "baseline_cycle_id_before_delay": baseline_before["cycle_id"] if baseline_before else None,
                        "baseline_cycle_id_before_inject": baseline_after["cycle_id"] if baseline_after else None,
                        "onset_timestamps": onset_ts,
                        "cleared_timestamps": cleared_ts,
                        "outcome": outcome,
                        "failure_stage": failure_stage,
                    }

                    append_jsonl(gt_jsonl, gt_rec)
                    append_jsonl(trials_jsonl, trial_rec)
                    ground_truth_records.append(gt_rec)
                    trial_records.append(trial_rec)
                    last_cycle_floor = max(last_cycle_floor, max_cid_now)

                    m_ok = masking_ev["passed"] if masking_ev else False
                    n_open = notif_ev["OPENED"] if notif_ev else {}
                    n_rec = notif_ev["RECOVERED"] if notif_ev else {}
                    print(
                        f"[trial {trial_seq:2d}/{len(schedule)}] {outcome:4s} mode={mode:12s} #{mode_trial} "
                        f"delay={actual_delay_s if actual_delay_s is not None else -1:.3f}s tid={tid} "
                        f"detect={trial_rec['fault_to_detection_s']}s proc={trial_rec['trigger_open_proc_from_collected_s']}s "
                        f"rec={trial_rec['fault_to_recovery_s']}s mask={m_ok} "
                        f"smtp_open=({n_open.get('correctly_captured')}/{n_open.get('missing_messages')}/{n_open.get('duplicate_messages')}) "
                        f"smtp_rec=({n_rec.get('correctly_captured')}/{n_rec.get('missing_messages')}/{n_rec.get('duplicate_messages')})"
                        + (f" FAIL={failure_stage}:{failure_reason}" if outcome != "PASS" else ""),
                        flush=True,
                    )

                    if fatal_for_continuation or active_after > 0:
                        if not run_aborted:
                            run_aborted = True
                            abort_reason = (
                                f"stopped after trial {trial_seq}: fatal={fatal_for_continuation}, "
                                f"unresolved_tickets_remaining={active_after}"
                            )
                        break

        except KeyboardInterrupt:
            if not run_aborted:
                run_aborted = True
                abort_reason = "KeyboardInterrupt"
        except Exception as exc:
            if not run_aborted:
                run_aborted = True
                abort_reason = f"{type(exc).__name__}: {exc}"
        finally:
            if fault_file.exists():
                try:
                    fault_file.unlink()
                except Exception:
                    pass

            # Stop ALL writers before taking final SQLite snapshot and exporting trace.json
            stop_all_procs()

            run_meta["total_elapsed_s"] = round(time.monotonic() - t_run_start_mono, 2)
            run_meta["probe_cycles_schema"] = probe_cycles_schema
            run_meta["probe_results_schema"] = probe_results_schema
            run_meta["limitations"] = {
                "masking_ablation": (
                    "Masked probe dataset cannot independently support masked-vs-unmasked comparison "
                    "because skipped downstream responses were never observed. Future ablation requires "
                    "independent unmasked capture + identical-dataset replay, or matched controlled live trials."
                ),
                "sample_age": (
                    "Estimated sample age relies on client-reported send_delay_s and a bounded future-skew guard "
                    "rather than authenticated hardware-synchronized cross-host timestamps."
                ),
                "smtp_delivery": (
                    "Transactional outbox provides at-least-once delivery; crash after SMTP DATA acceptance "
                    "and before SENT commit can resend duplicates upon stale SENDING recovery."
                ),
                "audit_history": "ticket_events is application-level append-only (no immutability triggers or hash chain).",
                "spof": "Single-laptop rehearsal topology is a single point of failure.",
            }

            if live_db.exists():
                try:
                    snapshot_meta = backup_sqlite_snapshot(live_db, snapshot_db_path)
                except Exception as exc:
                    run_aborted = True
                    abort_reason = (abort_reason + "; " if abort_reason else "") + f"snapshot_failed: {exc}"

            trace_sha = None
            trace_counts: dict[str, int] = {}
            if snapshot_db_path.exists():
                try:
                    trace_sha, trace_counts = export_frozen_trace(
                        snapshot_db_path,
                        trace_path,
                        ground_truth_records,
                        run_meta,
                    )
                except Exception as exc:
                    run_aborted = True
                    abort_reason = (abort_reason + "; " if abort_reason else "") + f"trace_export_failed: {exc}"

            all_inbox_msgs = parse_smtp_inbox(inbox_file)
            known_tids = {int(r["ticket_id"]) for r in trial_records if r.get("ticket_id") is not None}
            unassociated_msgs = sum(
                1 for m in all_inbox_msgs
                if m["parsed_ticket_id"] not in known_tids or m["parsed_event_type"] not in ("OPENED", "RECOVERED")
            )

            # Verify data/monitor.db unchanged
            monitor_db_sha_after = sha256_file(MONITOR_DB_PATH) if monitor_db_exists else None
            run_meta["monitor_db_untouched_check"]["sha256_after"] = monitor_db_sha_after
            run_meta["monitor_db_untouched_check"]["unchanged"] = (monitor_db_sha_before == monitor_db_sha_after)

            summary = build_summary(
                run_id=run_id,
                run_meta=run_meta,
                trial_records=trial_records,
                run_aborted=run_aborted,
                abort_reason=abort_reason,
                inbox_total_msgs=len(all_inbox_msgs),
                unassociated_msgs=unassociated_msgs,
            )
            write_json(summary_path, summary)

            artifact_hashes: dict[str, str] = {}
            for p in (trials_jsonl, gt_jsonl, summary_path, trace_path, snapshot_db_path):
                if p.exists():
                    artifact_hashes[p.name] = sha256_file(p)
            log_hashes = {
                lp.name: sha256_file(lp)
                for lp in sorted(logs_dir.iterdir())
                if lp.is_file()
            }

            manifest = {
                "run_id": run_id,
                "run_dir": str(run_dir),
                "run_status": summary["run_status"],
                "run_aborted": run_aborted,
                "abort_reason": abort_reason,
                "snapshot": snapshot_meta,
                "trace": {
                    "file": trace_path.name,
                    "sha256": trace_sha,
                    "row_counts": trace_counts,
                },
                "artifacts_sha256": artifact_hashes,
                "logs_sha256": log_hashes,
                "run_metadata": run_meta,
            }
            write_json(manifest_path, manifest)

    print(f"=== RUN SUMMARY ({run_id}) ===", flush=True)
    ov = summary["overall"]
    print(
        f"status={summary['run_status']} attempted={ov['total_attempted']}/{len(schedule)} "
        f"passed={ov['passed_trials']} failed={ov['failed_trials']} "
        f"pass_rate={ov['pass_rate_all_attempted']} "
        f"smtp_ok={ov['notifications_correctly_captured']} missing={ov['notifications_missing']} "
        f"dup={ov['notifications_duplicate']} mismatch={ov['notifications_header_mismatch']}",
        flush=True,
    )
    print(f"monitor_db_unchanged={run_meta['monitor_db_untouched_check']['unchanged']}", flush=True)
    if abort_reason:
        print(f"abort_reason={abort_reason}", flush=True)
    print(f"artifacts_dir={run_dir}", flush=True)

    return 0 if summary["run_status"] == "PASS" and run_meta["monitor_db_untouched_check"]["unchanged"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
