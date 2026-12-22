"""Milestone 2b: CPU, RAM, disk, and thermal validation harness (isolated DB).

Separates:
  Track A (synth): deterministic HTTP telemetry verifying exact thresholds,
                   deadband hysteresis, recovery, recurrence, classification,
                   shared_thermal isolation, and SMTP delivery.
  Track B (real):  bounded laptop workloads observed by real agent.py
                   (cpu, ram, and dedicated-mount disk; no thermal stress test).

Never modifies core modules, thresholds, schemas, config/tokens.json, or data/monitor.db.
"""
from __future__ import annotations

import argparse
import atexit
import collections
import email.parser
import email.policy
import email.utils
import errno
import math
import re
import select
import stat
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from typing import Any
import urllib.error
import urllib.request
import uuid

import psutil

BASE_DIR = Path(__file__).resolve().parent.parent
RUNS_DIR = BASE_DIR / "experiments" / "runs"
MONITOR_DB_PATH = BASE_DIR / "data" / "monitor.db"
CORE_FILES = (
    "serial_bridge.py",
    "evaluator.py",
    "db.py",
    "agent.py",
    "ingest_api.py",
    "notifier.py",
    "mock_smtp.py",
)

CPU_WORKER_CODE = (
    "import sys, time\n"
    "deadline = time.monotonic() + float(sys.argv[1])\n"
    "x = 1234567\n"
    "i = 0\n"
    "while True:\n"
    "    x = (x * 1103515245 + 12345) & 0x7FFFFFFF\n"
    "    i += 1\n"
    "    if (i & 0x3FFF) == 0 and time.monotonic() >= deadline:\n"
    "        break\n"
)

RAM_ALLOC_CODE = (
    "import select, sys, time\n"
    "max_chunks = int(sys.argv[1])\n"
    "step = int(sys.argv[2])\n"
    "deadline = time.monotonic() + float(sys.argv[3])\n"
    "chunks = []\n"
    "try:\n"
    "    while time.monotonic() < deadline:\n"
    "        rem = max(0.05, deadline - time.monotonic())\n"
    "        r, _, _ = select.select([sys.stdin], [], [], min(0.5, rem))\n"
    "        if not r:\n"
    "            continue\n"
    "        line = sys.stdin.readline()\n"
    "        if not line:\n"
    "            break\n"
    "        cmd = line.strip()\n"
    "        if cmd == 'grow':\n"
    "            if len(chunks) >= max_chunks:\n"
    "                print(f'LIMIT {len(chunks)}', flush=True)\n"
    "                continue\n"
    "            b = bytearray(step)\n"
    "            mv = memoryview(b)\n"
    "            mv[::4096] = b'\\x01' * ((step + 4095) // 4096)\n"
    "            chunks.append(b)\n"
    "            print(f'OK {len(chunks)}', flush=True)\n"
    "        elif cmd == 'quit':\n"
    "            print('BYE', flush=True)\n"
    "            break\n"
    "        else:\n"
    "            print(f'ERR unknown:{cmd}', flush=True)\n"
    "finally:\n"
    "    chunks.clear()\n"
)


def sha256_file(path: Path) -> str | None:
    if not path.exists():
        return None
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port(host: str, port: int, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {host}:{port} did not open within {timeout_s}s")


def wait_http(
    url: str,
    timeout_s: float = 10.0,
    proc: subprocess.Popen[Any] | None = None,
    log_path: Path | None = None,
) -> None:
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            tail = ""
            if log_path is not None and log_path.exists():
                tail = "\n".join(log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-20:])
            raise RuntimeError(f"process exited early (rc={proc.returncode}) while waiting for {url}\n{tail}")
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                if 200 <= resp.status < 300:
                    return
        except Exception as exc:
            last_err = exc
            time.sleep(0.1)
    tail = ""
    if log_path is not None and log_path.exists():
        tail = "\n".join(log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-20:])
    raise RuntimeError(f"HTTP check failed for {url}: {last_err}\n{tail}")


def post_json(url: str, token: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json", "X-Token": token},
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"POST {url} -> HTTP {exc.code}: {body}") from exc


_ACTIVE_WORKLOAD_PROCS: list[subprocess.Popen[Any]] = []
PASS_STATUSES = frozenset({"PASS"})
SKIP_STATUSES = frozenset({"SKIPPED_NO_DEDICATED_MOUNT", "SKIPPED_SAFETY_FLOOR", "SKIPPED_HARD_LIMIT"})


def _load_lab_modules() -> tuple[Any, Any]:
    if str(BASE_DIR) not in sys.path:
        sys.path.insert(0, str(BASE_DIR))
    import evaluator as lab_evaluator
    import notifier as lab_notifier
    return lab_evaluator, lab_notifier


def _register_workload_proc(proc: subprocess.Popen[Any]) -> subprocess.Popen[Any]:
    _ACTIVE_WORKLOAD_PROCS.append(proc)
    return proc


def stop_proc_group(proc: subprocess.Popen[Any] | None, timeout_s: float = 3.0) -> bool:
    """Terminate a process (and its session process group when possible). Returns True if exited."""
    if proc is None:
        return True
    try:
        if proc.poll() is not None:
            return True
        used_pg = False
        if hasattr(os, "killpg"):
            try:
                pgid = os.getpgid(proc.pid)
                if pgid == proc.pid:
                    os.killpg(pgid, signal.SIGTERM)
                    used_pg = True
            except ProcessLookupError:
                return True
            except PermissionError:
                used_pg = False
        if not used_pg:
            proc.terminate()
        try:
            proc.wait(timeout=timeout_s)
            return True
        except subprocess.TimeoutExpired:
            pass
        if used_pg:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                return True
        else:
            proc.kill()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            pass
        return proc.poll() is not None
    except ProcessLookupError:
        return True
    finally:
        if proc in _ACTIVE_WORKLOAD_PROCS and proc.poll() is not None:
            try:
                _ACTIVE_WORKLOAD_PROCS.remove(proc)
            except ValueError:
                pass


def stop_proc(proc: subprocess.Popen[Any] | None) -> None:
    stop_proc_group(proc, timeout_s=5.0)


def _atexit_cleanup_workloads() -> None:
    fn = globals().get("_cleanup_active_resources")
    if callable(fn):
        fn()
    else:
        for p in list(_ACTIVE_WORKLOAD_PROCS):
            stop_proc_group(p, timeout_s=1.0)


atexit.register(_atexit_cleanup_workloads)


def _strip_angle_addr(raw: str) -> str:
    s = raw.strip()
    if s.startswith("<") and s.endswith(">"):
        s = s[1:-1].strip()
    return s.lower()


def _parse_single_header_addr(msg: Any, header_name: str) -> tuple[bool, str]:
    vals = msg.get_all(header_name, [])
    if len(vals) != 1:
        return False, ""
    parsed = email.utils.getaddresses(vals)
    if len(parsed) != 1:
        return False, ""
    addr = parsed[0][1].strip().lower()
    return bool(addr), addr


def _norm_body(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")


def _extract_msg_body(msg: Any) -> str:
    if msg.is_multipart():
        part = msg.get_body(("plain",))
        return _norm_body(part.get_content()) if part is not None else ""
    return _norm_body(msg.get_content())


def _parse_smtp_inbox(inbox_path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    if not inbox_path.exists():
        return [], []
    parsed: list[dict[str, Any]] = []
    errors: list[str] = []
    parser = email.parser.Parser(policy=email.policy.default)
    for idx, line in enumerate(inbox_path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
            if not isinstance(rec, dict) or not isinstance(rec.get("data"), str):
                errors.append(f"line_{idx}:invalid_json_schema")
                continue
            rcpt_raw = rec.get("rcpt_to")
            if not isinstance(rcpt_raw, list) or not all(isinstance(x, str) for x in rcpt_raw):
                errors.append(f"line_{idx}:invalid_rcpt_to")
                continue
            msg = parser.parsestr(rec["data"])
            from_ok, hdr_from = _parse_single_header_addr(msg, "From")
            to_ok, hdr_to = _parse_single_header_addr(msg, "To")
            subjs = msg.get_all("Subject", [])
            if not from_ok or not to_ok or len(subjs) != 1:
                errors.append(f"line_{idx}:invalid_headers(from={from_ok},to={to_ok},subjs={len(subjs)})")
                continue
            parsed.append(
                {
                    "line": idx,
                    "env_from": _strip_angle_addr(str(rec.get("mail_from", ""))),
                    "env_rcpt": [_strip_angle_addr(x) for x in rcpt_raw],
                    "hdr_from": hdr_from,
                    "hdr_to": hdr_to,
                    "subject": str(subjs[0]).strip(),
                    "body": _extract_msg_body(msg),
                }
            )
        except Exception as exc:
            errors.append(f"line_{idx}:parse_err:{type(exc).__name__}:{exc}")
    return parsed, errors


def _expected_role_addr(notifier_mod: Any, role: str) -> str:
    recips = notifier_mod._load_recipients(None)
    return str(recips.get(role) or recips.get("system") or "system@aiops.local").strip().lower()


def _outbox_key(row: dict[str, Any], notifier_mod: Any, expected_mail_from: str) -> tuple[str, tuple[str, ...], str, str, str, str]:
    rcpt = _expected_role_addr(notifier_mod, str(row["recipient_role"]))
    mf = expected_mail_from.strip().lower()
    return (
        mf,
        (rcpt,),
        mf,
        rcpt,
        str(row["subject"]).strip(),
        _norm_body(str(row["body"])),
    )


def _inbox_key(rec: dict[str, Any]) -> tuple[str, tuple[str, ...], str, str, str, str]:
    return (
        rec["env_from"],
        tuple(rec["env_rcpt"]),
        rec["hdr_from"],
        rec["hdr_to"],
        rec["subject"],
        rec["body"],
    )


def _parse_kv_body(body: str) -> dict[str, str]:
    kv: dict[str, str] = {}
    for ln in body.splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            kv[k.strip()] = v.strip()
    return kv


def reconcile_smtp_inbox(
    db_path: Path,
    inbox_path: Path,
    expected_mail_from: str = "aiops-lab@aiops.local",
) -> dict[str, Any]:
    """Exact multiset reconciliation between ALL SENT outbox rows and mock_smtp_inbox.jsonl."""
    _, notifier_mod = _load_lab_modules()
    conn = open_rw_db(db_path)
    try:
        outbox_rows = [
            dict(r)
            for r in conn.execute("SELECT * FROM notification_outbox ORDER BY id").fetchall()
        ]
    finally:
        conn.close()

    parsed, parse_errors = _parse_smtp_inbox(inbox_path)
    non_sent = [
        {"id": int(r["id"]), "status": str(r["delivery_status"]), "last_error": r["last_error"]}
        for r in outbox_rows
        if str(r["delivery_status"]) != "SENT" or r["sent_at"] is None or r["last_error"] is not None
    ]
    expected_counter = collections.Counter(_outbox_key(r, notifier_mod, expected_mail_from) for r in outbox_rows)
    actual_counter = collections.Counter(_inbox_key(p) for p in parsed)
    missing = list((expected_counter - actual_counter).elements())
    extra_or_dup = list((actual_counter - expected_counter).elements())
    ok = (
        not parse_errors
        and not non_sent
        and len(parsed) == len(outbox_rows)
        and expected_counter == actual_counter
    )
    return {
        "ok": ok,
        "outbox_total": len(outbox_rows),
        "inbox_total": len(parsed),
        "parse_errors": parse_errors,
        "non_sent_rows": non_sent,
        "missing_count": len(missing),
        "extra_or_duplicate_count": len(extra_or_dup),
        "missing_subjects": [m[4] for m in missing[:10]],
        "extra_or_duplicate_subjects": [e[4] for e in extra_or_dup[:10]],
    }


def open_rw_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_isolated_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(BASE_DIR))
    import db as lab_db

    lab_db.init_db(str(db_path))


def write_ephemeral_tokens(path: Path) -> dict[str, str]:
    path.parent.mkdir(parents=True, exist_ok=True)
    tok_agent = secrets.token_urlsafe(24)
    tok_bridge = secrets.token_urlsafe(24)
    agent_devices = [
        "laptop-01",
        "synth-cpu",
        "synth-ram",
        "synth-disk",
        "synth-th-cpu",
        "synth-th-surf",
        "synth-th-comb",
    ]
    bridge_devices = ["esp32-01", "esp32-th-surf", "esp32-th-comb"]
    device_profiles = {
        dev_id: "laptop_rehearsal"
        for dev_id in [*agent_devices, *bridge_devices]
    }
    cfg = {
        "device_profiles": device_profiles,
        "sensor_targets": {
            "esp32-01": "laptop-01",
            "esp32-th-surf": "synth-th-surf",
            "esp32-th-comb": "synth-th-comb",
        },
        "tokens": [
            {
                "name": "laptop-agent",
                "token": tok_agent,
                "scopes": ["metrics:write"],
                "devices": agent_devices,
            },
            {
                "name": "esp32-bridge",
                "token": tok_bridge,
                "scopes": ["hardware:write"],
                "devices": bridge_devices,
            },
        ],
    }
    path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    return {"laptop-agent": tok_agent, "esp32-bridge": tok_bridge}


def build_base_env(db_path: Path, tokens_path: Path, smtp_port: int) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("AIOPS_")
    }
    env["AIOPS_DB_PATH"] = str(db_path)
    env["AIOPS_TOKENS_FILE"] = str(tokens_path)
    env["AIOPS_SMTP_HOST"] = "127.0.0.1"
    env["AIOPS_SMTP_PORT"] = str(smtp_port)
    env["AIOPS_SMTP_TLS"] = "none"
    env["PYTHONUNBUFFERED"] = "1"
    return env


def start_stack(
    *,
    tag: str,
    run_dir: Path,
    with_workers: bool,
) -> dict[str, Any]:
    sub = run_dir / tag
    logs = sub / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    db_path = sub / "monitor.db"
    tokens_path = sub / "tokens.json"
    inbox_path = sub / "mock_smtp_inbox.jsonl"

    init_isolated_db(db_path)
    tokens = write_ephemeral_tokens(tokens_path)
    api_port = free_port()
    smtp_port = free_port()
    base_env = build_base_env(db_path, tokens_path, smtp_port)
    base_env["AIOPS_BIND_HOST"] = "127.0.0.1"
    base_env["AIOPS_PORT"] = str(api_port)

    procs: list[subprocess.Popen[Any]] = []
    fhs: list[Any] = []

    def spawn(name: str, cmd: list[str]) -> subprocess.Popen[Any]:
        fh = open(logs / f"{name}.log", "w", encoding="utf-8")
        fhs.append(fh)
        p = subprocess.Popen(cmd, cwd=str(BASE_DIR), env=base_env, stdout=fh, stderr=subprocess.STDOUT)
        procs.append(p)
        return p

    try:
        spawn("mock_smtp", [sys.executable, "-u", "mock_smtp.py", "--host", "127.0.0.1", "--port", str(smtp_port), "--inbox", str(inbox_path)])
        wait_port("127.0.0.1", smtp_port)
        api_proc = spawn("ingest_api", [sys.executable, "-u", "ingest_api.py"])
        wait_http(f"http://127.0.0.1:{api_port}/healthz", proc=api_proc, log_path=logs / "ingest_api.log")
        if with_workers:
            spawn("evaluator", [sys.executable, "-u", "evaluator.py", "--db", str(db_path), "--poll-interval", "1.0"])
            spawn("notifier", [sys.executable, "-u", "notifier.py", "--db", str(db_path), "--smtp-host", "127.0.0.1", "--smtp-port", str(smtp_port), "--poll-interval", "1.0"])
    except Exception:
        for p in reversed(procs):
            stop_proc(p)
        for fh in fhs:
            fh.close()
        raise

    return {
        "dir": sub,
        "db_path": db_path,
        "tokens_path": tokens_path,
        "inbox_path": inbox_path,
        "api_url": f"http://127.0.0.1:{api_port}",
        "api_port": api_port,
        "smtp_port": smtp_port,
        "env": base_env,
        "tokens": tokens,
        "procs": procs,
        "fhs": fhs,
        "logs": logs,
    }


_ACTIVE_DISK_FILLERS: list[dict[str, Any]] = []
_TRACK_A_CLEANUP: dict[str, Any] = {"last": None}
EXPECTED_TRACK_CASES: dict[str, tuple[str, ...]] = {
    "synth": (
        "synth_cpu",
        "synth_ram",
        "synth_disk",
        "synth_thermal_cpu_temp",
        "synth_thermal_surface",
        "synth_thermal_shared_isolation",
    ),
    "cpu": ("real_cpu",),
    "ram": ("real_ram",),
    "disk": ("real_disk",),
    "all": (
        "synth_cpu",
        "synth_ram",
        "synth_disk",
        "synth_thermal_cpu_temp",
        "synth_thermal_surface",
        "synth_thermal_shared_isolation",
        "real_cpu",
        "real_ram",
        "real_disk",
    ),
}


class _InterruptedSignal(BaseException):
    def __init__(self, signum: int) -> None:
        super().__init__(f"signal={signum}")
        self.signum = signum


def _write_json_atomic(path: Path, data: Any) -> None:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    payload = json.dumps(data, indent=2) + "\n"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _write_jsonl_atomic(path: Path, rows: list[dict[str, Any]]) -> None:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _cleanup_active_resources() -> bool:
    ok = True
    for p in list(_ACTIVE_WORKLOAD_PROCS):
        if not stop_proc_group(p, timeout_s=1.5):
            ok = False
    for entry in list(_ACTIVE_DISK_FILLERS):
        if _safe_unlink_owned_filler(entry):
            try:
                _ACTIVE_DISK_FILLERS.remove(entry)
            except ValueError:
                pass
        else:
            ok = False
    return ok


def teardown_stack(stack: dict[str, Any] | None) -> dict[str, Any]:
    if stack is None:
        return {"ok": True, "alive_pids": [], "close_errors": []}
    alive_pids: list[int] = []
    for p in reversed(stack.get("procs", [])):
        exited = stop_proc_group(p, timeout_s=3.0)
        if not exited or p.poll() is None:
            alive_pids.append(int(p.pid))
    close_errors: list[str] = []
    for fh in stack.get("fhs", []):
        try:
            fh.close()
        except Exception as exc:
            close_errors.append(f"{type(exc).__name__}:{exc}")
    return {
        "ok": (not alive_pids) and (not close_errors),
        "alive_pids": alive_pids,
        "close_errors": close_errors,
    }


def run_once(script: str, args: list[str], env: dict[str, str]) -> None:
    r = subprocess.run(
        [sys.executable, "-u", script, *args],
        cwd=str(BASE_DIR),
        env=env,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    if r.returncode != 0:
        raise RuntimeError(f"{script} failed (rc={r.returncode}): {r.stderr or r.stdout}")


def get_tickets(db_path: Path, device_id: str, category: str | None = None) -> list[dict[str, Any]]:
    conn = open_rw_db(db_path)
    try:
        if category is None:
            rows = conn.execute(
                "SELECT * FROM tickets WHERE device_id = ? ORDER BY id",
                (device_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM tickets WHERE device_id = ? AND category = ? ORDER BY id",
                (device_id, category),
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_ticket_state_seq(db_path: Path, ticket_id: int) -> list[str]:
    states = {"OPENED", "RECOVERED", "REOPENED", "CLOSED"}
    conn = open_rw_db(db_path)
    try:
        rows = conn.execute(
            "SELECT event_type FROM ticket_events WHERE ticket_id = ? ORDER BY id",
            (ticket_id,),
        ).fetchall()
        return [str(r["event_type"]) for r in rows if str(r["event_type"]) in states]
    finally:
        conn.close()


def check_outbox_and_smtp(
    db_path: Path,
    inbox_path: Path,
    ticket_id: int,
    expected_events: list[str],
    expected_role: str,
    device_id: str,
    category: str,
    *,
    expected_severity: str | None = None,
    expected_mail_from: str = "aiops-lab@aiops.local",
) -> dict[str, Any]:
    evaluator_mod, notifier_mod = _load_lab_modules()
    meta_owner, meta_sev = evaluator_mod.CATEGORY_META[category]
    sev = expected_severity if expected_severity is not None else meta_sev
    expected_rcpt = _expected_role_addr(notifier_mod, expected_role)
    expected_mf = expected_mail_from.strip().lower()

    conn = open_rw_db(db_path)
    try:
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM notification_outbox WHERE ticket_id = ? ORDER BY id",
                (ticket_id,),
            ).fetchall()
        ]
    finally:
        conn.close()

    parsed, parse_errors = _parse_smtp_inbox(inbox_path)
    ev_list = [str(r["event_type"]) for r in rows]
    statuses = [str(r["delivery_status"]) for r in rows]
    roles = [str(r["recipient_role"]) for r in rows]

    row_errors: list[str] = []
    if expected_role != meta_owner:
        row_errors.append(f"role_mismatch(expected={expected_role},meta={meta_owner})")
    if ev_list != expected_events:
        row_errors.append(f"events_mismatch(got={ev_list},expected={expected_events})")

    for r in rows:
        ev = str(r["event_type"])
        exp_subj = f"[AIOps][{sev.upper()}][{ev}] {device_id} {category} (ticket #{ticket_id})"
        if str(r["subject"]).strip() != exp_subj:
            row_errors.append(f"subject_mismatch(got={r['subject']!r},expected={exp_subj!r})")
        if str(r["delivery_status"]) != "SENT" or int(r["attempt_count"]) < 1 or r["sent_at"] is None or r["last_error"] is not None:
            row_errors.append(f"delivery_state_invalid(id={r['id']},status={r['delivery_status']},err={r['last_error']})")
        if str(r["recipient_role"]) != expected_role:
            row_errors.append(f"role_row_mismatch(id={r['id']},got={r['recipient_role']})")
        kv = _parse_kv_body(_norm_body(str(r["body"])))
        checks = {
            "Ticket ID": str(ticket_id),
            "Event": ev,
            "Device": device_id,
            "Category": category,
            "Severity": sev,
            "Owner": expected_role,
        }
        for k, v in checks.items():
            if kv.get(k) != v:
                row_errors.append(f"body_kv_mismatch(id={r['id']},key={k},got={kv.get(k)!r},expected={v!r})")
        if not kv.get("Evidence"):
            row_errors.append(f"body_missing_evidence(id={r['id']})")

    expected_counter = collections.Counter(_outbox_key(r, notifier_mod, expected_mf) for r in rows)
    ticket_token = f"(ticket #{ticket_id})"
    ticket_msgs = [
        p
        for p in parsed
        if p["subject"].endswith(ticket_token)
        or _parse_kv_body(p["body"]).get("Ticket ID") == str(ticket_id)
    ]
    actual_counter = collections.Counter(_inbox_key(p) for p in ticket_msgs)
    missing = list((expected_counter - actual_counter).elements())
    extra_or_dup = list((actual_counter - expected_counter).elements())

    ok = (
        not parse_errors
        and not row_errors
        and not missing
        and not extra_or_dup
        and expected_counter == actual_counter
        and len(ticket_msgs) == len(rows)
    )
    return {
        "ok": ok,
        "events": ev_list,
        "statuses": statuses,
        "roles": roles,
        "expected_from": expected_mf,
        "expected_rcpt": expected_rcpt,
        "outbox_count": len(rows),
        "matched_inbox": len(rows) - len(missing),
        "ticket_inbox_total": len(ticket_msgs),
        "missing_count": len(missing),
        "extra_or_duplicate_count": len(extra_or_dup),
        "parse_errors": parse_errors,
        "row_errors": row_errors,
        "last_errors": [r["last_error"] for r in rows if r["last_error"]],
    }


DIRECT_TEMP_CHIPS = ("coretemp", "k10temp", "zenpower", "cpu_thermal", "soc_thermal")
RECOGNISED_TEMP_CHIPS = DIRECT_TEMP_CHIPS + ("acpitz",)


def read_cpu_temp_detail(pinned_src: str | None = None) -> tuple[float | None, str | None]:
    """Return finite CPU/SoC temp (0 < C < 130) and canonical sensor ID.

    When pinned_src is provided, reads ONLY that exact sensor ID; never falls back.
    """
    try:
        temps = psutil.sensors_temperatures() or {}
    except Exception:
        return None, None
    if pinned_src is not None:
        for chip in RECOGNISED_TEMP_CHIPS:
            entries = temps.get(chip) or []
            for idx, e in enumerate(entries):
                src_id = f"{chip}:{e.label or 'unlabeled'}[{idx}]"
                if src_id != pinned_src:
                    continue
                try:
                    val = float(e.current)
                except (TypeError, ValueError):
                    return None, None
                if math.isfinite(val) and 0.0 < val < 130.0:
                    return val, src_id
                return None, None
        return None, None

    for group in (DIRECT_TEMP_CHIPS, ("acpitz",)):
        best_temp: float | None = None
        best_src: str | None = None
        for chip in group:
            entries = temps.get(chip) or []
            for idx, e in enumerate(entries):
                try:
                    val = float(e.current)
                except (TypeError, ValueError):
                    continue
                if math.isfinite(val) and 0.0 < val < 130.0:
                    src_id = f"{chip}:{e.label or 'unlabeled'}[{idx}]"
                    if best_temp is None or val > best_temp:
                        best_temp, best_src = val, src_id
        if best_temp is not None:
            return best_temp, best_src
    return None, None


def read_pinned_cpu_temp(pinned_src: str) -> float | None:
    """Read ONLY the pinned sensor ID; returns None if unavailable or invalid."""
    temp_c, src = read_cpu_temp_detail(pinned_src=pinned_src)
    if src != pinned_src or temp_c is None or not math.isfinite(temp_c) or not (0.0 < temp_c < 130.0):
        return None
    return temp_c


def read_cpu_temp_c() -> float | None:
    temp_c, _ = read_cpu_temp_detail()
    return temp_c


def assert_cond(cond: bool, msg: str, checks: list[dict[str, Any]]) -> None:
    checks.append({"check": msg, "ok": bool(cond)})
    if not cond:
        raise AssertionError(msg)


def run_track_a(run_dir: Path) -> list[dict[str, Any]]:
    print("\n=== TRACK A: DETERMINISTIC SYNTHETIC VALIDATION ===", flush=True)
    stack = start_stack(tag="track_a_synth", run_dir=run_dir, with_workers=False)
    results: list[dict[str, Any]] = []
    db_path: Path = stack["db_path"]
    inbox_path: Path = stack["inbox_path"]
    api_url: str = stack["api_url"]
    env = stack["env"]
    tok_agent = stack["tokens"]["laptop-agent"]
    tok_bridge = stack["tokens"]["esp32-bridge"]
    seq_map: dict[str, int] = {}

    def next_seq(key: str) -> int:
        seq_map[key] = seq_map.get(key, 0) + 1
        return seq_map[key]

    def eval_once() -> None:
        run_once("evaluator.py", ["--db", str(db_path), "--once"], env)

    def notify_once() -> None:
        run_once(
            "notifier.py",
            [
                "--db", str(db_path),
                "--smtp-host", "127.0.0.1",
                "--smtp-port", str(stack["smtp_port"]),
                "--once",
            ],
            env,
        )

    def post_metric(device_id: str, *, cpu: float = 20.0, ram: float = 30.0, disk: float = 25.0, temp: float | None = 45.0) -> None:
        post_json(
            f"{api_url}/api/metrics",
            tok_agent,
            {
                "device_id": device_id,
                "device_profile": "laptop_rehearsal",
                "boot_id": f"boot-{device_id}",
                "session_id": f"sess-{device_id}",
                "seq": next_seq(device_id),
                "collected_at": round(time.time(), 3),
                "send_delay_s": 0.0,
                "cpu": cpu,
                "ram": ram,
                "disk": disk,
                "disk_path": "/",
                "temp": temp,
                "rx": 1000,
                "tx": 2000,
                "device_uptime_s": 100.0,
            },
        )
        eval_once()

    def post_hw(hw_id: str, target_id: str, surface: float) -> None:
        post_json(
            f"{api_url}/api/hardware",
            tok_bridge,
            {
                "device_id": hw_id,
                "target_device_id": target_id,
                "device_profile": "laptop_rehearsal",
                "boot_id": f"boot-{hw_id}",
                "session_id": f"sess-{hw_id}",
                "seq": next_seq(hw_id),
                "collected_at": round(time.time(), 3),
                "send_delay_s": 0.0,
                "surface": surface,
                "sensor_ok": True,
                "raw_status": "ok",
                "voltage": None,
                "current": None,
                "device_uptime_s": 100.0,
            },
        )
        eval_once()

    def run_single_metric_case(
        name: str,
        device_id: str,
        field: str,
        category: str,
        owner: str,
        severity: str,
        healthy: float,
        below_open: float,
        deadband: float,
        open_val: float,
        recover_val: float,
        recur_val: float,
    ) -> dict[str, Any]:
        checks: list[dict[str, Any]] = []
        try:
            def send(v: float) -> None:
                kw = {field: v}
                post_metric(device_id, **kw)

            # Confirm isolated DB received POST on first call
            send(healthy)
            send(healthy)
            if name == "cpu":
                conn = open_rw_db(db_path)
                try:
                    cnt = conn.execute("SELECT COUNT(*) FROM telemetry WHERE device_id = ?", (device_id,)).fetchone()[0]
                finally:
                    conn.close()
                assert_cond(cnt == 2, f"isolated_db_received_metrics(cnt={cnt})", checks)

            assert_cond(len(get_tickets(db_path, device_id)) == 0, "no_ticket_at_baseline", checks)

            # Below open threshold / inside deadband never opens a ticket
            for _ in range(3):
                send(below_open)
            assert_cond(len(get_tickets(db_path, device_id)) == 0, f"no_open_below_threshold_{below_open}", checks)

            # 2 strikes + deadband still does not open
            send(open_val)
            send(open_val)
            send(deadband)
            assert_cond(len(get_tickets(db_path, device_id)) == 0, "deadband_adds_no_strike", checks)

            # 3rd strike at exact open boundary opens ticket
            send(open_val)
            tks = get_tickets(db_path, device_id, category)
            assert_cond(len(tks) == 1, "one_ticket_opened_on_3rd_strike", checks)
            tk = tks[0]
            tid = int(tk["id"])
            assert_cond(tk["status"] == "OPEN", "status_open", checks)
            assert_cond(tk["owner"] == owner and tk["severity"] == severity, f"classification_{category}_{owner}_{severity}", checks)

            # 2 recoveries at exact recover boundary, then deadband resets recovery_count to 0
            send(recover_val)
            send(recover_val)
            tk = get_tickets(db_path, device_id, category)[0]
            assert_cond(tk["status"] == "OPEN" and int(tk["recovery_count"]) == 2, "recovery_progress_2_of_3", checks)
            send(deadband)
            tk = get_tickets(db_path, device_id, category)[0]
            assert_cond(tk["status"] == "OPEN" and int(tk["recovery_count"]) == 0, "deadband_resets_recovery_count", checks)

            # 3 consecutive good samples recover
            send(healthy)
            send(healthy)
            send(recover_val)
            tk = get_tickets(db_path, device_id, category)[0]
            assert_cond(tk["status"] == "RECOVERED", "recovered_after_3_good", checks)

            # Single bad sample immediately reopens SAME ticket
            send(recur_val)
            tk = get_tickets(db_path, device_id, category)[0]
            assert_cond(int(tk["id"]) == tid and tk["status"] == "OPEN", "single_bad_reopens_same_ticket", checks)

            # 3 good samples recover again
            send(healthy)
            send(healthy)
            send(healthy)
            tk = get_tickets(db_path, device_id, category)[0]
            assert_cond(int(tk["id"]) == tid and tk["status"] == "RECOVERED", "recovered_after_recurrence", checks)

            # No unexpected extra categories on this device
            all_tks = get_tickets(db_path, device_id)
            assert_cond(len(all_tks) == 1, f"no_extra_tickets(count={len(all_tks)})", checks)

            seq = get_ticket_state_seq(db_path, tid)
            expected_seq = ["OPENED", "RECOVERED", "REOPENED", "RECOVERED"]
            assert_cond(seq == expected_seq, f"state_seq={seq}", checks)

            notify_once()
            smtp = check_outbox_and_smtp(db_path, inbox_path, tid, expected_seq, owner, device_id, category)
            assert_cond(smtp["ok"], f"smtp_delivery_ok({smtp})", checks)

            rec = {"case": f"synth_{name}", "track": "A", "status": "PASS", "ticket_id": tid, "state_seq": seq, "smtp": smtp, "checks_passed": len(checks)}
        except Exception as exc:
            rec = {"case": f"synth_{name}", "track": "A", "status": "FAIL", "error": str(exc), "checks": checks}
        print(f"  [{rec['status']}] {rec['case']}" + (f" ({rec.get('error')})" if rec["status"] != "PASS" else f" checks={rec['checks_passed']}"), flush=True)
        return rec

    try:
        results.append(run_single_metric_case("cpu", "synth-cpu", "cpu", "cpu", "system", "high", 25.0, 84.9, 80.0, 85.0, 75.0, 86.0))
        results.append(run_single_metric_case("ram", "synth-ram", "ram", "ram", "system", "high", 35.0, 84.9, 80.0, 85.0, 75.0, 87.0))
        results.append(run_single_metric_case("disk", "synth-disk", "disk", "disk", "system", "high", 35.0, 89.9, 85.0, 90.0, 80.0, 92.0))
        results.append(run_single_metric_case("thermal_cpu_temp", "synth-th-cpu", "temp", "thermal", "hardware", "high", 48.0, 84.9, 80.0, 85.0, 75.0, 86.0))

        # Surface temp standalone case (DS18B20 contract via synthetic /api/hardware)
        checks: list[dict[str, Any]] = []
        try:
            dev, hw = "synth-th-surf", "esp32-th-surf"
            post_metric(dev, temp=48.0)
            post_hw(hw, dev, 30.0)
            post_hw(hw, dev, 30.0)
            for _ in range(3):
                post_hw(hw, dev, 44.9)
            assert_cond(len(get_tickets(db_path, dev)) == 0, "no_open_below_45c", checks)
            post_hw(hw, dev, 45.0)
            post_hw(hw, dev, 45.0)
            post_hw(hw, dev, 42.5)
            assert_cond(len(get_tickets(db_path, dev)) == 0, "surface_deadband_no_strike", checks)
            post_hw(hw, dev, 45.0)
            tks = get_tickets(db_path, dev, "thermal")
            assert_cond(len(tks) == 1 and tks[0]["owner"] == "hardware" and tks[0]["severity"] == "high", "surface_thermal_open_hardware_high", checks)
            tid = int(tks[0]["id"])
            post_hw(hw, dev, 40.0)
            post_hw(hw, dev, 40.0)
            tk = get_tickets(db_path, dev, "thermal")[0]
            assert_cond(tk["status"] == "OPEN" and int(tk["recovery_count"]) == 2, "surface_recovery_2_of_3", checks)
            post_hw(hw, dev, 42.0)
            tk = get_tickets(db_path, dev, "thermal")[0]
            assert_cond(tk["status"] == "OPEN" and int(tk["recovery_count"]) == 0, "surface_deadband_resets_recovery", checks)
            post_hw(hw, dev, 34.0)
            post_hw(hw, dev, 34.0)
            post_hw(hw, dev, 40.0)
            assert_cond(get_tickets(db_path, dev, "thermal")[0]["status"] == "RECOVERED", "surface_recovered", checks)
            post_hw(hw, dev, 46.0)
            tk = get_tickets(db_path, dev, "thermal")[0]
            assert_cond(int(tk["id"]) == tid and tk["status"] == "OPEN", "surface_reopened_same_ticket", checks)
            post_hw(hw, dev, 32.0)
            post_hw(hw, dev, 32.0)
            post_hw(hw, dev, 32.0)
            assert_cond(get_tickets(db_path, dev, "thermal")[0]["status"] == "RECOVERED", "surface_recovered_after_recurrence", checks)
            seq = get_ticket_state_seq(db_path, tid)
            expected_seq = ["OPENED", "RECOVERED", "REOPENED", "RECOVERED"]
            assert_cond(seq == expected_seq, f"surface_state_seq={seq}", checks)
            notify_once()
            smtp = check_outbox_and_smtp(db_path, inbox_path, tid, expected_seq, "hardware", dev, "thermal")
            assert_cond(smtp["ok"], f"surface_smtp_ok({smtp})", checks)
            rec = {"case": "synth_thermal_surface", "track": "A", "status": "PASS", "ticket_id": tid, "state_seq": seq, "smtp": smtp, "checks_passed": len(checks)}
        except Exception as exc:
            rec = {"case": "synth_thermal_surface", "track": "A", "status": "FAIL", "error": str(exc), "checks": checks}
        print(f"  [{rec['status']}] {rec['case']}" + (f" ({rec.get('error')})" if rec["status"] != "PASS" else f" checks={rec['checks_passed']}"), flush=True)
        results.append(rec)

        # Shared thermal isolation: cool CPU temp must NOT recover ticket while surface stays hot
        checks = []
        try:
            dev, hw = "synth-th-comb", "esp32-th-comb"
            post_metric(dev, temp=48.0)
            post_hw(hw, dev, 30.0)
            opened = False
            for _ in range(4):
                post_metric(dev, temp=86.0)
                post_hw(hw, dev, 46.0)
                tks = get_tickets(db_path, dev, "thermal")
                if tks and tks[0]["status"] == "OPEN":
                    opened = True
                    break
            assert_cond(opened, "shared_thermal_opened", checks)
            tks = get_tickets(db_path, dev, "thermal")
            assert_cond(len(tks) == 1 and tks[0]["owner"] == "hardware", "single_shared_thermal_ticket", checks)
            tid = int(tks[0]["id"])
            for _ in range(4):
                post_metric(dev, temp=52.0)
                post_hw(hw, dev, 46.0)
            assert_cond(get_tickets(db_path, dev, "thermal")[0]["status"] == "OPEN", "stays_open_while_surface_hot", checks)
            for _ in range(4):
                post_metric(dev, temp=52.0)
                post_hw(hw, dev, 34.0)
            assert_cond(get_tickets(db_path, dev, "thermal")[0]["status"] == "RECOVERED", "recovers_once_both_cool", checks)
            notify_once()
            smtp = check_outbox_and_smtp(db_path, inbox_path, tid, ["OPENED", "RECOVERED"], "hardware", dev, "thermal")
            assert_cond(smtp["ok"], f"shared_smtp_ok({smtp})", checks)
            rec = {"case": "synth_thermal_shared_isolation", "track": "A", "status": "PASS", "ticket_id": tid, "state_seq": get_ticket_state_seq(db_path, tid), "smtp": smtp, "checks_passed": len(checks)}
        except Exception as exc:
            rec = {"case": "synth_thermal_shared_isolation", "track": "A", "status": "FAIL", "error": str(exc), "checks": checks}
        print(f"  [{rec['status']}] {rec['case']}" + (f" ({rec.get('error')})" if rec["status"] != "PASS" else f" checks={rec['checks_passed']}"), flush=True)
        results.append(rec)
    finally:
        _TRACK_A_CLEANUP["last"] = teardown_stack(stack)

    return results


def wait_for_healthy_agent(db_path: Path, timeout_s: float = 20.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        conn = open_rw_db(db_path)
        try:
            rows = conn.execute(
                "SELECT cpu, ram, disk, temp FROM telemetry WHERE device_id = 'laptop-01' ORDER BY id DESC LIMIT 3"
            ).fetchall()
        finally:
            conn.close()
        if len(rows) >= 3 and all(
            float(r["cpu"]) < 75.0
            and float(r["ram"]) < 75.0
            and float(r["disk"]) < 80.0
            and (r["temp"] is None or float(r["temp"]) < 75.0)
            for r in rows
        ):
            latest = rows[0]
            return {
                "cpu": float(latest["cpu"]),
                "ram": float(latest["ram"]),
                "disk": float(latest["disk"]),
                "temp": float(latest["temp"]) if latest["temp"] is not None else None,
            }
        time.sleep(0.5)
    raise RuntimeError("agent baseline did not reach 3 healthy samples within timeout")


def wait_ticket_status(db_path: Path, category: str, target_status: str, timeout_s: float, poll_cb=None) -> dict[str, Any] | None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if poll_cb is not None:
            poll_cb()
        tks = get_tickets(db_path, "laptop-01", category)
        if tks and str(tks[0]["status"]) == target_status:
            return tks[0]
        time.sleep(0.4)
    return None


def wait_smtp_sent(db_path: Path, ticket_id: int, expected_count: int, timeout_s: float = 12.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        conn = open_rw_db(db_path)
        try:
            rows = conn.execute(
                "SELECT delivery_status FROM notification_outbox WHERE ticket_id = ?",
                (ticket_id,),
            ).fetchall()
        finally:
            conn.close()
        if len(rows) >= expected_count and all(str(r["delivery_status"]) == "SENT" for r in rows):
            return
        time.sleep(0.3)


def run_real_cpu(run_dir: Path, args: argparse.Namespace) -> dict[str, Any]:
    print("\n=== TRACK B: REAL BOUNDED CPU WORKLOAD ===", flush=True)
    if not math.isfinite(args.temp_abort_c) or args.temp_abort_c <= 30.0 or args.temp_abort_c > 85.0:
        return {
            "case": "real_cpu",
            "track": "B",
            "status": "FAIL",
            "cleanup_ok": True,
            "error": f"invalid --temp-abort-c={args.temp_abort_c} (must be in (30.0, 85.0])",
        }
    burst1_max_s = min(max(5.0, float(args.cpu_burst_max_s)), 45.0)
    burst2_max_s = min(max(5.0, float(args.cpu_recur_max_s)), 35.0)

    stack: dict[str, Any] | None = None
    workers: list[subprocess.Popen[Any]] = []
    agent_proc: subprocess.Popen[Any] | None = None
    pinned_src: str | None = None
    workers_ok = True
    workers_alive_after = 0

    def kill_workers() -> bool:
        nonlocal workers_ok, workers_alive_after
        remaining: list[subprocess.Popen[Any]] = []
        for w in list(workers):
            exited = stop_proc_group(w, timeout_s=2.0)
            if not exited or w.poll() is None:
                remaining.append(w)
        workers[:] = remaining
        workers_alive_after = len(remaining)
        workers_ok = (len(remaining) == 0)
        return workers_ok

    def start_workers(n: int, self_deadline_s: float) -> None:
        if not kill_workers():
            raise RuntimeError("CLEANUP_FAILED: previous CPU workers still alive")
        hard_self = f"{self_deadline_s + 2.0:.2f}"
        for _ in range(n):
            p = subprocess.Popen(
                [sys.executable, "-c", CPU_WORKER_CODE, hard_self],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            workers.append(_register_workload_proc(p))

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM)

    def _on_signal(signum: int, _frame: Any) -> None:
        kill_workers()
        raise RuntimeError(f"ABORTED_INTERRUPTED: signal={signum}")

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    rec: dict[str, Any] = {"case": "real_cpu", "track": "B", "status": "FAIL"}
    try:
        preflight_temp, pinned_src = read_cpu_temp_detail()
        if preflight_temp is None or pinned_src is None:
            raise RuntimeError("THERMAL_GUARD_UNAVAILABLE: preflight CPU temperature reading unavailable")
        if preflight_temp >= args.temp_abort_c:
            raise RuntimeError(
                f"THERMAL_GUARD_ABORT: preflight temp={preflight_temp:.1f}C ({pinned_src}) >= {args.temp_abort_c:.1f}C"
            )

        stack = start_stack(tag="track_b_cpu", run_dir=run_dir, with_workers=True)
        db_path: Path = stack["db_path"]

        agent_fh = open(stack["logs"] / "agent.log", "w", encoding="utf-8")
        stack["fhs"].append(agent_fh)
        agent_env = dict(stack["env"])
        agent_env["AIOPS_INGEST_URL"] = stack["api_url"]
        agent_proc = subprocess.Popen(
            [sys.executable, "-u", "agent.py", "--url", stack["api_url"], "--device-id", "laptop-01", "--token-name", "laptop-agent", "--interval", "2.0"],
            cwd=str(BASE_DIR),
            env=agent_env,
            stdout=agent_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        stack["procs"].append(agent_proc)

        base = wait_for_healthy_agent(db_path)
        live_temp = read_pinned_cpu_temp(pinned_src)
        if live_temp is None:
            raise RuntimeError(f"THERMAL_GUARD_UNAVAILABLE: pinned sensor '{pinned_src}' unavailable at baseline")
        ref_temp = max(live_temp, base["temp"]) if base["temp"] is not None else live_temp
        abort_temp = min(args.temp_abort_c, ref_temp + 30.0)
        if live_temp >= abort_temp:
            raise RuntimeError(f"THERMAL_GUARD_ABORT: baseline temp={live_temp:.1f}C ({pinned_src}) >= {abort_temp:.1f}C")

        n_workers = max(1, min(args.cpu_workers, max(1, (os.cpu_count() or 2) - 1)))
        peak_cpu = base["cpu"]
        peak_temp = ref_temp
        print(f"  baseline={base} live_temp={live_temp:.1f}C pinned={pinned_src} workers={n_workers} temp_abort_c={abort_temp:.1f}", flush=True)

        def make_guard(burst_deadline: float, label: str):
            def _guard() -> None:
                nonlocal peak_cpu, peak_temp
                if time.monotonic() >= burst_deadline:
                    kill_workers()
                    raise RuntimeError(f"CPU_BURST_DEADLINE: {label} exceeded independent deadline")
                c = psutil.cpu_percent(interval=None)
                t = read_pinned_cpu_temp(pinned_src)
                if c > peak_cpu:
                    peak_cpu = c
                if t is None:
                    kill_workers()
                    raise RuntimeError(f"THERMAL_GUARD_UNAVAILABLE: pinned sensor '{pinned_src}' lost during {label}")
                if t > peak_temp:
                    peak_temp = t
                if t >= abort_temp:
                    kill_workers()
                    raise RuntimeError(f"THERMAL_GUARD_ABORT: temp={t:.1f}C ({pinned_src}) >= {abort_temp:.1f}C during {label}")
            return _guard

        psutil.cpu_percent(interval=None)
        b1_start = time.monotonic()
        b1_deadline = b1_start + burst1_max_s
        start_workers(n_workers, burst1_max_s)
        tk_open = wait_ticket_status(db_path, "cpu", "OPEN", burst1_max_s + 0.5, poll_cb=make_guard(b1_deadline, "burst1"))
        kill_workers()
        burst1_dur = round(time.monotonic() - b1_start, 2)
        if tk_open is None:
            raise RuntimeError(f"cpu ticket did not OPEN within {burst1_max_s:.1f}s (peak_cpu={peak_cpu:.1f}%)")
        tid = int(tk_open["id"])
        print(f"  opened ticket_id={tid} burst1={burst1_dur}s peak_cpu={peak_cpu:.1f}% peak_temp={peak_temp:.1f}C", flush=True)

        tk_rec1 = wait_ticket_status(db_path, "cpu", "RECOVERED", 35.0)
        if tk_rec1 is None:
            raise RuntimeError("cpu ticket did not reach RECOVERED #1 within 35s")
        expected = ["OPENED", "RECOVERED"]
        burst2_dur: float | None = None
        recurrence_tested = False

        if not args.no_real_recurrence:
            recurrence_tested = True
            b2_start = time.monotonic()
            b2_deadline = b2_start + burst2_max_s
            start_workers(n_workers, burst2_max_s)
            tk_reopen = wait_ticket_status(db_path, "cpu", "OPEN", burst2_max_s + 0.5, poll_cb=make_guard(b2_deadline, "burst2"))
            kill_workers()
            burst2_dur = round(time.monotonic() - b2_start, 2)
            if tk_reopen is None or int(tk_reopen["id"]) != tid:
                raise RuntimeError(f"cpu recurrence did not reopen same ticket within {burst2_max_s:.1f}s")
            tk_rec2 = wait_ticket_status(db_path, "cpu", "RECOVERED", 35.0)
            if tk_rec2 is None:
                raise RuntimeError("cpu ticket did not reach RECOVERED #2 within 35s")
            expected = ["OPENED", "RECOVERED", "REOPENED", "RECOVERED"]

        wait_smtp_sent(db_path, tid, len(expected))
        seq = get_ticket_state_seq(db_path, tid)
        smtp = check_outbox_and_smtp(
            db_path,
            stack["inbox_path"],
            tid,
            expected,
            "system",
            "laptop-01",
            "cpu",
            expected_severity="high",
            expected_mail_from=args.mail_from,
        )
        inbox_reconcile = reconcile_smtp_inbox(db_path, stack["inbox_path"], expected_mail_from=args.mail_from)
        ok = (seq == expected) and smtp["ok"] and inbox_reconcile["ok"]
        rec = {
            "case": "real_cpu",
            "track": "B",
            "status": "PASS" if ok else "FAIL",
            "workers": n_workers,
            "baseline": base,
            "pinned_temp_source": pinned_src,
            "burst1_duration_s": burst1_dur,
            "burst2_duration_s": burst2_dur,
            "burst1_deadline_s": burst1_max_s,
            "burst2_deadline_s": burst2_max_s,
            "recurrence_tested": recurrence_tested,
            "peak_cpu_pct": round(peak_cpu, 1),
            "peak_temp_c": round(peak_temp, 1),
            "temp_abort_c": round(abort_temp, 1),
            "ticket_id": tid,
            "state_seq": seq,
            "smtp": smtp,
            "inbox_reconcile": inbox_reconcile,
        }
    except Exception as exc:
        msg = str(exc)
        if "THERMAL_GUARD_UNAVAILABLE" in msg:
            st = "ABORTED_TEMP_UNAVAILABLE"
        elif "THERMAL_GUARD_ABORT" in msg:
            st = "ABORTED_THERMAL_GUARD"
        elif "ABORTED_INTERRUPTED" in msg:
            st = "ABORTED_INTERRUPTED"
        else:
            st = "FAIL"
        rec = {
            "case": "real_cpu",
            "track": "B",
            "status": st,
            "error": msg,
            "pinned_temp_source": pinned_src,
        }
    finally:
        final_workers_ok = kill_workers()
        agent_ok = stop_proc_group(agent_proc)
        stack_cleanup = teardown_stack(stack)
        signal.signal(signal.SIGINT, prev_sigint)
        signal.signal(signal.SIGTERM, prev_sigterm)

        agent_alive = agent_proc is not None and agent_proc.poll() is None
        final_cleanup_ok = final_workers_ok and (workers_alive_after == 0) and agent_ok and (not agent_alive) and bool(stack_cleanup["ok"])
        rec["workers_alive_after_cleanup"] = workers_alive_after
        rec["agent_alive_after_cleanup"] = agent_alive
        rec["stack_cleanup"] = stack_cleanup
        rec["cleanup_ok"] = final_cleanup_ok
        if not final_cleanup_ok and rec.get("status") == "PASS":
            rec["status"] = "FAIL"
            rec["error"] = (
                f"CLEANUP_FAILED: workers_alive={workers_alive_after} "
                f"agent_alive={agent_alive} stack_cleanup={stack_cleanup}"
            )
    print(f"  [{rec['status']}] real_cpu {rec.get('error', '')}", flush=True)
    return rec


def _write_all_deadline(fd: int, data: bytes, timeout_s: float) -> None:
    deadline = time.monotonic() + timeout_s
    view = memoryview(data)
    sent = 0
    while sent < len(data):
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError(f"RAM_WRITE_TIMEOUT: send exceeded {timeout_s:.2f}s")
        _, wlist, _ = select.select([], [fd], [], rem)
        if not wlist:
            raise TimeoutError(f"RAM_WRITE_TIMEOUT: stdin not writable within {timeout_s:.2f}s")
        try:
            n = os.write(fd, view[sent:])
        except (BlockingIOError, InterruptedError):
            continue
        if n <= 0:
            raise BrokenPipeError("RAM_WRITE_EOF: write returned 0 bytes")
        sent += n


def _read_line_deadline(fd: int, buf: bytearray, timeout_s: float, max_bytes: int = 4096) -> str:
    """Read a complete '\n'-terminated line from an OS fd within a strict monotonic deadline."""
    nl = buf.find(b"\n")
    if nl != -1:
        if nl > max_bytes:
            raise RuntimeError(f"RAM_ACK_OVERSIZE: line exceeded {max_bytes} bytes")
        raw = bytes(buf[:nl])
        del buf[: nl + 1]
        return raw.decode("utf-8", errors="replace").rstrip("\r")
    if len(buf) > max_bytes:
        raise RuntimeError(f"RAM_ACK_OVERSIZE: buffer exceeded {max_bytes} bytes without newline")

    deadline = time.monotonic() + timeout_s
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError(
                f"RAM_ACK_TIMEOUT: newline-terminated reply not received within {timeout_s:.2f}s "
                f"(partial_bytes={len(buf)})"
            )
        rlist, _, _ = select.select([fd], [], [], rem)
        if not rlist:
            raise TimeoutError(
                f"RAM_ACK_TIMEOUT: newline-terminated reply not received within {timeout_s:.2f}s "
                f"(partial_bytes={len(buf)})"
            )
        try:
            chunk = os.read(fd, max(1, min(4096, max_bytes - len(buf) + 1)))
        except (BlockingIOError, InterruptedError):
            continue
        if not chunk:
            raise EOFError(f"RAM_ALLOC_EOF: stdout closed before newline (partial_bytes={len(buf)})")
        buf.extend(chunk)
        nl = buf.find(b"\n")
        if nl != -1:
            if nl > max_bytes:
                raise RuntimeError(f"RAM_ACK_OVERSIZE: line exceeded {max_bytes} bytes")
            raw = bytes(buf[:nl])
            del buf[: nl + 1]
            return raw.decode("utf-8", errors="replace").rstrip("\r")
        if len(buf) > max_bytes:
            raise RuntimeError(f"RAM_ACK_OVERSIZE: reply exceeded {max_bytes} bytes without newline")


def _check_ram_safety(
    *,
    avail_bytes: int,
    swap_delta_bytes: int,
    floor_bytes: int,
    swap_delta_limit_bytes: int,
    phase: str,
    step_bytes: int = 0,
) -> None:
    if avail_bytes < floor_bytes:
        raise RuntimeError(
            f"RAM_GUARD_ABORT: {phase} avail={avail_bytes / (1024**3):.2f}GiB "
            f"< floor {floor_bytes / (1024**3):.2f}GiB"
        )
    if step_bytes > 0 and (avail_bytes - step_bytes) < floor_bytes:
        raise RuntimeError(
            f"RAM_GUARD_ABORT: {phase} pre-alloc avail={avail_bytes / (1024**3):.2f}GiB "
            f"- {step_bytes / (1024**3):.3f}GiB < floor {floor_bytes / (1024**3):.2f}GiB"
        )
    if swap_delta_bytes > swap_delta_limit_bytes:
        raise RuntimeError(
            f"RAM_GUARD_ABORT: {phase} swap_delta={swap_delta_bytes / (1024**2):.1f}MiB "
            f"> {swap_delta_limit_bytes / (1024**2):.0f}MiB"
        )


def run_real_ram(run_dir: Path, args: argparse.Namespace) -> dict[str, Any]:
    print("\n=== TRACK B: REAL BOUNDED RAM WORKLOAD ===", flush=True)
    step_bytes = 128 * 1024 * 1024
    vm0 = psutil.virtual_memory()
    total_gib = vm0.total / (1024**3)
    floor_bytes = int(args.ram_min_avail_gib * (1024**3))
    hard_limit_gib = min(float(args.ram_max_alloc_gib), total_gib * 0.65)
    hard_max_bytes = max(step_bytes, (int(hard_limit_gib * (1024**3)) // step_bytes) * step_bytes)
    max_chunks = hard_max_bytes // step_bytes

    target_used_bytes = int(vm0.total * 0.875)
    needed_bytes = max(0, target_used_bytes - (vm0.total - vm0.available))
    if (vm0.available < floor_bytes) or ((vm0.available - needed_bytes) < floor_bytes):
        rec = {
            "case": "real_ram",
            "track": "B",
            "status": "SKIPPED_SAFETY_FLOOR",
            "cleanup_ok": True,
            "avail_gib": round(vm0.available / (1024**3), 2),
            "needed_gib": round(needed_bytes / (1024**3), 2),
            "min_avail_floor_gib": args.ram_min_avail_gib,
            "hard_max_alloc_gib": round(hard_max_bytes / (1024**3), 2),
        }
        print(f"  [{rec['status']}] {rec}", flush=True)
        return rec
    if needed_bytes > hard_max_bytes:
        rec = {
            "case": "real_ram",
            "track": "B",
            "status": "SKIPPED_HARD_LIMIT",
            "cleanup_ok": True,
            "avail_gib": round(vm0.available / (1024**3), 2),
            "needed_gib": round(needed_bytes / (1024**3), 2),
            "hard_max_alloc_gib": round(hard_max_bytes / (1024**3), 2),
        }
        print(f"  [{rec['status']}] {rec}", flush=True)
        return rec

    ack_timeout_s = max(1.0, min(float(args.ram_ack_timeout_s), 15.0))
    hold_max_s = max(10.0, min(float(args.ram_max_hold_s), 60.0))
    child_lifetime_s = hold_max_s + 30.0
    swap_delta_limit = 256 * 1024 * 1024

    stack: dict[str, Any] | None = None
    alloc_proc: subprocess.Popen[Any] | None = None
    alloc_buf = bytearray()
    agent_proc: subprocess.Popen[Any] | None = None
    allocator_alive_after = False
    chunks_allocated = 0
    min_avail_bytes = int(vm0.available)
    max_swap_delta = 0
    target_accepted_within_limits = False

    def kill_alloc(graceful: bool = True) -> bool:
        nonlocal alloc_proc, allocator_alive_after
        if alloc_proc is None:
            allocator_alive_after = False
            return True
        proc = alloc_proc
        stdin_pipe = proc.stdin
        stdout_pipe = proc.stdout
        if graceful and proc.poll() is None and stdin_pipe is not None and stdout_pipe is not None:
            try:
                _write_all_deadline(stdin_pipe.fileno(), b"quit\n", 1.0)
                _ = _read_line_deadline(stdout_pipe.fileno(), alloc_buf, 1.5)
                proc.wait(timeout=2.0)
            except Exception:
                pass
        exited = stop_proc_group(proc, timeout_s=2.0)
        for pipe in (stdin_pipe, stdout_pipe):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass
        if exited and proc.poll() is not None:
            alloc_proc = None
            allocator_alive_after = False
            return True
        allocator_alive_after = True
        return False

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM)

    def _on_signal(signum: int, _frame: Any) -> None:
        kill_alloc(graceful=False)
        raise RuntimeError(f"ABORTED_INTERRUPTED: signal={signum}")

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    rec: dict[str, Any] = {"case": "real_ram", "track": "B", "status": "FAIL"}
    try:
        stack = start_stack(tag="track_b_ram", run_dir=run_dir, with_workers=True)
        db_path: Path = stack["db_path"]
        swap0 = int(psutil.swap_memory().used)

        agent_fh = open(stack["logs"] / "agent.log", "w", encoding="utf-8")
        stack["fhs"].append(agent_fh)
        agent_proc = subprocess.Popen(
            [sys.executable, "-u", "agent.py", "--url", stack["api_url"], "--device-id", "laptop-01", "--token-name", "laptop-agent", "--interval", "2.0"],
            cwd=str(BASE_DIR),
            env=dict(stack["env"]),
            stdout=agent_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        stack["procs"].append(agent_proc)
        base = wait_for_healthy_agent(db_path)

        alloc_proc = _register_workload_proc(
            subprocess.Popen(
                [sys.executable, "-u", "-c", RAM_ALLOC_CODE, str(max_chunks), str(step_bytes), f"{child_lifetime_s:.1f}"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
                text=False,
                start_new_session=True,
            )
        )
        assert alloc_proc.stdin is not None and alloc_proc.stdout is not None
        stdin_fd = alloc_proc.stdin.fileno()
        stdout_fd = alloc_proc.stdout.fileno()
        if hasattr(os, "set_blocking"):
            os.set_blocking(stdin_fd, False)
            os.set_blocking(stdout_fd, False)

        peak_ram = float(base["ram"])
        alloc_deadline = time.monotonic() + hold_max_s

        while True:
            if time.monotonic() >= alloc_deadline:
                raise RuntimeError(f"RAM_GUARD_ABORT: allocation deadline {hold_max_s:.1f}s reached")
            if alloc_proc is None or alloc_proc.poll() is not None:
                raise RuntimeError("allocator exited unexpectedly before reaching target")

            vm = psutil.virtual_memory()
            swap_delta = max(0, int(psutil.swap_memory().used) - swap0)
            if vm.available < min_avail_bytes:
                min_avail_bytes = int(vm.available)
            if swap_delta > max_swap_delta:
                max_swap_delta = swap_delta
            if vm.percent > peak_ram:
                peak_ram = float(vm.percent)

            # Check memory & swap safety BEFORE accepting target usage
            _check_ram_safety(
                avail_bytes=int(vm.available),
                swap_delta_bytes=swap_delta,
                floor_bytes=floor_bytes,
                swap_delta_limit_bytes=swap_delta_limit,
                phase="alloc_observe",
            )
            if chunks_allocated * step_bytes > hard_max_bytes:
                raise RuntimeError(
                    f"RAM_GUARD_ABORT: allocated bytes exceeded hard limit ({hard_max_bytes / (1024**3):.2f}GiB)"
                )
            if vm.percent >= 87.5:
                target_accepted_within_limits = True
                break

            if (chunks_allocated + 1) * step_bytes > hard_max_bytes:
                raise RuntimeError(
                    f"RAM_GUARD_ABORT: hard allocation limit reached ({chunks_allocated * step_bytes / (1024**3):.2f}GiB / {hard_max_bytes / (1024**3):.2f}GiB)"
                )
            _check_ram_safety(
                avail_bytes=int(vm.available),
                swap_delta_bytes=swap_delta,
                floor_bytes=floor_bytes,
                swap_delta_limit_bytes=swap_delta_limit,
                phase="pre_alloc",
                step_bytes=step_bytes,
            )

            _write_all_deadline(stdin_fd, b"grow\n", ack_timeout_s)
            ack = _read_line_deadline(stdout_fd, alloc_buf, ack_timeout_s).strip()
            if ack.startswith("LIMIT"):
                raise RuntimeError(f"RAM_GUARD_ABORT: allocator enforced hard limit ({ack})")
            if not ack.startswith("OK"):
                raise RuntimeError(f"allocator returned unexpected reply: {ack!r}")
            chunks_allocated += 1

            vm_post = psutil.virtual_memory()
            swap_post = max(0, int(psutil.swap_memory().used) - swap0)
            if vm_post.available < min_avail_bytes:
                min_avail_bytes = int(vm_post.available)
            if swap_post > max_swap_delta:
                max_swap_delta = swap_post
            if vm_post.percent > peak_ram:
                peak_ram = float(vm_post.percent)
            _check_ram_safety(
                avail_bytes=int(vm_post.available),
                swap_delta_bytes=swap_post,
                floor_bytes=floor_bytes,
                swap_delta_limit_bytes=swap_delta_limit,
                phase="post_alloc",
            )

        hold_deadline = time.monotonic() + 30.0

        def ram_guard() -> None:
            nonlocal peak_ram, min_avail_bytes, max_swap_delta
            if time.monotonic() >= hold_deadline:
                raise RuntimeError("RAM_GUARD_ABORT: hold deadline reached")
            vm = psutil.virtual_memory()
            swap_delta = max(0, int(psutil.swap_memory().used) - swap0)
            if vm.available < min_avail_bytes:
                min_avail_bytes = int(vm.available)
            if swap_delta > max_swap_delta:
                max_swap_delta = swap_delta
            if vm.percent > peak_ram:
                peak_ram = float(vm.percent)
            # Enforce the EXACT SAME floor_bytes during hold (no slack)
            _check_ram_safety(
                avail_bytes=int(vm.available),
                swap_delta_bytes=swap_delta,
                floor_bytes=floor_bytes,
                swap_delta_limit_bytes=swap_delta_limit,
                phase="hold",
            )

        tk_open = wait_ticket_status(db_path, "ram", "OPEN", 30.0, poll_cb=ram_guard)
        kill_alloc(graceful=True)
        if tk_open is None:
            raise RuntimeError(f"ram ticket did not OPEN within 30s (peak_ram={peak_ram:.1f}%)")
        tid = int(tk_open["id"])
        print(f"  opened ticket_id={tid} chunks={chunks_allocated} peak_ram={peak_ram:.1f}% min_avail={min_avail_bytes / (1024**3):.2f}GiB", flush=True)

        tk_rec = wait_ticket_status(db_path, "ram", "RECOVERED", 30.0)
        if tk_rec is None:
            raise RuntimeError("ram ticket did not reach RECOVERED within 30s")

        expected = ["OPENED", "RECOVERED"]
        wait_smtp_sent(db_path, tid, len(expected))
        seq = get_ticket_state_seq(db_path, tid)
        smtp = check_outbox_and_smtp(
            db_path,
            stack["inbox_path"],
            tid,
            expected,
            "system",
            "laptop-01",
            "ram",
            expected_severity="high",
            expected_mail_from=args.mail_from,
        )
        inbox_reconcile = reconcile_smtp_inbox(db_path, stack["inbox_path"], expected_mail_from=args.mail_from)
        ok = (seq == expected) and smtp["ok"] and inbox_reconcile["ok"]
        rec = {
            "case": "real_ram",
            "track": "B",
            "status": "PASS" if ok else "FAIL",
            "baseline": base,
            "chunks_128mib": chunks_allocated,
            "allocated_gib": round(chunks_allocated * step_bytes / (1024**3), 2),
            "hard_max_alloc_gib": round(hard_max_bytes / (1024**3), 2),
            "min_avail_floor_gib": round(floor_bytes / (1024**3), 2),
            "target_accepted_within_limits": target_accepted_within_limits,
            "ack_timeout_s": ack_timeout_s,
            "peak_ram_pct": round(peak_ram, 1),
            "min_avail_gib": round(min_avail_bytes / (1024**3), 2),
            "max_swap_delta_mib": round(max_swap_delta / (1024**2), 1),
            "recurrence_tested": False,
            "ticket_id": tid,
            "state_seq": seq,
            "smtp": smtp,
            "inbox_reconcile": inbox_reconcile,
            "note": "single-cycle real allocation; real RAM recurrence not tested",
        }
    except TimeoutError as exc:
        kill_alloc(graceful=False)
        rec = {
            "case": "real_ram",
            "track": "B",
            "status": "ABORTED_ACK_TIMEOUT",
            "error": str(exc),
            "chunks_128mib": chunks_allocated,
            "min_avail_gib": round(min_avail_bytes / (1024**3), 2),
            "max_swap_delta_mib": round(max_swap_delta / (1024**2), 1),
        }
    except Exception as exc:
        msg = str(exc)
        if "RAM_GUARD_ABORT" in msg:
            st = "ABORTED_SAFETY_GUARD"
        elif "ABORTED_INTERRUPTED" in msg:
            st = "ABORTED_INTERRUPTED"
        else:
            st = "FAIL"
        rec = {
            "case": "real_ram",
            "track": "B",
            "status": st,
            "error": msg,
            "chunks_128mib": chunks_allocated,
            "min_avail_gib": round(min_avail_bytes / (1024**3), 2),
            "max_swap_delta_mib": round(max_swap_delta / (1024**2), 1),
        }
    finally:
        alloc_ok = kill_alloc(graceful=(rec.get("status") == "PASS"))
        agent_ok = stop_proc_group(agent_proc)
        stack_cleanup = teardown_stack(stack)
        signal.signal(signal.SIGINT, prev_sigint)
        signal.signal(signal.SIGTERM, prev_sigterm)

        agent_alive = agent_proc is not None and agent_proc.poll() is None
        final_cleanup_ok = alloc_ok and (not allocator_alive_after) and agent_ok and (not agent_alive) and bool(stack_cleanup["ok"])
        rec["allocator_alive_after_cleanup"] = allocator_alive_after
        rec["agent_alive_after_cleanup"] = agent_alive
        rec["stack_cleanup"] = stack_cleanup
        rec["cleanup_ok"] = final_cleanup_ok
        if not final_cleanup_ok and rec.get("status") == "PASS":
            rec["status"] = "FAIL"
            rec["error"] = (
                f"CLEANUP_FAILED: allocator_alive={allocator_alive_after} "
                f"agent_alive={agent_alive} stack_cleanup={stack_cleanup}"
            )
    print(f"  [{rec['status']}] real_ram {rec.get('error', '')}", flush=True)
    return rec


def _decode_mountinfo_field(raw: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), raw)


def _lookup_mountinfo(mnt_path: str) -> dict[str, str] | None:
    mi = Path("/proc/self/mountinfo")
    if not mi.exists():
        return None
    found: dict[str, str] | None = None
    for ln in mi.read_text(encoding="utf-8", errors="replace").splitlines():
        if " - " not in ln:
            continue
        left_s, right_s = ln.split(" - ", 1)
        left = left_s.split()
        right = right_s.split()
        if len(left) < 5 or len(right) < 2:
            continue
        mp = _decode_mountinfo_field(left[4])
        if mp == mnt_path:
            found = {
                "mount_id": left[0],
                "parent_id": left[1],
                "major_minor": left[2],
                "root": _decode_mountinfo_field(left[3]),
                "mount_point": mp,
                "fs_type": right[0],
                "mount_source": _decode_mountinfo_field(right[1]),
            }
    return found


def _capture_mount_identity(raw_mnt: Path) -> dict[str, Any]:
    if not raw_mnt.exists():
        raise RuntimeError(f"disk mount '{raw_mnt}' does not exist")
    lst = os.lstat(raw_mnt)
    if stat.S_ISLNK(lst.st_mode):
        raise RuntimeError(f"refusing symlink --disk-mount '{raw_mnt}'")
    mnt = raw_mnt.resolve()
    if not mnt.is_dir() or not os.path.ismount(mnt):
        raise RuntimeError(f"--disk-mount '{mnt}' is not an active mountpoint")
    st = os.stat(mnt)
    if (lst.st_dev, lst.st_ino) != (st.st_dev, st.st_ino):
        raise RuntimeError(f"MOUNT_IDENTITY_CHANGED: lstat/stat mismatch on '{mnt}'")
    for forbidden in (Path("/"), Path("/tmp"), Path.home()):
        if st.st_dev == os.stat(forbidden).st_dev:
            raise RuntimeError(f"refusing to write filler onto same filesystem as {forbidden}")
    du = psutil.disk_usage(str(mnt))
    if du.total > 2 * 1024**3:
        raise RuntimeError(f"refusing --disk-mount larger than 2 GiB (total={du.total / (1024**3):.2f} GiB)")
    mountinfo = _lookup_mountinfo(str(mnt))
    if Path("/proc/self/mountinfo").exists() and mountinfo is None:
        raise RuntimeError(f"MOUNT_IDENTITY_UNAVAILABLE: '{mnt}' missing from /proc/self/mountinfo")
    return {
        "raw_path": str(raw_mnt),
        "resolved_path": str(mnt),
        "st_dev": int(st.st_dev),
        "st_ino": int(st.st_ino),
        "mountinfo": mountinfo,
        "total_bytes": int(du.total),
    }


def _verify_mount_identity(expected: dict[str, Any]) -> None:
    raw_mnt = Path(str(expected["raw_path"]))
    resolved = str(expected["resolved_path"])
    try:
        lst = os.lstat(raw_mnt)
    except OSError as exc:
        raise RuntimeError(f"MOUNT_IDENTITY_CHANGED: cannot lstat '{raw_mnt}': {exc}") from exc
    if stat.S_ISLNK(lst.st_mode):
        raise RuntimeError(f"MOUNT_IDENTITY_CHANGED: '{raw_mnt}' became a symlink")
    if not os.path.ismount(resolved):
        raise RuntimeError(f"MOUNT_IDENTITY_CHANGED: '{resolved}' is no longer a mountpoint")
    if (int(lst.st_dev), int(lst.st_ino)) != (int(expected["st_dev"]), int(expected["st_ino"])):
        raise RuntimeError(f"MOUNT_IDENTITY_CHANGED: dev/ino changed on '{resolved}'")
    exp_mi = expected.get("mountinfo")
    if exp_mi is not None:
        cur_mi = _lookup_mountinfo(resolved)
        if cur_mi is None:
            raise RuntimeError(f"MOUNT_IDENTITY_CHANGED: '{resolved}' disappeared from mountinfo")
        for key in ("mount_id", "major_minor", "root", "fs_type", "mount_source"):
            if cur_mi.get(key) != exp_mi.get(key):
                raise RuntimeError(
                    f"MOUNT_IDENTITY_CHANGED: {key} changed ({exp_mi.get(key)!r} -> {cur_mi.get(key)!r})"
                )


def _open_verified_dir_fd(expected: dict[str, Any]) -> int:
    _verify_mount_identity(expected)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    dir_fd = os.open(str(expected["resolved_path"]), flags)
    try:
        fst = os.fstat(dir_fd)
        if (int(fst.st_dev), int(fst.st_ino)) != (int(expected["st_dev"]), int(expected["st_ino"])):
            raise RuntimeError(f"MOUNT_IDENTITY_CHANGED: opened dir_fd dev/ino mismatch on '{expected['resolved_path']}'")
        return dir_fd
    except Exception:
        os.close(dir_fd)
        raise


def _safe_unlink_owned_filler(entry: dict[str, Any]) -> bool:
    name = str(entry["name"])
    ident = tuple(entry["ident"])
    expected_mount = entry["mount_identity"]
    dir_fd: int | None = None
    try:
        dir_fd = _open_verified_dir_fd(expected_mount)
        try:
            lst = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return True
        if not stat.S_ISREG(lst.st_mode) or (int(lst.st_dev), int(lst.st_ino)) != ident:
            return False
        os.unlink(name, dir_fd=dir_fd)
        return True
    except FileNotFoundError:
        return True
    except Exception:
        return False
    finally:
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass


def _create_unique_filler(
    expected_mount: dict[str, Any],
    run_id: str,
    phase: int,
    *,
    max_write_bytes: int,
    fill_timeout_s: float,
    on_created: Any = None,
    name_override: str | None = None,
) -> tuple[dict[str, Any], float, int]:
    """Create a unique filler via dir_fd + O_EXCL|O_NOFOLLOW within byte and time budgets."""
    if max_write_bytes <= 0:
        raise RuntimeError(f"DISK_BUDGET_EXCEEDED: invalid remaining budget ({max_write_bytes} bytes)")
    if fill_timeout_s <= 0:
        raise RuntimeError(f"DISK_FILL_DEADLINE: invalid remaining fill timeout ({fill_timeout_s:.2f}s)")

    mnt_str = str(expected_mount["resolved_path"])
    name = name_override or f".aiops_p74e_{run_id}_p{phase}_{secrets.token_hex(4)}.bin"
    dir_fd = _open_verified_dir_fd(expected_mount)
    entry: dict[str, Any] | None = None
    bytes_written = 0
    fill_deadline = time.monotonic() + fill_timeout_s
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(name, flags, 0o600, dir_fd=dir_fd)
    except Exception:
        os.close(dir_fd)
        raise

    try:
        st = os.fstat(fd)
        entry = {
            "path": Path(mnt_str) / name,
            "name": name,
            "ident": (int(st.st_dev), int(st.st_ino)),
            "mount_identity": expected_mount,
        }
        _ACTIVE_DISK_FILLERS.append(entry)
        if on_created is not None:
            on_created(entry)

        with os.fdopen(fd, "wb") as fh:
            while True:
                if time.monotonic() >= fill_deadline:
                    raise RuntimeError(
                        f"DISK_FILL_DEADLINE: phase {phase} exceeded {fill_timeout_s:.1f}s "
                        f"(bytes_written={bytes_written})"
                    )
                _verify_mount_identity(expected_mount)
                pct = float(psutil.disk_usage(mnt_str).percent)
                if pct >= 93.0 or pct >= 98.0:
                    fh.flush()
                    return entry, pct, bytes_written
                remaining = max_write_bytes - bytes_written
                if remaining <= 0:
                    raise RuntimeError(
                        f"DISK_BUDGET_EXCEEDED: phase {phase} hit write budget {max_write_bytes} bytes "
                        f"at {pct:.1f}%"
                    )
                chunk_len = min(1024 * 1024, remaining)
                block = b"\x55" * chunk_len
                try:
                    fh.write(block)
                    fh.flush()
                    bytes_written += chunk_len
                except OSError as exc:
                    if exc.errno == errno.ENOSPC:
                        return entry, float(psutil.disk_usage(mnt_str).percent), bytes_written
                    raise
    except Exception:
        if entry is not None and _safe_unlink_owned_filler(entry):
            try:
                _ACTIVE_DISK_FILLERS.remove(entry)
            except ValueError:
                pass
        raise
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass


def run_real_disk(run_dir: Path, args: argparse.Namespace) -> dict[str, Any]:
    print("\n=== TRACK B: REAL DEDICATED-MOUNT DISK WORKLOAD ===", flush=True)
    if not args.disk_mount:
        rec = {
            "case": "real_disk",
            "track": "B",
            "status": "SKIPPED_NO_DEDICATED_MOUNT",
            "cleanup_ok": True,
            "note": "pass --disk-mount pointing to a dedicated unique <= 2 GiB mounted test filesystem",
        }
        print(f"  [{rec['status']}] {rec['note']}", flush=True)
        return rec

    if args.disk_max_write_mib <= 0 or args.disk_max_write_mib > 2048:
        return {
            "case": "real_disk",
            "track": "B",
            "status": "FAIL",
            "cleanup_ok": True,
            "error": f"invalid --disk-max-write-mib={args.disk_max_write_mib} (must be in [1, 2048])",
        }
    if not math.isfinite(args.disk_fill_max_s) or args.disk_fill_max_s <= 0 or args.disk_fill_max_s > 60.0:
        return {
            "case": "real_disk",
            "track": "B",
            "status": "FAIL",
            "cleanup_ok": True,
            "error": f"invalid --disk-fill-max-s={args.disk_fill_max_s} (must be in (0, 60])",
        }

    total_write_budget_bytes = int(args.disk_max_write_mib) * 1024 * 1024
    fill_timeout_s = float(args.disk_fill_max_s)
    bytes_written_by_phase: dict[str, int] = {}
    bytes_written_total = 0

    stack: dict[str, Any] | None = None
    agent_proc: subprocess.Popen[Any] | None = None
    owned_fillers: list[dict[str, Any]] = []
    filler_names: list[str] = []
    mount_identity: dict[str, Any] | None = None

    def register_filler(entry: dict[str, Any]) -> None:
        owned_fillers.append(entry)
        filler_names.append(str(entry["name"]))

    def cleanup_fillers() -> bool:
        remaining: list[dict[str, Any]] = []
        for entry in list(owned_fillers):
            if _safe_unlink_owned_filler(entry):
                try:
                    _ACTIVE_DISK_FILLERS.remove(entry)
                except ValueError:
                    pass
            else:
                remaining.append(entry)
        owned_fillers[:] = remaining
        return len(remaining) == 0

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM)

    def _on_signal(signum: int, _frame: Any) -> None:
        cleanup_fillers()
        raise RuntimeError(f"ABORTED_INTERRUPTED: signal={signum}")

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    rec: dict[str, Any] = {"case": "real_disk", "track": "B", "status": "FAIL"}
    try:
        mount_identity = _capture_mount_identity(Path(args.disk_mount))
        mnt_str = str(mount_identity["resolved_path"])
        phase_cap_bytes = min(total_write_budget_bytes, int(mount_identity["total_bytes"]))

        stack = start_stack(tag="track_b_disk", run_dir=run_dir, with_workers=True)
        db_path: Path = stack["db_path"]

        agent_fh = open(stack["logs"] / "agent.log", "w", encoding="utf-8")
        stack["fhs"].append(agent_fh)
        agent_proc = subprocess.Popen(
            [
                sys.executable, "-u", "agent.py",
                "--url", stack["api_url"],
                "--device-id", "laptop-01",
                "--token-name", "laptop-agent",
                "--disk-path", mnt_str,
                "--interval", "2.0",
            ],
            cwd=str(BASE_DIR),
            env=dict(stack["env"]),
            stdout=agent_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        stack["procs"].append(agent_proc)
        base = wait_for_healthy_agent(db_path)

        _, peak1, w1 = _create_unique_filler(
            mount_identity,
            run_dir.name,
            1,
            max_write_bytes=min(phase_cap_bytes, total_write_budget_bytes - bytes_written_total),
            fill_timeout_s=fill_timeout_s,
            on_created=register_filler,
        )
        bytes_written_by_phase["phase_1"] = w1
        bytes_written_total += w1
        tk_open = wait_ticket_status(db_path, "disk", "OPEN", 25.0)
        if not cleanup_fillers():
            raise RuntimeError("CLEANUP_FAILED: unable to remove phase 1 disk filler")
        if tk_open is None:
            raise RuntimeError(f"disk ticket did not OPEN within 25s (peak_disk={peak1:.1f}%)")
        tid = int(tk_open["id"])
        print(f"  opened ticket_id={tid} filler={filler_names[-1]} peak_disk={peak1:.1f}% written_mib={w1 / (1024**2):.1f}", flush=True)

        tk_rec1 = wait_ticket_status(db_path, "disk", "RECOVERED", 25.0)
        if tk_rec1 is None:
            raise RuntimeError("disk ticket did not reach RECOVERED #1 within 25s")
        expected = ["OPENED", "RECOVERED"]
        recurrence_tested = False

        if not args.no_real_recurrence:
            recurrence_tested = True
            _, _, w2 = _create_unique_filler(
                mount_identity,
                run_dir.name,
                2,
                max_write_bytes=min(phase_cap_bytes, total_write_budget_bytes - bytes_written_total),
                fill_timeout_s=fill_timeout_s,
                on_created=register_filler,
            )
            bytes_written_by_phase["phase_2"] = w2
            bytes_written_total += w2
            tk_reopen = wait_ticket_status(db_path, "disk", "OPEN", 20.0)
            if not cleanup_fillers():
                raise RuntimeError("CLEANUP_FAILED: unable to remove phase 2 disk filler")
            if tk_reopen is None or int(tk_reopen["id"]) != tid:
                raise RuntimeError("disk recurrence did not reopen same ticket within 20s")
            tk_rec2 = wait_ticket_status(db_path, "disk", "RECOVERED", 25.0)
            if tk_rec2 is None:
                raise RuntimeError("disk ticket did not reach RECOVERED #2 within 25s")
            expected = ["OPENED", "RECOVERED", "REOPENED", "RECOVERED"]

        wait_smtp_sent(db_path, tid, len(expected))
        seq = get_ticket_state_seq(db_path, tid)
        smtp = check_outbox_and_smtp(
            db_path,
            stack["inbox_path"],
            tid,
            expected,
            "system",
            "laptop-01",
            "disk",
            expected_severity="high",
            expected_mail_from=args.mail_from,
        )
        inbox_reconcile = reconcile_smtp_inbox(db_path, stack["inbox_path"], expected_mail_from=args.mail_from)
        ok = (seq == expected) and smtp["ok"] and inbox_reconcile["ok"]
        rec = {
            "case": "real_disk",
            "track": "B",
            "status": "PASS" if ok else "FAIL",
            "mount_identity": mount_identity,
            "mount_total_mib": round(int(mount_identity["total_bytes"]) / (1024**2), 1),
            "disk_write_budget_bytes": total_write_budget_bytes,
            "disk_fill_timeout_s": fill_timeout_s,
            "bytes_written_total": bytes_written_total,
            "bytes_written_by_phase": bytes_written_by_phase,
            "filler_files_used": filler_names,
            "recurrence_tested": recurrence_tested,
            "baseline": base,
            "peak_disk_pct": round(peak1, 1),
            "ticket_id": tid,
            "state_seq": seq,
            "smtp": smtp,
            "inbox_reconcile": inbox_reconcile,
        }
    except Exception as exc:
        msg = str(exc)
        if "DISK_BUDGET_EXCEEDED" in msg:
            st = "ABORTED_DISK_BUDGET"
        elif "DISK_FILL_DEADLINE" in msg:
            st = "ABORTED_DISK_DEADLINE"
        elif "ABORTED_INTERRUPTED" in msg:
            st = "ABORTED_INTERRUPTED"
        else:
            st = "FAIL"
        rec = {
            "case": "real_disk",
            "track": "B",
            "status": st,
            "error": msg,
            "mount_identity": mount_identity,
            "disk_write_budget_bytes": total_write_budget_bytes,
            "bytes_written_total": bytes_written_total,
            "bytes_written_by_phase": bytes_written_by_phase,
            "filler_files_used": filler_names,
        }
    finally:
        fillers_ok = cleanup_fillers()
        agent_ok = stop_proc_group(agent_proc)
        stack_cleanup = teardown_stack(stack)
        signal.signal(signal.SIGINT, prev_sigint)
        signal.signal(signal.SIGTERM, prev_sigterm)

        agent_alive = agent_proc is not None and agent_proc.poll() is None
        remaining_names = [str(e["name"]) for e in owned_fillers]
        final_cleanup_ok = fillers_ok and (not remaining_names) and agent_ok and (not agent_alive) and bool(stack_cleanup["ok"])
        rec["fillers_removed_ok"] = fillers_ok and (not remaining_names)
        rec["fillers_remaining"] = remaining_names
        rec["agent_alive_after_cleanup"] = agent_alive
        rec["stack_cleanup"] = stack_cleanup
        rec["cleanup_ok"] = final_cleanup_ok
        if not final_cleanup_ok and rec.get("status") == "PASS":
            rec["status"] = "FAIL"
            rec["error"] = (
                f"CLEANUP_FAILED: fillers_remaining={remaining_names} "
                f"agent_alive={agent_alive} stack_cleanup={stack_cleanup}"
            )
    print(f"  [{rec['status']}] real_disk {rec.get('error', '')}", flush=True)
    return rec


def check_compat() -> int:
    ingest_src = (BASE_DIR / "ingest_api.py").read_text(encoding="utf-8", errors="replace")
    has_db = "AIOPS_DB_PATH" in ingest_src
    has_tok = "AIOPS_TOKENS_FILE" in ingest_src
    sys.path.insert(0, str(BASE_DIR))
    import notifier as lab_notifier

    recips = lab_notifier._load_recipients(None)
    print(f"compat ingest_api_has_AIOPS_DB_PATH={has_db} AIOPS_TOKENS_FILE={has_tok}")
    print(f"compat notifier_default_recipient_roles={sorted(recips.keys()) if isinstance(recips, dict) else type(recips).__name__}")
    if not (has_db and has_tok):
        print("FAIL: ingest_api.py missing AIOPS_DB_PATH or AIOPS_TOKENS_FILE", file=sys.stderr)
        return 1
    if not recips:
        print("FAIL: notifier._load_recipients(None) is empty; inspect notifier._load_recipients before running", file=sys.stderr)
        return 1
    return 0


def compute_overall(
    *,
    track: str,
    results: list[dict[str, Any]],
    core_unchanged: bool,
    db_unchanged: bool,
    track_a_inbox_reconcile: dict[str, Any] | None,
    no_real_recurrence: bool,
    track_a_cleanup_ok: bool = True,
    residual_cleanup_ok: bool = True,
    fatal_error: str | None = None,
    interrupted: bool = False,
) -> tuple[str, dict[str, int], list[str], dict[str, Any]]:
    passed = sum(1 for r in results if r["status"] in PASS_STATUSES)
    skipped = sum(1 for r in results if r["status"] in SKIP_STATUSES)
    aborted = sum(1 for r in results if str(r["status"]).startswith("ABORTED_"))
    failed = sum(
        1
        for r in results
        if (r["status"] not in PASS_STATUSES)
        and (r["status"] not in SKIP_STATUSES)
        and (not str(r["status"]).startswith("ABORTED_"))
    )
    cleanup_failures = [
        str(r.get("case", "unknown"))
        for r in results
        if ("cleanup_ok" in r) and (r["cleanup_ok"] is not True)
    ]

    expected_cases = EXPECTED_TRACK_CASES[track]
    seen_cases = [str(r.get("case", "")) for r in results]
    missing_cases = [c for c in expected_cases if c not in seen_cases]
    unexpected_cases = sorted({c for c in seen_cases if c not in expected_cases})
    duplicate_cases = sorted({c for c in seen_cases if seen_cases.count(c) > 1})
    scenario_check = {
        "expected": list(expected_cases),
        "seen": seen_cases,
        "missing": missing_cases,
        "unexpected": unexpected_cases,
        "duplicates": duplicate_cases,
    }

    incomplete_aspects: list[str] = []
    for r in results:
        case = str(r.get("case", ""))
        if r["status"] in SKIP_STATUSES:
            incomplete_aspects.append(f"{case}:{r['status']}")
        elif case in ("real_cpu", "real_ram", "real_disk") and r["status"] == "PASS" and not r.get("recurrence_tested"):
            incomplete_aspects.append(f"{case}:real_recurrence_not_tested")
    if no_real_recurrence and track in ("cpu", "disk", "all") and "real_recurrence_omitted_by_flag" not in incomplete_aspects:
        incomplete_aspects.append("real_recurrence_omitted_by_flag")

    inbox_ok = True if track_a_inbox_reconcile is None else bool(track_a_inbox_reconcile.get("ok"))
    counts = {
        "total": len(results),
        "passed": passed,
        "skipped": skipped,
        "aborted": aborted,
        "failed": failed,
    }
    fail_cond = (
        (not core_unchanged)
        or (not db_unchanged)
        or (not results)
        or (failed > 0)
        or (aborted > 0)
        or (not inbox_ok)
        or (not track_a_cleanup_ok)
        or (not residual_cleanup_ok)
        or bool(cleanup_failures)
        or bool(fatal_error)
        or interrupted
        or bool(missing_cases)
        or bool(unexpected_cases)
        or bool(duplicate_cases)
    )
    if fail_cond:
        return "FAIL", counts, incomplete_aspects, scenario_check
    if (skipped > 0) or bool(incomplete_aspects):
        return "PARTIAL", counts, incomplete_aspects, scenario_check
    return "PASS", counts, incomplete_aspects, scenario_check


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Milestone 2b CPU/RAM/disk/thermal validation harness")
    ap.add_argument("--track", choices=("synth", "cpu", "ram", "disk", "all"), default="synth")
    ap.add_argument("--check-compat", action="store_true")
    ap.add_argument("--cpu-workers", type=int, default=11)
    ap.add_argument("--cpu-burst-max-s", type=float, default=30.0)
    ap.add_argument("--cpu-recur-max-s", type=float, default=20.0)
    ap.add_argument("--temp-abort-c", type=float, default=78.0)
    ap.add_argument("--ram-min-avail-gib", type=float, default=1.6)
    ap.add_argument("--ram-max-alloc-gib", type=float, default=9.0)
    ap.add_argument("--ram-ack-timeout-s", type=float, default=5.0)
    ap.add_argument("--ram-max-hold-s", type=float, default=45.0)
    ap.add_argument("--disk-mount", default="")
    ap.add_argument("--disk-max-write-mib", type=int, default=1024)
    ap.add_argument("--disk-fill-max-s", type=float, default=15.0)
    ap.add_argument("--mail-from", default="aiops-lab@aiops.local")
    ap.add_argument("--no-real-recurrence", action="store_true")
    args = ap.parse_args(argv)

    if args.check_compat:
        return 0 if check_compat() == 0 else 1

    utc_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = f"p74e_resources_{utc_tag}_{uuid.uuid4().hex[:8]}"
    run_dir = RUNS_DIR / run_id
    run_dir.mkdir(parents=True, exist_ok=False)

    hashes_before = {name: sha256_file(BASE_DIR / name) for name in CORE_FILES}
    monitor_db_before = sha256_file(MONITOR_DB_PATH)
    prior_p74 = sorted(d.name for d in RUNS_DIR.glob("p74*") if d.is_dir() and d.name != run_id)

    results: list[dict[str, Any]] = []
    track_a_inbox_reconcile: dict[str, Any] | None = None
    _TRACK_A_CLEANUP["last"] = None
    fatal_error: str | None = None
    interrupted = False
    exit_override: int | None = None

    prev_sigterm = signal.getsignal(signal.SIGTERM)

    def _on_sigterm(signum: int, _frame: Any) -> None:
        raise _InterruptedSignal(signum)

    signal.signal(signal.SIGTERM, _on_sigterm)

    try:
        if check_compat() != 0:
            fatal_error = "check_compat_failed"
            exit_override = 1
        else:
            if args.track in ("synth", "all"):
                results.extend(run_track_a(run_dir))
                track_a_inbox_reconcile = reconcile_smtp_inbox(
                    run_dir / "track_a_synth" / "monitor.db",
                    run_dir / "track_a_synth" / "mock_smtp_inbox.jsonl",
                    expected_mail_from=args.mail_from,
                )
                print(
                    f"  [{'PASS' if track_a_inbox_reconcile['ok'] else 'FAIL'}] track_a_inbox_reconcile "
                    f"outbox={track_a_inbox_reconcile['outbox_total']} inbox={track_a_inbox_reconcile['inbox_total']} "
                    f"missing={track_a_inbox_reconcile['missing_count']} extra_or_dup={track_a_inbox_reconcile['extra_or_duplicate_count']}",
                    flush=True,
                )
            if args.track in ("cpu", "all"):
                results.append(run_real_cpu(run_dir, args))
            if args.track in ("ram", "all"):
                results.append(run_real_ram(run_dir, args))
            if args.track in ("disk", "all"):
                results.append(run_real_disk(run_dir, args))
    except (KeyboardInterrupt, _InterruptedSignal) as exc:
        interrupted = True
        fatal_error = f"INTERRUPTED: {type(exc).__name__}: {exc}"
        exit_override = 130 if isinstance(exc, KeyboardInterrupt) else 128 + int(getattr(exc, "signum", 15))
    except BaseException as exc:
        fatal_error = f"{type(exc).__name__}: {exc}"
        exit_override = 1
    finally:
        signal.signal(signal.SIGTERM, prev_sigterm)
        residual_cleanup_ok = _cleanup_active_resources()
        ta_cleanup = _TRACK_A_CLEANUP["last"]
        track_a_cleanup_ok = True if ta_cleanup is None else bool(ta_cleanup.get("ok"))
        try:
            hashes_after = {name: sha256_file(BASE_DIR / name) for name in CORE_FILES}
            monitor_db_after = sha256_file(MONITOR_DB_PATH)
            core_unchanged = hashes_before == hashes_after
            db_unchanged = monitor_db_before == monitor_db_after
        except Exception as exc:
            core_unchanged = False
            db_unchanged = False
            fatal_error = fatal_error or f"HASH_CHECK_FAILED: {type(exc).__name__}: {exc}"

        overall, counts, incomplete_aspects, scenario_check = compute_overall(
            track=args.track,
            results=results,
            core_unchanged=core_unchanged,
            db_unchanged=db_unchanged,
            track_a_inbox_reconcile=track_a_inbox_reconcile,
            no_real_recurrence=args.no_real_recurrence,
            track_a_cleanup_ok=track_a_cleanup_ok,
            residual_cleanup_ok=residual_cleanup_ok,
            fatal_error=fatal_error,
            interrupted=interrupted,
        )
        by_case = {str(r.get("case", "")): r for r in results}
        track_b_completed = all(
            by_case.get(c, {}).get("status") == "PASS"
            and bool(by_case[c].get("recurrence_tested"))
            and (by_case[c].get("cleanup_ok") is True)
            for c in ("real_cpu", "real_ram", "real_disk")
        )
        validation_scope = {
            "synth": "track_a_synthetic_only",
            "cpu": "track_b_real_cpu_only",
            "ram": "track_b_real_ram_only",
            "disk": "track_b_real_disk_only",
            "all": "track_a_and_track_b",
        }[args.track]

        summary = {
            "run_id": run_id,
            "track": args.track,
            "validation_scope": validation_scope,
            "track_b_completed": track_b_completed,
            "overall": overall,
            "interrupted": interrupted,
            "fatal_error": fatal_error,
            "core_files_unchanged": core_unchanged,
            "monitor_db_unchanged": db_unchanged,
            "track_a_cleanup": ta_cleanup,
            "residual_cleanup_ok": residual_cleanup_ok,
            "scenario_check": scenario_check,
            "counts": counts,
            "total_synth_assertions": sum(int(r.get("checks_passed", 0)) for r in results if r.get("track") == "A"),
            "incomplete_aspects": incomplete_aspects,
            "track_a_inbox_reconcile": track_a_inbox_reconcile,
            "deferred_items": [
                "ds18b20_disconnect (awaiting prewired DATA-line switch)",
                "pi4-01 integration (awaiting Raspberry Pi delivery)",
                "fan integration (awaiting delivery)",
            ],
            "prior_p74_count": len(prior_p74),
            "results": results,
        }
        _write_json_atomic(run_dir / "summary.json", summary)
        _write_jsonl_atomic(run_dir / "results.jsonl", results)

        print(f"\n[p74e] run_dir={run_dir}", flush=True)
        print(
            f"[p74e] overall={overall} scope={validation_scope} counts={counts} "
            f"synth_assertions={summary['total_synth_assertions']} core_unchanged={core_unchanged} "
            f"monitor_db_unchanged={db_unchanged} track_b_completed={track_b_completed}",
            flush=True,
        )
        if fatal_error:
            print(f"[p74e] fatal_error={fatal_error}", flush=True)
        if incomplete_aspects:
            print(f"[p74e] incomplete_aspects={incomplete_aspects}", flush=True)

    if exit_override is not None:
        return exit_override
    return {"PASS": 0, "PARTIAL": 2, "FAIL": 1}[overall]


if __name__ == "__main__":
    raise SystemExit(main())
