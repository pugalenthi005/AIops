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
    "x = 1234567\n"
    "while True:\n"
    "    x = (x * 1103515245 + 12345) & 0x7FFFFFFF\n"
)

RAM_ALLOC_CODE = (
    "import sys, time\n"
    "chunks = []\n"
    "step = 128 * 1024 * 1024\n"
    "for line in sys.stdin:\n"
    "    cmd = line.strip()\n"
    "    if cmd == 'grow':\n"
    "        b = bytearray(step)\n"
    "        mv = memoryview(b)\n"
    "        mv[::4096] = b'\\x01' * (step // 4096)\n"
    "        chunks.append(b)\n"
    "        print(f'OK {len(chunks)}', flush=True)\n"
    "    elif cmd == 'quit':\n"
    "        chunks.clear()\n"
    "        print('BYE', flush=True)\n"
    "        break\n"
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


def stop_proc(proc: subprocess.Popen[Any] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3.0)
    except Exception:
        pass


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


def teardown_stack(stack: dict[str, Any]) -> None:
    for p in reversed(stack["procs"]):
        stop_proc(p)
    for fh in stack["fhs"]:
        try:
            fh.close()
        except Exception:
            pass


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
) -> dict[str, Any]:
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

    ev_list = [str(r["event_type"]) for r in rows]
    statuses = [str(r["delivery_status"]) for r in rows]
    roles = [str(r["recipient_role"]) for r in rows]
    inbox_lines = (
        [ln for ln in inbox_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        if inbox_path.exists()
        else []
    )
    matched_inbox = 0
    for r in rows:
        subj = str(r["subject"])
        if any(subj in ln for ln in inbox_lines):
            matched_inbox += 1

    ok = (
        ev_list == expected_events
        and all(st == "SENT" for st in statuses)
        and all(rl == expected_role for rl in roles)
        and matched_inbox == len(rows)
        and all(device_id in str(r["body"]) and category in str(r["subject"]).lower() + str(r["body"]).lower() for r in rows)
    )
    return {
        "ok": ok,
        "events": ev_list,
        "statuses": statuses,
        "roles": roles,
        "matched_inbox": matched_inbox,
        "outbox_count": len(rows),
        "last_errors": [r["last_error"] for r in rows if r["last_error"]],
    }


def read_cpu_temp_c() -> float | None:
    temps = psutil.sensors_temperatures() or {}
    for chip in ("coretemp", "k10temp", "zenpower", "cpu_thermal", "soc_thermal", "acpitz"):
        entries = temps.get(chip) or []
        if not entries:
            continue
        for tok in ("package", "tctl", "tdie", "cpu", "core 0"):
            for e in entries:
                if tok in (e.label or "").lower():
                    return float(e.current)
        return max(float(e.current) for e in entries)
    return None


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
        teardown_stack(stack)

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
    stack = start_stack(tag="track_b_cpu", run_dir=run_dir, with_workers=True)
    workers: list[subprocess.Popen[Any]] = []
    agent_proc: subprocess.Popen[Any] | None = None
    db_path: Path = stack["db_path"]

    def kill_workers() -> None:
        for w in workers:
            stop_proc(w)
        workers.clear()

    def start_workers(n: int) -> None:
        kill_workers()
        for _ in range(n):
            workers.append(
                subprocess.Popen(
                    [sys.executable, "-c", CPU_WORKER_CODE],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            )

    try:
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
        )
        stack["procs"].append(agent_proc)

        base = wait_for_healthy_agent(db_path)
        base_temp = base["temp"] if base["temp"] is not None else read_cpu_temp_c()
        abort_temp = min(args.temp_abort_c, base_temp + 30.0) if base_temp is not None else args.temp_abort_c
        n_workers = max(1, min(args.cpu_workers, max(1, (os.cpu_count() or 2) - 1)))
        peak_cpu = base["cpu"]
        peak_temp = base_temp
        print(f"  baseline={base} workers={n_workers} temp_abort_c={abort_temp:.1f}", flush=True)

        def guard() -> None:
            nonlocal peak_cpu, peak_temp
            c = psutil.cpu_percent(interval=None)
            t = read_cpu_temp_c()
            if c > peak_cpu:
                peak_cpu = c
            if t is not None and (peak_temp is None or t > peak_temp):
                peak_temp = t
            if t is not None and t >= abort_temp:
                kill_workers()
                raise RuntimeError(f"THERMAL_GUARD_ABORT: temp={t:.1f}C >= {abort_temp:.1f}C")

        psutil.cpu_percent(interval=None)
        start_workers(n_workers)
        tk_open = wait_ticket_status(db_path, "cpu", "OPEN", args.cpu_burst_max_s, poll_cb=guard)
        kill_workers()
        if tk_open is None:
            raise RuntimeError(f"cpu ticket did not OPEN within {args.cpu_burst_max_s}s (peak_cpu={peak_cpu}%)")
        tid = int(tk_open["id"])
        print(f"  opened ticket_id={tid} peak_cpu={peak_cpu:.1f}% peak_temp={peak_temp}", flush=True)

        tk_rec1 = wait_ticket_status(db_path, "cpu", "RECOVERED", 35.0)
        if tk_rec1 is None:
            raise RuntimeError("cpu ticket did not reach RECOVERED #1 within 35s")
        expected = ["OPENED", "RECOVERED"]

        if not args.no_real_recurrence:
            start_workers(n_workers)
            tk_reopen = wait_ticket_status(db_path, "cpu", "OPEN", 20.0, poll_cb=guard)
            kill_workers()
            if tk_reopen is None or int(tk_reopen["id"]) != tid:
                raise RuntimeError("cpu recurrence did not reopen same ticket within 20s")
            tk_rec2 = wait_ticket_status(db_path, "cpu", "RECOVERED", 35.0)
            if tk_rec2 is None:
                raise RuntimeError("cpu ticket did not reach RECOVERED #2 within 35s")
            expected = ["OPENED", "RECOVERED", "REOPENED", "RECOVERED"]

        wait_smtp_sent(db_path, tid, len(expected))
        seq = get_ticket_state_seq(db_path, tid)
        smtp = check_outbox_and_smtp(db_path, stack["inbox_path"], tid, expected, "system", "laptop-01", "cpu")
        ok = (seq == expected) and smtp["ok"]
        rec = {
            "case": "real_cpu",
            "track": "B",
            "status": "PASS" if ok else "FAIL",
            "workers": n_workers,
            "baseline": base,
            "peak_cpu_pct": round(peak_cpu, 1),
            "peak_temp_c": round(peak_temp, 1) if peak_temp is not None else None,
            "temp_abort_c": round(abort_temp, 1),
            "ticket_id": tid,
            "state_seq": seq,
            "smtp": smtp,
        }
    except Exception as exc:
        msg = str(exc)
        st = "ABORTED_THERMAL_GUARD" if "THERMAL_GUARD_ABORT" in msg else "FAIL"
        rec = {"case": "real_cpu", "track": "B", "status": st, "error": msg}
    finally:
        kill_workers()
        stop_proc(agent_proc)
        teardown_stack(stack)
    print(f"  [{rec['status']}] real_cpu {rec.get('error', '')}", flush=True)
    return rec


def run_real_ram(run_dir: Path, args: argparse.Namespace) -> dict[str, Any]:
    print("\n=== TRACK B: REAL BOUNDED RAM WORKLOAD ===", flush=True)
    vm0 = psutil.virtual_memory()
    floor_bytes = int(args.ram_min_avail_gib * (1024**3))
    target_used_bytes = int(vm0.total * 0.875)
    needed_bytes = max(0, target_used_bytes - (vm0.total - vm0.available))
    if (vm0.available - needed_bytes) < floor_bytes:
        rec = {
            "case": "real_ram",
            "track": "B",
            "status": "SKIPPED_SAFETY_FLOOR",
            "avail_gib": round(vm0.available / (1024**3), 2),
            "needed_gib": round(needed_bytes / (1024**3), 2),
            "min_avail_floor_gib": args.ram_min_avail_gib,
        }
        print(f"  [{rec['status']}] {rec}", flush=True)
        return rec

    stack = start_stack(tag="track_b_ram", run_dir=run_dir, with_workers=True)
    alloc_proc: subprocess.Popen[Any] | None = None
    agent_proc: subprocess.Popen[Any] | None = None
    db_path: Path = stack["db_path"]
    swap0 = psutil.swap_memory().used
    swap_delta_limit = 256 * 1024 * 1024

    def kill_alloc() -> None:
        nonlocal alloc_proc
        if alloc_proc is None:
            return
        try:
            if alloc_proc.poll() is None and alloc_proc.stdin:
                alloc_proc.stdin.write("quit\n")
                alloc_proc.stdin.flush()
                alloc_proc.wait(timeout=3.0)
        except Exception:
            pass
        stop_proc(alloc_proc)
        alloc_proc = None

    try:
        agent_fh = open(stack["logs"] / "agent.log", "w", encoding="utf-8")
        stack["fhs"].append(agent_fh)
        agent_env = dict(stack["env"])
        agent_proc = subprocess.Popen(
            [sys.executable, "-u", "agent.py", "--url", stack["api_url"], "--device-id", "laptop-01", "--token-name", "laptop-agent", "--interval", "2.0"],
            cwd=str(BASE_DIR),
            env=agent_env,
            stdout=agent_fh,
            stderr=subprocess.STDOUT,
        )
        stack["procs"].append(agent_proc)
        base = wait_for_healthy_agent(db_path)

        alloc_proc = subprocess.Popen(
            [sys.executable, "-u", "-c", RAM_ALLOC_CODE],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        chunks_allocated = 0
        peak_ram = base["ram"]
        while True:
            vm = psutil.virtual_memory()
            swap_delta = max(0, psutil.swap_memory().used - swap0)
            if vm.percent > peak_ram:
                peak_ram = vm.percent
            if vm.percent >= 87.5:
                break
            if vm.available <= floor_bytes:
                raise RuntimeError(f"RAM_GUARD_ABORT: avail={vm.available / (1024**3):.2f}GiB <= floor {args.ram_min_avail_gib}GiB")
            if swap_delta > swap_delta_limit:
                raise RuntimeError(f"RAM_GUARD_ABORT: swap_delta={swap_delta / (1024**2):.1f}MiB > 256MiB")
            assert alloc_proc.stdin and alloc_proc.stdout
            alloc_proc.stdin.write("grow\n")
            alloc_proc.stdin.flush()
            ack = alloc_proc.stdout.readline().strip()
            if not ack.startswith("OK"):
                raise RuntimeError(f"allocator exited unexpectedly: {ack!r}")
            chunks_allocated += 1

        def ram_guard() -> None:
            nonlocal peak_ram
            vm = psutil.virtual_memory()
            if vm.percent > peak_ram:
                peak_ram = vm.percent
            swap_delta = max(0, psutil.swap_memory().used - swap0)
            if vm.available <= (floor_bytes - 128 * 1024 * 1024):
                raise RuntimeError(f"RAM_GUARD_ABORT: avail={vm.available / (1024**3):.2f}GiB")
            if swap_delta > swap_delta_limit:
                raise RuntimeError(f"RAM_GUARD_ABORT: swap_delta={swap_delta / (1024**2):.1f}MiB")

        tk_open = wait_ticket_status(db_path, "ram", "OPEN", 30.0, poll_cb=ram_guard)
        kill_alloc()
        if tk_open is None:
            raise RuntimeError(f"ram ticket did not OPEN within 30s (peak_ram={peak_ram:.1f}%)")
        tid = int(tk_open["id"])
        print(f"  opened ticket_id={tid} chunks={chunks_allocated} peak_ram={peak_ram:.1f}%", flush=True)

        tk_rec = wait_ticket_status(db_path, "ram", "RECOVERED", 30.0)
        if tk_rec is None:
            raise RuntimeError("ram ticket did not reach RECOVERED within 30s")

        expected = ["OPENED", "RECOVERED"]
        wait_smtp_sent(db_path, tid, len(expected))
        seq = get_ticket_state_seq(db_path, tid)
        smtp = check_outbox_and_smtp(db_path, stack["inbox_path"], tid, expected, "system", "laptop-01", "ram")
        ok = (seq == expected) and smtp["ok"]
        rec = {
            "case": "real_ram",
            "track": "B",
            "status": "PASS" if ok else "FAIL",
            "baseline": base,
            "chunks_128mib": chunks_allocated,
            "peak_ram_pct": round(peak_ram, 1),
            "ticket_id": tid,
            "state_seq": seq,
            "smtp": smtp,
            "note": "recurrence covered deterministically in Track A",
        }
    except Exception as exc:
        msg = str(exc)
        st = "ABORTED_SAFETY_GUARD" if "RAM_GUARD_ABORT" in msg else "FAIL"
        rec = {"case": "real_ram", "track": "B", "status": st, "error": msg}
    finally:
        kill_alloc()
        stop_proc(agent_proc)
        teardown_stack(stack)
    print(f"  [{rec['status']}] real_ram {rec.get('error', '')}", flush=True)
    return rec


def run_real_disk(run_dir: Path, args: argparse.Namespace) -> dict[str, Any]:
    print("\n=== TRACK B: REAL DEDICATED-MOUNT DISK WORKLOAD ===", flush=True)
    if not args.disk_mount:
        rec = {
            "case": "real_disk",
            "track": "B",
            "status": "SKIPPED_NO_DEDICATED_MOUNT",
            "note": "pass --disk-mount pointing to a dedicated <= 2 GiB mounted test filesystem",
        }
        print(f"  [{rec['status']}] {rec['note']}", flush=True)
        return rec

    mnt = Path(args.disk_mount).resolve()
    if not mnt.exists() or not mnt.is_dir() or not os.path.ismount(mnt):
        raise SystemExit(f"--disk-mount '{mnt}' is not an active mountpoint")
    dev_mnt = os.stat(mnt).st_dev
    for forbidden in (Path("/"), Path("/tmp"), Path.home()):
        if dev_mnt == os.stat(forbidden).st_dev:
            raise SystemExit(f"refusing to write filler onto same filesystem as {forbidden}")
    du0 = psutil.disk_usage(str(mnt))
    if du0.total > 2 * 1024**3:
        raise SystemExit(f"refusing --disk-mount larger than 2 GiB (total={du0.total / (1024**3):.2f} GiB)")

    filler = mnt / ".aiops_validation_filler.bin"
    stack = start_stack(tag="track_b_disk", run_dir=run_dir, with_workers=True)
    agent_proc: subprocess.Popen[Any] | None = None
    db_path: Path = stack["db_path"]

    def fill_to_93() -> float:
        block = b"\x55" * (1024 * 1024)
        with open(filler, "wb") as fh:
            while True:
                pct = psutil.disk_usage(str(mnt)).percent
                if pct >= 93.0 or pct >= 98.0:
                    fh.flush()
                    return pct
                try:
                    fh.write(block)
                    fh.flush()
                except OSError:
                    return psutil.disk_usage(str(mnt)).percent

    def remove_filler() -> None:
        try:
            if filler.exists():
                filler.unlink()
        except OSError:
            pass

    try:
        agent_fh = open(stack["logs"] / "agent.log", "w", encoding="utf-8")
        stack["fhs"].append(agent_fh)
        agent_proc = subprocess.Popen(
            [
                sys.executable, "-u", "agent.py",
                "--url", stack["api_url"],
                "--device-id", "laptop-01",
                "--token-name", "laptop-agent",
                "--disk-path", str(mnt),
                "--interval", "2.0",
            ],
            cwd=str(BASE_DIR),
            env=dict(stack["env"]),
            stdout=agent_fh,
            stderr=subprocess.STDOUT,
        )
        stack["procs"].append(agent_proc)
        base = wait_for_healthy_agent(db_path)

        peak1 = fill_to_93()
        tk_open = wait_ticket_status(db_path, "disk", "OPEN", 25.0)
        remove_filler()
        if tk_open is None:
            raise RuntimeError(f"disk ticket did not OPEN within 25s (peak_disk={peak1:.1f}%)")
        tid = int(tk_open["id"])
        print(f"  opened ticket_id={tid} peak_disk={peak1:.1f}%", flush=True)

        tk_rec1 = wait_ticket_status(db_path, "disk", "RECOVERED", 25.0)
        if tk_rec1 is None:
            raise RuntimeError("disk ticket did not reach RECOVERED #1 within 25s")
        expected = ["OPENED", "RECOVERED"]

        if not args.no_real_recurrence:
            fill_to_93()
            tk_reopen = wait_ticket_status(db_path, "disk", "OPEN", 20.0)
            remove_filler()
            if tk_reopen is None or int(tk_reopen["id"]) != tid:
                raise RuntimeError("disk recurrence did not reopen same ticket within 20s")
            tk_rec2 = wait_ticket_status(db_path, "disk", "RECOVERED", 25.0)
            if tk_rec2 is None:
                raise RuntimeError("disk ticket did not reach RECOVERED #2 within 25s")
            expected = ["OPENED", "RECOVERED", "REOPENED", "RECOVERED"]

        wait_smtp_sent(db_path, tid, len(expected))
        seq = get_ticket_state_seq(db_path, tid)
        smtp = check_outbox_and_smtp(db_path, stack["inbox_path"], tid, expected, "system", "laptop-01", "disk")
        ok = (seq == expected) and smtp["ok"]
        rec = {
            "case": "real_disk",
            "track": "B",
            "status": "PASS" if ok else "FAIL",
            "mount": str(mnt),
            "mount_total_mib": round(du0.total / (1024**2), 1),
            "baseline": base,
            "peak_disk_pct": round(peak1, 1),
            "ticket_id": tid,
            "state_seq": seq,
            "smtp": smtp,
        }
    except Exception as exc:
        rec = {"case": "real_disk", "track": "B", "status": "FAIL", "error": str(exc)}
    finally:
        remove_filler()
        stop_proc(agent_proc)
        teardown_stack(stack)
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


def main() -> int:
    ap = argparse.ArgumentParser(description="Milestone 2b CPU/RAM/disk/thermal validation harness")
    ap.add_argument("--track", choices=("synth", "cpu", "ram", "disk", "all"), default="synth")
    ap.add_argument("--check-compat", action="store_true")
    ap.add_argument("--cpu-workers", type=int, default=11)
    ap.add_argument("--cpu-burst-max-s", type=float, default=30.0)
    ap.add_argument("--temp-abort-c", type=float, default=78.0)
    ap.add_argument("--ram-min-avail-gib", type=float, default=1.6)
    ap.add_argument("--disk-mount", default="")
    ap.add_argument("--no-real-recurrence", action="store_true")
    args = ap.parse_args()

    if check_compat() != 0:
        return 1
    if args.check_compat:
        return 0

    utc_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = f"p74e_resources_{utc_tag}_{uuid.uuid4().hex[:8]}"
    run_dir = RUNS_DIR / run_id
    run_dir.mkdir(parents=True, exist_ok=False)

    hashes_before = {name: sha256_file(BASE_DIR / name) for name in CORE_FILES}
    monitor_db_before = sha256_file(MONITOR_DB_PATH)
    prior_p74 = sorted(d.name for d in RUNS_DIR.glob("p74*") if d.is_dir() and d.name != run_id)

    results: list[dict[str, Any]] = []
    if args.track in ("synth", "all"):
        results.extend(run_track_a(run_dir))
    if args.track in ("cpu", "all"):
        results.append(run_real_cpu(run_dir, args))
    if args.track in ("ram", "all"):
        results.append(run_real_ram(run_dir, args))
    if args.track in ("disk", "all"):
        results.append(run_real_disk(run_dir, args))

    hashes_after = {name: sha256_file(BASE_DIR / name) for name in CORE_FILES}
    monitor_db_after = sha256_file(MONITOR_DB_PATH)
    core_unchanged = hashes_before == hashes_after
    db_unchanged = monitor_db_before == monitor_db_after

    failed = [r for r in results if r["status"] not in ("PASS", "SKIPPED_NO_DEDICATED_MOUNT", "SKIPPED_SAFETY_FLOOR")]
    skipped = [r for r in results if r["status"].startswith("SKIPPED_")]
    overall = "FAIL" if (failed or not core_unchanged or not db_unchanged) else "PASS"

    summary = {
        "run_id": run_id,
        "track": args.track,
        "overall": overall,
        "core_files_unchanged": core_unchanged,
        "monitor_db_unchanged": db_unchanged,
        "counts": {
            "total": len(results),
            "passed": sum(1 for r in results if r["status"] == "PASS"),
            "skipped": len(skipped),
            "failed_or_aborted": len(failed),
        },
        "deferred_items": [
            "ds18b20_disconnect (awaiting prewired DATA-line switch)",
            "pi4-01 integration (awaiting Raspberry Pi delivery)",
            "fan integration (awaiting delivery)",
        ],
        "prior_p74_count": len(prior_p74),
        "results": results,
    }
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    with open(run_dir / "results.jsonl", "w", encoding="utf-8") as fh:
        for r in results:
            fh.write(json.dumps(r) + "\n")

    print(f"\n[p74e] run_dir={run_dir}")
    print(f"[p74e] overall={overall} counts={summary['counts']} core_unchanged={core_unchanged} monitor_db_unchanged={db_unchanged}")
    return 0 if overall == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
