#!/usr/bin/env python3
"""Minimal single-command lifecycle manager for the Milestone 5 laptop + ESP32 demo.

Uses only the Python standard library and verified service CLI flags/env vars.
Never modifies core modules, thresholds, data/monitor.db, or experiments/.
Never reads, parses, prints, or logs config/tokens.json.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import math
import os
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

ROOT = Path(__file__).resolve().parent
DEMO_DB = ROOT / "data" / "demo_milestone5.db"
TOKENS_FILE = ROOT / "config" / "tokens.json"
RUNTIME_DIR = ROOT / "logs" / "milestone5"
LOCK_FILE = RUNTIME_DIR / "lifecycle.lock"
STATE_FILE = RUNTIME_DIR / "state.json"
FAULT_FILE = RUNTIME_DIR / "demo_fault.mode"
DEMO_TARGET_DB = RUNTIME_DIR / "demo_target.db"
SMTP_INBOX = RUNTIME_DIR / "mock_smtp_inbox.jsonl"

DEFAULT_SERIAL_PORT = (
    "/dev/serial/by-id/"
    "usb-Silicon_Labs_CP2102_USB_to_UART_Bridge_Controller_0001-if00-port0"
)
SERIAL_BAUD = 115200
INGEST_URL = "http://127.0.0.1:5000"
DEMO_TARGET_URL = "http://127.0.0.1:8080"
DASHBOARD_URL = "http://127.0.0.1:5050"
DEFAULT_DEVICE = "laptop-01"
HW_DEVICE = "esp32-01"

MAX_FRESH_AGE_S = 15.0  # matches evaluator.py default --max-sample-age
INITIAL_SAMPLE_TIMEOUT_S = 18.0
CLOCK_SKEW_TOL_S = 2.0

FAULT_MODE_MAP: dict[str, tuple[str, str]] = {
    "web": ("web_fail", f"{DEMO_TARGET_URL}/"),
    "api": ("api_fail", f"{DEMO_TARGET_URL}/api/health/live"),
    "db": ("db_fail", f"{DEMO_TARGET_URL}/api/health/db"),
}
HEALTH_CHECK_URLS: tuple[str, ...] = (
    f"{DEMO_TARGET_URL}/",
    f"{DEMO_TARGET_URL}/api/health/live",
    f"{DEMO_TARGET_URL}/api/health/db",
)

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class _StartupInterrupted(BaseException):
    pass


class _LockBusy(Exception):
    pass


@dataclass(frozen=True)
class ServiceSpec:
    name: str
    script: str
    args: tuple[str, ...]
    env_overrides: dict[str, str]
    port: int | None = None
    health_url: str | None = None
    health_timeout_s: float = 12.0
    worker_settle_s: float = 0.8
    optional_hardware: bool = False
    label: str = ""


def _build_specs(serial_port: str) -> list[ServiceSpec]:
    db_str = str(DEMO_DB)
    return [
        ServiceSpec(
            name="mock_smtp",
            script="mock_smtp.py",
            args=(
                "--host", "127.0.0.1",
                "--port", "1025",
                "--inbox", str(SMTP_INBOX),
            ),
            env_overrides={},
            port=1025,
            health_timeout_s=8.0,
            label="mock SMTP sink",
        ),
        ServiceSpec(
            name="demo_target",
            script="demo_target.py",
            args=(),
            env_overrides={
                "AIOPS_DEMO_HOST": "127.0.0.1",
                "AIOPS_DEMO_PORT": "8080",
                "AIOPS_DEMO_DB": str(DEMO_TARGET_DB),
                "AIOPS_DEMO_FAULT_FILE": str(FAULT_FILE),
            },
            port=8080,
            health_url=f"{DEMO_TARGET_URL}/api/health/live",
            health_timeout_s=10.0,
            label="SIMULATED_SERVICE web/API/DB target",
        ),
        ServiceSpec(
            name="ingest_api",
            script="ingest_api.py",
            args=(),
            env_overrides={
                "AIOPS_BIND_HOST": "127.0.0.1",
                "AIOPS_PORT": "5000",
                "AIOPS_DB_PATH": db_str,
                "AIOPS_TOKENS_FILE": str(TOKENS_FILE),
            },
            port=5000,
            health_url=f"{INGEST_URL}/healthz",
            health_timeout_s=12.0,
            label="ingest & operator API (isolated DB)",
        ),
        ServiceSpec(
            name="evaluator",
            script="evaluator.py",
            args=("--db", db_str),
            env_overrides={"AIOPS_DB_PATH": db_str},
            worker_settle_s=0.8,
            label="evaluator (default thresholds untouched)",
        ),
        ServiceSpec(
            name="notifier",
            script="notifier.py",
            args=(
                "--db", db_str,
                "--smtp-host", "127.0.0.1",
                "--smtp-port", "1025",
                "--tls-mode", "none",
            ),
            env_overrides={
                "AIOPS_DB_PATH": db_str,
                "AIOPS_SMTP_HOST": "127.0.0.1",
                "AIOPS_SMTP_PORT": "1025",
                "AIOPS_SMTP_TLS": "none",
            },
            worker_settle_s=0.8,
            label="notifier (mock SMTP)",
        ),
        ServiceSpec(
            name="dashboard",
            script="dashboard.py",
            args=(
                "--db-path", db_str,
                "--api-url", INGEST_URL,
                "--data-mode", "live",
                "--default-device", DEFAULT_DEVICE,
                "--host", "127.0.0.1",
                "--port", "5050",
                "--refresh-ms", "3000",
            ),
            env_overrides={
                "AIOPS_DB_PATH": db_str,
                "AIOPS_INGEST_API_URL": INGEST_URL,
                "AIOPS_DATA_MODE": "live",
                "AIOPS_DEFAULT_DEVICE": DEFAULT_DEVICE,
                "AIOPS_DASHBOARD_HOST": "127.0.0.1",
                "AIOPS_DASHBOARD_PORT": "5050",
            },
            port=5050,
            health_url=f"{DASHBOARD_URL}/healthz",
            health_timeout_s=12.0,
            label="dashboard (live mode + OLS baseline, fail-closed closure)",
        ),
        ServiceSpec(
            name="agent",
            script="agent.py",
            args=(
                "--url", INGEST_URL,
                "--device-id", DEFAULT_DEVICE,
                "--token-name", "laptop-agent",
                "--disk-path", "/",
                "--interval", "2.0",
            ),
            env_overrides={},
            worker_settle_s=0.8,
            label="REAL laptop OS telemetry",
        ),
        ServiceSpec(
            name="probe_runner",
            script="probe_runner.py",
            args=(
                "--url", INGEST_URL,
                "--device-id", DEFAULT_DEVICE,
                "--token-name", "probe-runner",
                "--web-url", f"{DEMO_TARGET_URL}/",
                "--api-url", f"{DEMO_TARGET_URL}/api/health/live",
                "--db-url", f"{DEMO_TARGET_URL}/api/health/db",
                "--interval", "5.0",
            ),
            env_overrides={},
            worker_settle_s=0.8,
            label="probe runner (targeting SIMULATED_SERVICE)",
        ),
        ServiceSpec(
            name="serial_bridge",
            script="serial_bridge.py",
            args=(
                "--port", serial_port,
                "--baud", str(SERIAL_BAUD),
                "--url", INGEST_URL,
                "--device-id", HW_DEVICE,
                "--token-name", "esp32-bridge",
                "--interval", "2.0",
            ),
            env_overrides={},
            worker_settle_s=1.2,
            optional_hardware=True,
            label="REAL ESP32 DS18B20 telemetry",
        ),
    ]


@contextlib.contextmanager
def _lifecycle_lock() -> Iterator[None]:
    """Acquire a non-blocking exclusive flock without unlinking the lock file."""
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(LOCK_FILE), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise _LockBusy(
                f"Another demo_stack lifecycle operation holds {LOCK_FILE}."
            ) from exc
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def _is_lock_held() -> bool:
    if not LOCK_FILE.exists():
        return False
    fd = os.open(str(LOCK_FILE), os.O_RDONLY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    except OSError:
        return False
    finally:
        os.close(fd)


def _is_finite_number(val: Any) -> bool:
    return (
        not isinstance(val, bool)
        and isinstance(val, (int, float))
        and math.isfinite(val)
    )


def _sanitized_env(overrides: dict[str, str]) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("AIOPS_") and not k.startswith("P74D_SERIAL_DIAG")
    }
    env["PYTHONUNBUFFERED"] = "1"
    env.update(overrides)
    return env


def _write_text_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _load_state() -> dict[str, Any]:
    if not STATE_FILE.exists():
        return {"services": {}, "hardware_monitoring": {"status": "UNKNOWN"}}
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("services", {})
            data.setdefault("hardware_monitoring", {"status": "UNKNOWN"})
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {"services": {}, "hardware_monitoring": {"status": "UNKNOWN"}}


def _save_state(state: dict[str, Any]) -> None:
    _write_text_atomic(STATE_FILE, json.dumps(state, indent=2, sort_keys=True) + "\n")


def _pid_file(name: str) -> Path:
    return RUNTIME_DIR / f"{name}.pid"


def _log_file(name: str) -> Path:
    return RUNTIME_DIR / f"{name}.log"


def _proc_stat_fields(pid: int) -> list[str] | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        rparen = raw.rfind(")")
        if rparen == -1:
            return None
        fields = raw[rparen + 2 :].split()
        return fields if len(fields) >= 20 else None
    except OSError:
        return None


def _read_proc_identity(pid: int) -> tuple[str | None, int | None]:
    """Return (start_ticks, pgid) only if /proc stat and os.getpgid agree."""
    fields = _proc_stat_fields(pid)
    if fields is None:
        return None, None
    ticks = fields[19] if fields[19].isdigit() else None
    try:
        stat_pgid = int(fields[2])
        os_pgid = os.getpgid(pid)
    except (OSError, ValueError):
        return None, None
    if stat_pgid != os_pgid or os_pgid <= 1:
        return None, None
    return ticks, os_pgid


def _pid_alive(pid: int) -> bool:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    fields = _proc_stat_fields(pid)
    return fields is None or fields[0] != "Z"


def _pid_matches_script(pid: int, script_name: str) -> bool:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False
    expected_path = ROOT / script_name
    expected_str = str(expected_path)
    try:
        expected_resolved = str(expected_path.resolve())
    except OSError:
        return False
    parts = [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]
    for tok in parts:
        if tok == expected_str or tok == expected_resolved:
            return True
        if Path(tok).name == script_name:
            try:
                if str(Path(tok).resolve()) == expected_resolved:
                    return True
            except OSError:
                pass
    return False


def _verify_entry_identity(
    entry: Any, expected_script: str | None = None
) -> tuple[bool, str]:
    """Fail closed unless pid, pgid, start_ticks, and script path all verify."""
    if not isinstance(entry, dict):
        return False, "missing_entry"
    pid = entry.get("pid")
    pgid = entry.get("pgid")
    script = entry.get("script")
    recorded_ticks = entry.get("start_ticks")

    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
        return False, "invalid_pid"
    if isinstance(pgid, bool) or not isinstance(pgid, int) or pgid != pid:
        return False, "invalid_pgid"
    if not isinstance(script, str) or not script:
        return False, "missing_script"
    if expected_script is not None and script != expected_script:
        return False, "script_mismatch"
    if not isinstance(recorded_ticks, str) or not recorded_ticks.isdigit():
        return False, "missing_start_ticks"
    if not _pid_alive(pid):
        return False, "not_alive"

    current_ticks, current_pgid = _read_proc_identity(pid)
    if current_ticks is None or current_pgid is None:
        return False, "proc_identity_unreadable"
    if current_ticks != recorded_ticks:
        return False, "start_ticks_mismatch"
    if current_pgid != pgid:
        return False, "pgid_mismatch"
    if not _pid_matches_script(pid, script):
        return False, "cmdline_script_mismatch"
    return True, "ok"


def _is_port_listening(port: int, host: str = "127.0.0.1") -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.3):
            return True
    except OSError:
        return False


def _http_get(
    url: str, timeout_s: float = 1.5, max_bytes: int = 2048
) -> tuple[bool, int | None, str]:
    try:
        req = urllib.request.Request(url, method="GET")
        with _NO_PROXY_OPENER.open(req, timeout=timeout_s) as resp:
            code = int(getattr(resp, "status", None) or resp.getcode())
            body = resp.read(max_bytes).decode("utf-8", errors="replace")
            return (200 <= code < 300), code, body
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(512).decode("utf-8", errors="replace")
            code = int(exc.code)
        finally:
            exc.close()
        return False, code, body
    except OSError as exc:
        return False, None, str(exc)


def _check_serial(serial_port: str) -> tuple[bool, str]:
    p = Path(serial_port)
    if not p.exists():
        return False, f"serial path missing: {serial_port}"
    try:
        resolved = p.resolve(strict=True)
        st = os.stat(resolved)
    except OSError as exc:
        return False, f"cannot stat {serial_port}: {exc}"
    if not stat.S_ISCHR(st.st_mode):
        return False, f"not a character device: {resolved}"
    if not os.access(resolved, os.R_OK | os.W_OK):
        return False, f"permission denied on {resolved} (check dialout group)"
    return True, f"{serial_port} -> {resolved}"


def _stop_entry(
    name: str,
    entry: Any,
    timeout_s: float = 5.0,
    proc: subprocess.Popen[bytes] | None = None,
) -> tuple[bool, str]:
    """Stop a verified tracked process group. Preserve metadata on any failure."""
    pf = _pid_file(name)
    if entry is None:
        if pf.exists():
            return False, f"untracked_pid_file_preserved ({pf})"
        return True, "already_stopped"

    if not isinstance(entry, dict):
        return False, "invalid_tracking_entry_preserved"

    pid = entry.get("pid")
    pgid = entry.get("pgid")
    script = entry.get("script")
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
        return False, "invalid_pid_metadata_preserved"

    if proc is not None:
        proc.poll()
    if not _pid_alive(pid):
        pf.unlink(missing_ok=True)
        return True, "already_exited"

    ok, reason = _verify_entry_identity(entry, script if isinstance(script, str) else None)
    if not ok:
        return False, f"refused_unverified_pid_{pid}:{reason} (metadata preserved)"

    try:
        os.killpg(int(pgid), signal.SIGTERM)
    except ProcessLookupError:
        if proc is not None:
            proc.poll()
        if not _pid_alive(pid):
            pf.unlink(missing_ok=True)
            return True, f"stopped_pid_{pid}"
        return False, f"pgid_lookup_failed_pid_{pid} (metadata preserved)"
    except PermissionError:
        return False, f"permission_denied_pid_{pid} (metadata preserved)"

    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc is not None:
            proc.poll()
        if not _pid_alive(pid):
            pf.unlink(missing_ok=True)
            return True, f"stopped_pid_{pid}"
        time.sleep(0.1)

    ok_kill, reason_kill = _verify_entry_identity(
        entry, script if isinstance(script, str) else None
    )
    if not ok_kill:
        return False, (
            f"refused_sigkill_unverified_pid_{pid}:{reason_kill} (metadata preserved)"
        )

    try:
        os.killpg(int(pgid), signal.SIGKILL)
    except ProcessLookupError:
        if proc is not None:
            proc.poll()
        if not _pid_alive(pid):
            pf.unlink(missing_ok=True)
            return True, f"killed_pid_{pid}"
        return False, f"pgid_lookup_failed_sigkill_pid_{pid} (metadata preserved)"
    except PermissionError:
        return False, f"permission_denied_sigkill_pid_{pid} (metadata preserved)"

    kill_deadline = time.monotonic() + 2.0
    while time.monotonic() < kill_deadline:
        if proc is not None:
            proc.poll()
        if not _pid_alive(pid):
            pf.unlink(missing_ok=True)
            return True, f"killed_pid_{pid}"
        time.sleep(0.1)
    return False, f"still_alive_pid_{pid} (metadata preserved)"


def _wait_for_service(spec: ServiceSpec, proc: subprocess.Popen[bytes]) -> tuple[bool, str]:
    timeout = (
        spec.health_timeout_s
        if (spec.port or spec.health_url)
        else spec.worker_settle_s
    )
    deadline = time.monotonic() + timeout
    while True:
        rc = proc.poll()
        if rc is not None:
            return False, f"exited early with code {rc} (see logs/milestone5/{spec.name}.log)"
        if spec.health_url:
            ok, code, _ = _http_get(spec.health_url, timeout_s=1.0)
            if ok:
                return True, f"http {code} ok"
        elif spec.port is not None:
            if _is_port_listening(spec.port):
                return True, f"tcp 127.0.0.1:{spec.port} listening"
        elif time.monotonic() >= deadline:
            return True, "running"

        if time.monotonic() >= deadline:
            if spec.health_url:
                return False, f"timed out waiting for {spec.health_url}"
            return False, f"timed out waiting for 127.0.0.1:{spec.port}"
        time.sleep(0.2)


def _tail_log(name: str, lines: int = 8) -> str:
    lf = _log_file(name)
    if not lf.exists():
        return ""
    try:
        content = lf.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(f"    {line}" for line in content[-lines:])
    except OSError:
        return ""


def _open_demo_db_ro() -> sqlite3.Connection:
    uri = f"{DEMO_DB.resolve().as_uri()}?mode=ro"
    return sqlite3.connect(uri, uri=True, timeout=2.0)


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    rows = conn.execute(f'PRAGMA table_info("{table}")').fetchall()
    return {str(r[1]) for r in rows}


def _check_fresh_ts(ts: Any, started_at: float | None, now: float) -> tuple[bool, str]:
    if not _is_finite_number(ts):
        return False, "invalid received_at"
    age = now - float(ts)
    if age < -CLOCK_SKEW_TOL_S:
        return False, f"future timestamp (age={age:.1f}s)"
    if started_at is not None and float(ts) < started_at:
        return False, f"sample predates current startup (age={age:.1f}s)"
    if age > MAX_FRESH_AGE_S:
        return False, f"stale sample (age={age:.1f}s > {MAX_FRESH_AGE_S:.0f}s)"
    return True, f"age={age:.1f}s"


def _verify_fresh_telemetry(state: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Verify fresh current-startup laptop, probe_cycles, and ESP32 samples read-only."""
    services = state.get("services", {}) if isinstance(state.get("services"), dict) else {}

    def _svc_info(name: str, script: str) -> tuple[bool, float | None]:
        entry = services.get(name)
        ok, _ = _verify_entry_identity(entry, script)
        st = entry.get("started_at") if isinstance(entry, dict) else None
        return ok, (float(st) if _is_finite_number(st) else None)

    agent_running, agent_started = _svc_info("agent", "agent.py")
    probe_running, probe_started = _svc_info("probe_runner", "probe_runner.py")
    hw_running, hw_started = _svc_info("serial_bridge", "serial_bridge.py")

    results: dict[str, dict[str, Any]] = {
        "laptop": {"ok": False, "status": "UNVERIFIED", "detail": "agent not running", "running": agent_running},
        "probe_cycles": {"ok": False, "status": "UNVERIFIED", "detail": "probe_runner not running", "running": probe_running},
        "hardware": {"ok": False, "status": "DEGRADED", "detail": "serial_bridge not running", "running": hw_running},
    }

    if not DEMO_DB.exists():
        for k in ("laptop", "probe_cycles"):
            if results[k]["running"]:
                results[k]["detail"] = "demo DB not created yet"
        if hw_running:
            results["hardware"]["detail"] = "demo DB not created yet"
        return results

    now = time.time()
    try:
        conn = _open_demo_db_ro()
        try:
            tables = {
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }

            if agent_running:
                if "telemetry" not in tables:
                    results["laptop"]["detail"] = "telemetry table missing"
                else:
                    row = conn.execute(
                        "SELECT received_at, cpu, ram, disk, temp FROM telemetry "
                        "WHERE device_id = ? ORDER BY received_at DESC LIMIT 1",
                        (DEFAULT_DEVICE,),
                    ).fetchone()
                    if row is None:
                        results["laptop"]["detail"] = f"no telemetry rows for {DEFAULT_DEVICE}"
                    else:
                        ts, cpu, ram, disk, temp = row
                        ts_ok, ts_detail = _check_fresh_ts(ts, agent_started, now)
                        vals_ok = (
                            _is_finite_number(cpu)
                            and _is_finite_number(ram)
                            and _is_finite_number(disk)
                        )
                        if ts_ok and vals_ok:
                            results["laptop"] = {
                                "ok": True,
                                "status": "FRESH",
                                "detail": f"cpu={cpu} ram={ram} disk={disk} temp={temp} ({ts_detail})",
                                "running": True,
                                "received_at": float(ts),
                            }
                        else:
                            reason = ts_detail if not ts_ok else "non-numeric cpu/ram/disk"
                            results["laptop"]["detail"] = reason

            if probe_running:
                if "probe_cycles" not in tables:
                    results["probe_cycles"]["detail"] = "probe_cycles table missing"
                else:
                    cols = _table_columns(conn, "probe_cycles")
                    opt_cols = [
                        c for c in ("web_status", "web_http", "api_status", "db_status")
                        if c in cols
                    ]
                    sel = ", ".join(["received_at", *opt_cols])
                    row = conn.execute(
                        f'SELECT {sel} FROM "probe_cycles" '
                        "WHERE device_id = ? ORDER BY received_at DESC LIMIT 1",
                        (DEFAULT_DEVICE,),
                    ).fetchone()
                    if row is None:
                        results["probe_cycles"]["detail"] = (
                            f"no probe_cycles rows for {DEFAULT_DEVICE}"
                        )
                    else:
                        ts = row[0]
                        meta = " ".join(
                            f"{c}={v}" for c, v in zip(opt_cols, row[1:])
                        )
                        ts_ok, ts_detail = _check_fresh_ts(ts, probe_started, now)
                        if ts_ok:
                            results["probe_cycles"] = {
                                "ok": True,
                                "status": "FRESH",
                                "detail": f"{meta} ({ts_detail})".strip(),
                                "running": True,
                                "received_at": float(ts),
                            }
                        else:
                            results["probe_cycles"]["detail"] = ts_detail

            if hw_running:
                if "hardware_telemetry" not in tables:
                    results["hardware"]["detail"] = "hardware_telemetry table missing"
                else:
                    row = conn.execute(
                        "SELECT received_at, target_device_id, sensor_ok, raw_status, surface "
                        "FROM hardware_telemetry WHERE device_id = ? "
                        "ORDER BY received_at DESC LIMIT 1",
                        (HW_DEVICE,),
                    ).fetchone()
                    if row is None:
                        results["hardware"]["detail"] = (
                            f"no hardware_telemetry rows for {HW_DEVICE}"
                        )
                    else:
                        ts, tgt, sensor_ok, raw_status, surface = row
                        ts_ok, ts_detail = _check_fresh_ts(ts, hw_started, now)
                        if tgt != DEFAULT_DEVICE:
                            results["hardware"]["detail"] = (
                                f"unexpected target_device_id={tgt!r} (expected {DEFAULT_DEVICE!r})"
                            )
                        elif not ts_ok:
                            results["hardware"]["detail"] = ts_detail
                        elif sensor_ok != 1 or raw_status != "ok" or not _is_finite_number(surface):
                            results["hardware"]["detail"] = (
                                f"invalid/disconnected sensor sample "
                                f"(sensor_ok={sensor_ok}, raw_status={raw_status!r}, surface={surface!r})"
                            )
                        else:
                            results["hardware"] = {
                                "ok": True,
                                "status": "ACTIVE",
                                "detail": f"{HW_DEVICE}->{tgt} surface={surface} ({ts_detail})",
                                "running": True,
                                "received_at": float(ts),
                            }
        finally:
            conn.close()
    except sqlite3.Error as exc:
        msg = f"read-only DB query failed: {exc}"
        for k in ("laptop", "probe_cycles", "hardware"):
            if results[k]["running"]:
                results[k]["detail"] = msg
    return results


def _read_db_summary() -> list[str]:
    if not DEMO_DB.exists():
        return [f"DB: {DEMO_DB} (not created yet)"]
    lines = [f"DB: {DEMO_DB} ({DEMO_DB.stat().st_size} bytes, read-only inspection)"]
    try:
        conn = _open_demo_db_ro()
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            known = (
                "telemetry",
                "hardware_telemetry",
                "probe_cycles",
                "tickets",
                "notification_outbox",
            )
            counts = []
            for tbl in known:
                if tbl in tables:
                    cnt = conn.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()[0]
                    counts.append(f"{tbl}={cnt}")
            if counts:
                lines.append("  counts: " + ", ".join(counts))

            if "tickets" in tables:
                trows = conn.execute(
                    "SELECT id, device_id, category, status, owner "
                    "FROM tickets ORDER BY id DESC LIMIT 5"
                ).fetchall()
                if trows:
                    lines.append("  recent_tickets:")
                    for tid, dev, cat, st, owner in trows:
                        lines.append(
                            f"    #{tid} [{st}] dev={dev} category={cat} owner={owner}"
                        )
        finally:
            conn.close()
    except sqlite3.Error as exc:
        lines.append(f"  (read-only query unavailable: {exc})")
    return lines


def _print_smtp_summary() -> None:
    if not SMTP_INBOX.exists():
        print(f"SMTP inbox: {SMTP_INBOX} (0 messages; file not created yet)")
        return
    try:
        entries = [
            ln
            for ln in SMTP_INBOX.read_text(encoding="utf-8", errors="replace").splitlines()
            if ln.strip()
        ]
        print(f"SMTP inbox: {SMTP_INBOX} ({len(entries)} message(s))")
        if entries:
            try:
                last = json.loads(entries[-1])
                if isinstance(last, dict):
                    keys = sorted(
                        k
                        for k in last.keys()
                        if k in ("ts", "time", "mail_from", "rcpt_to", "subject", "to")
                    )
                    preview = ", ".join(f"{k}={last[k]!r}" for k in keys)
                    if preview:
                        print(f"  latest: {preview}")
            except json.JSONDecodeError:
                pass
    except OSError as exc:
        print(f"SMTP inbox: error reading {SMTP_INBOX}: {exc}")


def _print_prediction_summary() -> None:
    ok, code, body = _http_get(
        f"{DASHBOARD_URL}/api/dashboard?device={DEFAULT_DEVICE}&window=1h",
        timeout_s=1.5,
        max_bytes=131072,
    )
    if not ok:
        print(f"Predictions ({DEFAULT_DEVICE}): dashboard API unavailable ({code or body})")
        return
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        print("Predictions: invalid JSON from /api/dashboard")
        return
    pred = data.get("predictions") if isinstance(data, dict) else None
    if not isinstance(pred, dict):
        print("Predictions: missing payload")
        return
    thr = pred.get("thresholds") if isinstance(pred.get("thresholds"), dict) else {}
    print(
        f"Predictions ({DEFAULT_DEVICE}): available={pred.get('available')} "
        f"model={pred.get('model_id')} "
        f"thresholds={thr.get('verification_status', 'UNKNOWN')}"
    )
    metrics = pred.get("metrics") if isinstance(pred.get("metrics"), dict) else {}
    for key in ("cpu", "ram", "disk", "cpu_temp", "surface_temp"):
        m = metrics.get(key)
        if not isinstance(m, dict):
            continue
        print(
            f"  {key:<13} status={m.get('status')} trend={m.get('trend')} "
            f"eta_kind={m.get('eta_display_kind')} eta_s={m.get('display_eta_s')}"
        )


def _cmd_start_locked(args: argparse.Namespace) -> int:
    if not TOKENS_FILE.is_file():
        print(f"ERROR: Missing required token file: {TOKENS_FILE}", file=sys.stderr)
        return 1

    RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    DEMO_DB.parent.mkdir(parents=True, exist_ok=True)

    specs = _build_specs(args.serial_port)
    state = _load_state()
    db_existed = DEMO_DB.exists()

    print(
        f"Isolated DB: {DEMO_DB} "
        f"({'REUSING EXISTING — not deleted/reset' if db_existed else 'NEW — will be initialized'})"
    )
    print(f"Runtime dir: {RUNTIME_DIR}")
    print(f"SIMULATED_SERVICE fault file: {FAULT_FILE}")
    if FAULT_FILE.exists():
        active = FAULT_FILE.read_text(encoding="utf-8", errors="replace").strip()
        print(
            f"WARNING: Existing fault file detected ({active!r}); "
            "run `python demo_stack.py recover` for a clean healthy start."
        )
    print(f"Mock SMTP inbox: {SMTP_INBOX}")

    serial_ok, serial_detail = _check_serial(args.serial_port)
    if serial_ok:
        print(f"ESP32 serial: AVAILABLE ({serial_detail})")
    else:
        print(f"ESP32 serial: DEGRADED_HARDWARE_MONITORING ({serial_detail})")

    # Refuse to overwrite live entries whose identity cannot be verified,
    # and refuse to launch onto ports occupied by untracked processes.
    conflicts: list[str] = []
    for spec in specs:
        existing = state["services"].get(spec.name)
        existing_verified = False
        if existing is not None:
            existing_verified, reason = _verify_entry_identity(existing, spec.script)
            if not existing_verified and isinstance(existing, dict):
                old_pid = existing.get("pid")
                if _pid_alive(old_pid):
                    conflicts.append(
                        f"  - {spec.name}: existing tracked pid={old_pid} is alive but "
                        f"unverified ({reason}); metadata preserved"
                    )
                    continue
        if spec.port is not None and not existing_verified and _is_port_listening(spec.port):
            conflicts.append(
                f"  - {spec.name} ({spec.script}): 127.0.0.1:{spec.port} "
                "occupied by an untracked process"
            )
    if conflicts:
        print("ABORT: Startup conflict(s) detected; nothing started or killed:", file=sys.stderr)
        for line in conflicts:
            print(line, file=sys.stderr)
        return 2

    def _on_sig(signum: int, _frame: Any) -> None:
        raise _StartupInterrupted(f"received signal {signum}")

    prev_int = signal.signal(signal.SIGINT, _on_sig)
    prev_term = signal.signal(signal.SIGTERM, _on_sig)
    newly_started: list[str] = []
    live_procs: dict[str, subprocess.Popen[bytes]] = {}
    hw_running = False

    try:
        for spec in specs:
            existing = state["services"].get(spec.name)
            existing_ok, _ = _verify_entry_identity(existing, spec.script)
            if existing_ok:
                print(f"[SKIP]  {spec.name:<14} already running (pid={existing['pid']})")
                if spec.optional_hardware:
                    hw_running = True
                continue

            if spec.optional_hardware and not serial_ok:
                state["hardware_monitoring"] = {
                    "status": "DEGRADED",
                    "detail": serial_detail,
                    "checked_at": time.time(),
                }
                _save_state(state)
                print(
                    f"[WARN]  {spec.name:<14} skipped — DEGRADED hardware monitoring "
                    f"({serial_detail})"
                )
                continue

            lf = _log_file(spec.name)
            env = _sanitized_env(spec.env_overrides)
            cmd = [sys.executable, str(ROOT / spec.script), *spec.args]
            launch_ts = time.time()
            with lf.open("ab") as log_fh:
                log_fh.write(
                    f"\n--- milestone5 start {time.strftime('%Y-%m-%d %H:%M:%S')} cmd={cmd!r} ---\n".encode(
                        "utf-8"
                    )
                )
                log_fh.flush()
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(ROOT),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=log_fh,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                    close_fds=True,
                )

            start_ticks, pgid = _read_proc_identity(proc.pid)
            entry: dict[str, Any] = {
                "pid": proc.pid,
                "pgid": pgid,
                "script": spec.script,
                "start_ticks": start_ticks or "",
                "port": spec.port,
                "started_at": launch_ts,
                "label": spec.label,
            }
            state["services"][spec.name] = entry
            _write_text_atomic(_pid_file(spec.name), f"{proc.pid}\n")
            _save_state(state)
            newly_started.append(spec.name)
            live_procs[spec.name] = proc

            if start_ticks is None or pgid is None:
                rc = proc.poll()
                if rc is not None:
                    _pid_file(spec.name).unlink(missing_ok=True)
                    state["services"].pop(spec.name, None)
                    newly_started.remove(spec.name)
                    _save_state(state)
                    msg = f"exited immediately with code {rc} (see logs/milestone5/{spec.name}.log)"
                else:
                    msg = (
                        f"could not capture verified start_ticks/pgid for pid={proc.pid} "
                        "(metadata preserved; refusing to signal)"
                    )
                if spec.optional_hardware:
                    print(f"[WARN]  {spec.name:<14} DEGRADED — {msg}")
                    state["hardware_monitoring"] = {
                        "status": "DEGRADED",
                        "detail": msg,
                        "checked_at": time.time(),
                    }
                    _save_state(state)
                    continue
                raise RuntimeError(f"{spec.name}: {msg}")

            ok, detail = _wait_for_service(spec, proc)
            if not ok:
                tail = _tail_log(spec.name)
                if spec.optional_hardware:
                    print(f"[WARN]  {spec.name:<14} failed — DEGRADED hardware monitoring: {detail}")
                    if tail:
                        print(tail)
                    stopped_ok, stop_msg = _stop_entry(spec.name, entry, proc=proc)
                    if stopped_ok:
                        state["services"].pop(spec.name, None)
                        newly_started.remove(spec.name)
                    else:
                        print(f"    stop note: {stop_msg}")
                    state["hardware_monitoring"] = {
                        "status": "DEGRADED",
                        "detail": detail,
                        "checked_at": time.time(),
                    }
                    _save_state(state)
                    continue
                raise RuntimeError(f"{spec.name} failed readiness check: {detail}\n{tail}")

            if spec.optional_hardware:
                hw_running = True
                state["hardware_monitoring"] = {
                    "status": "DEGRADED",
                    "detail": "awaiting fresh valid ESP32 sample from current startup",
                    "checked_at": time.time(),
                }
                _save_state(state)
            print(f"[OK]    {spec.name:<14} pid={proc.pid:<7} ({detail}) — {spec.label}")

        # Verify fresh live telemetry from the current startup before reporting ACTIVE/ready.
        print(
            f"\nVerifying fresh current-startup samples "
            f"(up to {INITIAL_SAMPLE_TIMEOUT_S:.0f}s, max age {MAX_FRESH_AGE_S:.0f}s)..."
        )
        deadline = time.monotonic() + INITIAL_SAMPLE_TIMEOUT_S
        while True:
            checks = _verify_fresh_telemetry(state)
            laptop_ok = checks["laptop"]["ok"]
            probe_ok = checks["probe_cycles"]["ok"]
            hw_ok = checks["hardware"]["ok"]
            hw_running = checks["hardware"]["running"]
            all_running = checks["laptop"]["running"] and checks["probe_cycles"]["running"]
            if (laptop_ok and probe_ok and (not hw_running or hw_ok)) or not all_running:
                break
            if time.monotonic() >= deadline:
                break
            time.sleep(0.5)

    except (Exception, _StartupInterrupted, KeyboardInterrupt) as exc:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        print(f"\nSTARTUP FAILED: {exc}", file=sys.stderr)
        if newly_started:
            print("Rolling back newly started tracked processes in reverse order...", file=sys.stderr)
            for name in reversed(newly_started):
                stopped_ok, res = _stop_entry(
                    name, state["services"].get(name), proc=live_procs.get(name)
                )
                if stopped_ok:
                    state["services"].pop(name, None)
                print(f"  [ROLLBACK] {name}: {res}", file=sys.stderr)
            _save_state(state)
        return 1
    finally:
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)

    if checks["hardware"]["ok"]:
        state["hardware_monitoring"] = {
            "status": "ACTIVE",
            "detail": checks["hardware"]["detail"],
            "verified_at": time.time(),
            "sample_received_at": checks["hardware"].get("received_at"),
        }
    else:
        state["hardware_monitoring"] = {
            "status": "DEGRADED",
            "detail": checks["hardware"]["detail"],
            "checked_at": time.time(),
        }
    _save_state(state)

    for key, label in (
        ("laptop", "laptop telemetry (REAL)"),
        ("probe_cycles", "probe_cycles (SIMULATED_SERVICE)"),
        ("hardware", "hardware_monitoring (REAL ESP32)"),
    ):
        c = checks[key]
        tag = "[OK]  " if c["ok"] else "[WARN]"
        print(f"{tag}  {label:<32} {c['status']} — {c['detail']}")

    if not checks["laptop"]["ok"] or not checks["probe_cycles"]["ok"]:
        print(
            "\nStack started with UNVERIFIED telemetry/probe checks; inspect logs under "
            f"{RUNTIME_DIR} or run `python demo_stack.py stop`.",
            file=sys.stderr,
        )
        return 1

    print("\nStack ready:")
    print(f"  Dashboard (live + OLS baseline): {DASHBOARD_URL}")
    print(f"  Ingest / operator API:           {INGEST_URL}/healthz")
    print(f"  SIMULATED_SERVICE target:        {DEMO_TARGET_URL}/")
    print(f"  Hardware monitoring:             {state['hardware_monitoring']['status']}")
    return 0


def cmd_start(args: argparse.Namespace) -> int:
    try:
        with _lifecycle_lock():
            return _cmd_start_locked(args)
    except _LockBusy as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3


def cmd_status(args: argparse.Namespace) -> int:
    if _is_lock_held():
        print(f"Lifecycle lock: HELD by another command ({LOCK_FILE})")

    specs = _build_specs(args.serial_port)
    state = _load_state()
    serial_ok, serial_detail = _check_serial(args.serial_port)
    print(f"ESP32 serial check: {'AVAILABLE' if serial_ok else 'DEGRADED'} ({serial_detail})")

    print("\nServices:")
    for spec in specs:
        entry = state["services"].get(spec.name)
        ok, reason = _verify_entry_identity(entry, spec.script)
        if ok:
            extra = f"port={spec.port}" if spec.port else "worker"
            print(f"  [RUNNING]    {spec.name:<14} pid={entry['pid']:<7} {extra:<10} {spec.label}")
        elif isinstance(entry, dict) and _pid_alive(entry.get("pid")):
            print(
                f"  [UNVERIFIED] {spec.name:<14} pid={entry.get('pid')} "
                f"reason={reason}"
            )
        elif spec.port is not None and _is_port_listening(spec.port):
            print(f"  [OCCUPIED_UNTRACKED] {spec.name:<14} port={spec.port}")
        elif isinstance(entry, dict):
            print(f"  [EXITED]     {spec.name:<14} last_pid={entry.get('pid')}")
        else:
            print(f"  [STOPPED]    {spec.name:<14}")

    checks = _verify_fresh_telemetry(state)
    print("\nLive Telemetry Verification (current startup, max age 15s):")
    print(f"  laptop telemetry (REAL):         {checks['laptop']['status']} — {checks['laptop']['detail']}")
    print(f"  probe_cycles (SIMULATED):        {checks['probe_cycles']['status']} — {checks['probe_cycles']['detail']}")
    print(f"  hardware_monitoring (ESP32):     {checks['hardware']['status']} — {checks['hardware']['detail']}")

    print(f"\nSIMULATED_SERVICE fault file ({FAULT_FILE}):", end=" ")
    if FAULT_FILE.exists():
        print(f"ACTIVE -> {FAULT_FILE.read_text(encoding='utf-8', errors='replace').strip()!r}")
    else:
        print("absent (healthy)")

    _print_smtp_summary()

    ok, code, body = _http_get(f"{DASHBOARD_URL}/healthz", timeout_s=1.0)
    if ok:
        print(f"Dashboard /healthz ({code}): {body.strip()}")
    else:
        print(f"Dashboard /healthz: unreachable ({code or body})")

    print()
    for line in _read_db_summary():
        print(line)
    print()
    _print_prediction_summary()
    return 0


def _cmd_stop_locked(args: argparse.Namespace) -> int:
    specs = _build_specs(args.serial_port)
    state = _load_state()
    order = [spec.name for spec in reversed(specs)]
    for name in list(state["services"].keys()):
        if name not in order:
            order.append(name)

    any_issue = False
    for name in order:
        entry = state["services"].get(name)
        stopped_ok, res = _stop_entry(name, entry)
        if stopped_ok:
            state["services"].pop(name, None)
        else:
            any_issue = True
        print(f"[STOP]  {name:<14} {res}")

    if "serial_bridge" not in state["services"]:
        state["hardware_monitoring"] = {
            "status": "STOPPED",
            "checked_at": time.time(),
        }

    if RUNTIME_DIR.exists():
        _save_state(state)
    print(f"Preserved DB/logs/inbox under {DEMO_DB.parent} and {RUNTIME_DIR}")
    return 1 if any_issue else 0


def cmd_stop(args: argparse.Namespace) -> int:
    try:
        with _lifecycle_lock():
            return _cmd_stop_locked(args)
    except _LockBusy as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3


def _cmd_fault_locked(args: argparse.Namespace) -> int:
    cli_mode = args.mode.strip().lower()
    if cli_mode not in FAULT_MODE_MAP:
        allowed = ", ".join(FAULT_MODE_MAP)
        print(
            f"ERROR: Unsupported fault mode {args.mode!r}. Allowed: {allowed}.",
            file=sys.stderr,
        )
        return 1

    target_mode, probe_url = FAULT_MODE_MAP[cli_mode]
    _write_text_atomic(FAULT_FILE, target_mode + "\n")
    print(
        f"SIMULATED_SERVICE fault written to {FAULT_FILE}: "
        f"{cli_mode!r} -> {target_mode!r}"
    )
    print("Scope: only demo_target.py (127.0.0.1:8080) is affected; laptop & ESP32 telemetry stay real.")

    deadline = time.monotonic() + 2.0
    last_code: int | None = None
    last_body = ""
    while True:
        _, last_code, last_body = _http_get(probe_url, timeout_s=2.0)
        if last_code == 503:
            print(f"Verified fault injection: {probe_url} -> HTTP 503 ({target_mode})")
            return 0
        if time.monotonic() >= deadline:
            break
        time.sleep(0.2)

    print(
        f"ERROR: Expected HTTP 503 from {probe_url} after injecting {target_mode!r}, "
        f"got {last_code if last_code is not None else last_body}. "
        "Run `python demo_stack.py recover` to clear the fault file if needed.",
        file=sys.stderr,
    )
    return 1


def cmd_fault(args: argparse.Namespace) -> int:
    try:
        with _lifecycle_lock():
            return _cmd_fault_locked(args)
    except _LockBusy as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3


def _cmd_recover_locked(_args: argparse.Namespace) -> int:
    if FAULT_FILE.exists():
        FAULT_FILE.unlink()
        print(f"SIMULATED_SERVICE fault file removed ({FAULT_FILE}).")
    else:
        print(f"SIMULATED_SERVICE fault file already absent ({FAULT_FILE}).")

    state = _load_state()
    entry = state["services"].get("demo_target")
    tracked_running, _ = _verify_entry_identity(entry, "demo_target.py")
    target_running = tracked_running or _is_port_listening(8080)

    if not target_running:
        print(
            "Note: demo_target is not running; fault file cleared, "
            "healthy HTTP response not verified."
        )
        return 0

    deadline = time.monotonic() + 3.0
    last_results: dict[str, tuple[int | None, str]] = {}
    while True:
        all_ok = True
        last_results = {}
        for url in HEALTH_CHECK_URLS:
            _, code, body = _http_get(url, timeout_s=2.0)
            last_results[url] = (code, body)
            if code != 200:
                all_ok = False
        if all_ok:
            for url in HEALTH_CHECK_URLS:
                print(f"Verified healthy: {url} -> HTTP 200")
            return 0
        if time.monotonic() >= deadline:
            break
        time.sleep(0.2)

    print("ERROR: Recovery NOT verified against running demo_target:", file=sys.stderr)
    for url, (code, body) in last_results.items():
        status_txt = f"HTTP {code}" if code is not None else body
        print(f"  - {url} -> {status_txt} (expected HTTP 200)", file=sys.stderr)
    return 1


def cmd_recover(args: argparse.Namespace) -> int:
    try:
        with _lifecycle_lock():
            return _cmd_recover_locked(args)
    except _LockBusy as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Milestone 5 isolated demo stack lifecycle manager"
    )
    ap.add_argument("--serial-port", default=DEFAULT_SERIAL_PORT)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("start", help="Start all demo services safely against data/demo_milestone5.db")
    sub.add_parser("status", help="Show tracked services, freshness checks, DB, fault, SMTP, and predictions")
    sub.add_parser("stop", help="Stop only verified tracked demo processes in reverse order")
    p_fault = sub.add_parser("fault", help="Inject a simulated fault into demo_target.py")
    p_fault.add_argument(
        "mode",
        choices=tuple(FAULT_MODE_MAP.keys()),
        help="Fault target: web (-> web_fail), api (-> api_fail), or db (-> db_fail)",
    )
    sub.add_parser("recover", help="Clear the simulated fault file and verify HTTP 200 recovery")
    args = ap.parse_args()

    dispatch = {
        "start": cmd_start,
        "status": cmd_status,
        "stop": cmd_stop,
        "fault": cmd_fault,
        "recover": cmd_recover,
    }
    return dispatch[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
