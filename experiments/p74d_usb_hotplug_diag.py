"""Standalone Phase 7.4d ESP32 USB hotplug diagnostic.

Isolates post-replug corrupted serial reads without modifying serial_bridge.py,
evaluator.py, parser rules, recovery thresholds, or DB schemas.

Phases (default --mode full):
  A. baseline          - open with timeout=0.5 + reset_input_buffer(), capture termios/holders/valid reads
  B. hotplug_repro     - detect unplug on SerialException/OSError, wait reconnect_delay, reopen, observe
  C. close_reopen_test - controlled ser.close() + reopen (same params) while still corrupt (or --always-test-reopen)
  D. en_reset_test     - optional prompted ESP32 EN/RST press on the SAME open fd (skippable via 'skip')
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import struct
import subprocess
import sys
import termios
import time
from typing import Any
import uuid

import serial

BASE_DIR = Path(__file__).resolve().parent.parent
RUNS_DIR = BASE_DIR / "experiments" / "runs"
MONITOR_DB_PATH = BASE_DIR / "data" / "monitor.db"
SERIAL_BRIDGE_PATH = BASE_DIR / "serial_bridge.py"

DEFAULT_PORT = (
    "/dev/serial/by-id/"
    "usb-Silicon_Labs_CP2102_USB_to_UART_Bridge_Controller_0001-if00-port0"
)
# Read-only copy of serial_bridge.py TEMP_LINE_RE for diagnostic classification only.
TEMP_LINE_RE = re.compile(r"^Temperature:\s*([+-]?\d+(?:\.\d+)?)\s*C\b", re.IGNORECASE)
ROM_BOOT_HINT_RE = re.compile(r"(ets\s+[A-Z][a-z]{2}|rst:0x|boot:0x|configsip:|load:0x)", re.IGNORECASE)
SERIAL_DAEMON_NAMES: frozenset[str] = frozenset({"modemmanager", "brltty"})
SERIAL_TOOL_NAMES: frozenset[str] = frozenset({
    "screen",
    "minicom",
    "picocom",
    "esptool",
    "esptool.py",
    "platformio",
    "pio",
    "putty",
    "cutecom",
    "tio",
    "miniterm",
    "miniterm.py",
    "pyserial-miniterm",
})
SERIAL_TOOL_PY_MODULES: frozenset[str] = frozenset({
    "esptool",
    "serial.tools.miniterm",
    "platformio",
    "pio",
})
LAB_COLLECTOR_SCRIPTS: frozenset[str] = frozenset({"serial_bridge.py", "agent.py"})
PYTHON_EXE_RE = re.compile(r"^python(?:\d+(?:\.\d+)*)?$")
PYTHON_VALUE_FLAGS: frozenset[str] = frozenset({"-W", "-X", "--check-hash-based-pycs"})
SKIP_WRAPPER_EXES: frozenset[str] = frozenset({"ps", "grep", "pgrep", "pkill", "awk", "sed", "cat"})

BAUD_MAP: dict[int, str] = {}
for _name in dir(termios):
    if re.fullmatch(r"B\d+", _name):
        _val = getattr(termios, _name)
        if isinstance(_val, int):
            BAUD_MAP[_val] = _name

IFLAG_NAMES = ("IGNBRK", "BRKINT", "IGNPAR", "PARMRK", "INPCK", "ISTRIP", "INLCR", "IGNCR", "ICRNL", "IUCLC", "IXON", "IXANY", "IXOFF", "IMAXBEL", "IUTF8")
OFLAG_NAMES = ("OPOST", "OLCUC", "ONLCR", "OCRNL", "ONOCR", "ONLRET", "OFILL", "OFDEL")
CFLAG_NAMES = ("CSTOPB", "CREAD", "PARENB", "PARODD", "HUPCL", "CLOCAL", "CRTSCTS")
LFLAG_NAMES = ("ISIG", "ICANON", "XCASE", "ECHO", "ECHOE", "ECHOK", "ECHONL", "NOFLSH", "TOSTOP", "ECHOCTL", "IEXTEN")
MODEM_BITS = ("TIOCM_LE", "TIOCM_DTR", "TIOCM_RTS", "TIOCM_ST", "TIOCM_SR", "TIOCM_CTS", "TIOCM_CAR", "TIOCM_CD", "TIOCM_RNG", "TIOCM_RI", "TIOCM_DSR")
CSIZE_MAP = {
    getattr(termios, "CS5", 0): "CS5",
    getattr(termios, "CS6", 0): "CS6",
    getattr(termios, "CS7", 0): "CS7",
    getattr(termios, "CS8", 0): "CS8",
}


def sha256_file(path: Path) -> str | None:
    if not path.exists():
        return None
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def append_jsonl(path: Path, obj: dict[str, Any]) -> None:
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(obj, sort_keys=False) + "\n")
        fh.flush()


def _decode_flags(val: int, names: tuple[str, ...]) -> list[str]:
    out: list[str] = []
    for nm in names:
        bit = getattr(termios, nm, 0)
        if bit and (val & bit):
            out.append(nm)
    return out


def _cc_int(cc: list[Any], idx_name: str) -> int | None:
    idx = getattr(termios, idx_name, None)
    if idx is None or idx >= len(cc):
        return None
    v = cc[idx]
    if isinstance(v, int):
        return v
    if isinstance(v, (bytes, bytearray)) and v:
        return int(v[0])
    return None


def inspect_termios(ser: serial.Serial) -> dict[str, Any]:
    fd = ser.fileno()
    try:
        iflag, oflag, cflag, lflag, ispeed, ospeed, cc = termios.tcgetattr(fd)
    except Exception as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}

    csize_mask = getattr(termios, "CSIZE", 0)
    csize = CSIZE_MAP.get(cflag & csize_mask, hex(cflag & csize_mask)) if csize_mask else "unknown"

    modem: dict[str, Any] = {}
    tiocmget = getattr(termios, "TIOCMGET", None)
    if tiocmget is not None:
        try:
            raw_m = fcntl.ioctl(fd, tiocmget, struct.pack("I", 0))
            bits = struct.unpack("I", raw_m)[0]
            modem = {
                "raw_hex": hex(bits),
                "active": [nm for nm in MODEM_BITS if (bits & getattr(termios, nm, 0))],
            }
        except OSError as exc:
            modem = {"error": f"{type(exc).__name__}: {exc}"}

    return {
        "iflag_hex": hex(iflag),
        "iflag_set": _decode_flags(iflag, IFLAG_NAMES),
        "oflag_hex": hex(oflag),
        "oflag_set": _decode_flags(oflag, OFLAG_NAMES),
        "cflag_hex": hex(cflag),
        "csize": csize,
        "cflag_set": _decode_flags(cflag, CFLAG_NAMES),
        "lflag_hex": hex(lflag),
        "lflag_set": _decode_flags(lflag, LFLAG_NAMES),
        "ispeed": BAUD_MAP.get(ispeed, str(ispeed)),
        "ospeed": BAUD_MAP.get(ospeed, str(ospeed)),
        "vmin": _cc_int(cc, "VMIN"),
        "vtime": _cc_int(cc, "VTIME"),
        "pyserial_timeout": ser.timeout,
        "pyserial_baudrate": ser.baudrate,
        "modem": modem,
    }


def diff_termios(base: dict[str, Any], cur: dict[str, Any]) -> dict[str, Any]:
    diffs: dict[str, Any] = {}
    for k in ("iflag_hex", "oflag_hex", "cflag_hex", "csize", "lflag_hex", "ispeed", "ospeed", "vmin", "vtime"):
        if base.get(k) != cur.get(k):
            diffs[k] = {"baseline": base.get(k), "current": cur.get(k)}
    for k in ("iflag_set", "oflag_set", "cflag_set", "lflag_set"):
        b = set(base.get(k) or [])
        c = set(cur.get(k) or [])
        if b != c:
            diffs[k] = {"added": sorted(c - b), "removed": sorted(b - c)}
    bm = (base.get("modem") or {}).get("active")
    cm = (cur.get("modem") or {}).get("active")
    if bm != cm:
        diffs["modem_active"] = {"baseline": bm, "current": cm}
    return diffs


def scan_port_holders(port: str) -> dict[str, Any]:
    real_port = os.path.realpath(port) if os.path.exists(port) else port
    my_pid = os.getpid()
    targets = {port, real_port}
    holders: list[dict[str, Any]] = []
    unreadable_pids = 0

    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == my_pid:
            continue
        fd_dir = entry / "fd"
        try:
            fds = list(fd_dir.iterdir())
        except PermissionError:
            unreadable_pids += 1
            continue
        except OSError:
            continue
        for fd_link in fds:
            try:
                tgt = os.readlink(fd_link)
            except OSError:
                continue
            if tgt in targets or ("ttyUSB" in tgt and os.path.basename(real_port) in tgt):
                cmd = ""
                try:
                    cmd = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
                except OSError:
                    pass
                holders.append({"pid": pid, "fd": fd_link.name, "target": tgt, "cmdline": cmd[:200]})

    holder_pids = {int(h["pid"]) for h in holders}
    competing_procs: list[dict[str, Any]] = []
    try:
        r = subprocess.run(
            ["ps", "-eo", "pid=,ppid=,user=,args="],
            capture_output=True,
            text=True,
            check=False,
            timeout=5.0,
        )
        for ln in r.stdout.splitlines():
            parts = ln.strip().split(None, 3)
            if len(parts) < 4:
                continue
            pid_s, ppid_s, user_s, args_s = parts
            if not pid_s.isdigit():
                continue
            pid_int = int(pid_s)
            if pid_int == my_pid:
                continue
            try:
                tokens = shlex.split(args_s)
            except ValueError:
                tokens = args_s.split()
            if not tokens:
                continue
            try:
                comm = Path(f"/proc/{pid_int}/comm").read_text(encoding="utf-8", errors="replace").strip().lower()
            except OSError:
                comm = ""
            exe_base = os.path.basename(tokens[0]).lower()
            if exe_base in SKIP_WRAPPER_EXES:
                continue

            category: str | None = None
            match_basis: str | None = None
            if comm in SERIAL_DAEMON_NAMES or exe_base in SERIAL_DAEMON_NAMES:
                category = "serial_daemon"
                match_basis = "exact_comm_or_exe"
            elif comm in SERIAL_TOOL_NAMES or exe_base in SERIAL_TOOL_NAMES:
                category = "serial_tool"
                match_basis = "exact_comm_or_exe"
            elif exe_base in LAB_COLLECTOR_SCRIPTS:
                category = "lab_collector"
                match_basis = "exact_exe"
            elif PYTHON_EXE_RE.match(exe_base) or comm.startswith("python"):
                i = 1
                while i < len(tokens):
                    tok = tokens[i]
                    if tok == "-c":
                        break
                    if tok == "-m" and i + 1 < len(tokens):
                        mod = tokens[i + 1].lower()
                        if mod in SERIAL_TOOL_PY_MODULES:
                            category = "serial_tool"
                            match_basis = f"python_module:{mod}"
                        break
                    if tok in PYTHON_VALUE_FLAGS:
                        i += 2
                        continue
                    if tok.startswith("-"):
                        i += 1
                        continue
                    script_base = os.path.basename(tok).lower()
                    if script_base == "p74d_usb_hotplug_diag.py":
                        break
                    if script_base in LAB_COLLECTOR_SCRIPTS:
                        category = "lab_collector"
                        match_basis = f"python_script:{script_base}"
                    elif script_base in SERIAL_TOOL_NAMES:
                        category = "serial_tool"
                        match_basis = f"python_script:{script_base}"
                    break

            if category is not None:
                competing_procs.append({
                    "pid": pid_int,
                    "ppid": int(ppid_s) if ppid_s.isdigit() else None,
                    "user": user_s,
                    "comm": comm or exe_base,
                    "category": category,
                    "match_basis": match_basis,
                    "holds_target_port": pid_int in holder_pids,
                    "cmdline": args_s[:220],
                })
    except Exception as exc:
        competing_procs = [{"error": f"ps_error: {type(exc).__name__}: {exc}"}]

    stat_info: dict[str, Any] = {"exists": os.path.exists(port), "realpath": real_port}
    if os.path.exists(real_port):
        try:
            st = os.stat(real_port)
            stat_info["dev_major"] = os.major(st.st_rdev)
            stat_info["dev_minor"] = os.minor(st.st_rdev)
        except OSError:
            pass

    return {
        "port_stat": stat_info,
        "other_fd_holders": holders,
        "unreadable_proc_dirs": unreadable_pids,
        "competing_processes": competing_procs,
        "competing_match_method": "exact_comm_or_argv_basename_v2",
        "observability_note": (
            f"unreadable_proc_dirs={unreadable_pids}: non-root /proc/<pid>/fd scan cannot rule out "
            "port holders owned by root or other users; a running daemon does not alone prove interference."
        ),
    }


def classify_chunk(raw_bytes: bytes, max_bytes: int) -> dict[str, Any]:
    raw_len = len(raw_bytes)
    sl = raw_bytes[:max_bytes]
    leading_nulls = 0
    for b in raw_bytes:
        if b == 0:
            leading_nulls += 1
        else:
            break
    total_nulls = raw_bytes.count(0)
    printable = sum(1 for b in raw_bytes if (32 <= b <= 126) or b in (9, 10, 13))
    text_raw = raw_bytes.decode("utf-8", errors="replace")
    text = text_raw.strip()
    m = TEMP_LINE_RE.match(text)
    temp_val: float | None = None
    valid_temp = False
    temp_note = "no_temp_match"
    if m:
        temp_val = float(m.group(1))
        if -55.0 <= temp_val <= 125.0 and abs(temp_val - 85.0) > 1e-6 and temp_val > -126.9:
            valid_temp = True
            temp_note = "valid_temp"
        else:
            temp_note = f"sentinel_or_range_{temp_val}"

    if raw_bytes == b"\r\n":
        frame_class = "blank_crlf"
    elif raw_bytes == b"\n":
        frame_class = "blank_lf"
    elif raw_bytes == b"\r":
        frame_class = "blank_cr"
    elif total_nulls == raw_len and raw_len > 0:
        frame_class = "null_only"
    elif total_nulls == 0 and not text and "\ufffd" not in text_raw:
        frame_class = "blank_whitespace"
    elif valid_temp and raw_bytes.endswith(b"\n"):
        frame_class = "valid_nl_temp"
    elif valid_temp:
        frame_class = "valid_no_nl_temp"
    elif m is not None:
        frame_class = "sentinel_or_range_temp"
    else:
        frame_class = "malformed_nonblank"

    return {
        "frame_class": frame_class,
        "raw_len": raw_len,
        "raw_truncated": raw_len > max_bytes,
        "ends_newline": raw_bytes.endswith(b"\n"),
        "ends_crlf": raw_bytes.endswith(b"\r\n"),
        "leading_null_count": leading_nulls,
        "total_null_count": total_nulls,
        "printable_ratio": round(printable / raw_len, 3) if raw_len > 0 else 0.0,
        "raw_hex": sl.hex(),
        "decoded_preview": text[:max_bytes],
        "valid_temp": valid_temp,
        "valid_nl_temp": bool(valid_temp and raw_bytes.endswith(b"\n")),
        "temp_c": temp_val,
        "temp_note": temp_note,
        "rom_boot_hint": bool(ROM_BOOT_HINT_RE.search(text)),
    }


def open_mirror_port(
    port: str,
    baud: int,
    timeout_s: float,
    reset_buf: bool,
) -> tuple[serial.Serial, dict[str, Any]]:
    t_pre = time.time()
    t0 = time.monotonic()
    ser = serial.Serial(port, baud, timeout=timeout_s)
    t_opened = time.monotonic()
    in_wait_before: int | None = None
    in_wait_after: int | None = None
    reset_err: str | None = None
    try:
        in_wait_before = ser.in_waiting
    except (serial.SerialException, OSError):
        pass
    tm_before_reset = inspect_termios(ser)
    if reset_buf:
        try:
            ser.reset_input_buffer()
        except (serial.SerialException, OSError) as exc:
            reset_err = f"{type(exc).__name__}: {exc}"
        try:
            in_wait_after = ser.in_waiting
        except (serial.SerialException, OSError):
            pass
    tm_after_reset = inspect_termios(ser)
    meta = {
        "opened_wall": round(t_pre, 6),
        "open_elapsed_ms": round((t_opened - t0) * 1000.0, 2),
        "open_mono": t_opened,
        "reset_input_buffer_called": reset_buf,
        "reset_input_buffer_error": reset_err,
        "in_waiting_before_reset": in_wait_before,
        "in_waiting_after_reset": in_wait_after,
        "termios_before_reset": tm_before_reset,
        "termios_after_reset": tm_after_reset,
    }
    return ser, meta


def read_phase(
    *,
    phase: str,
    ser: serial.Serial,
    open_mono: float,
    window_s: float,
    valid_target: int,
    max_bytes: int,
    max_events: int,
    events_path: Path,
    stop_on_valid_target: bool = True,
) -> dict[str, Any]:
    deadline = time.monotonic() + window_s
    cumulative_valid_count = 0
    cumulative_valid_nl_count = 0
    valid_no_newline_reads = 0
    consecutive_valid_nl = 0
    max_consecutive_valid_nl = 0
    streak_resets = 0
    non_empty_reads = 0
    empty_timeouts = 0
    corrupt_reads = 0
    rom_boot_hits = 0
    logged_reads = 0
    malformed_extra_logged = 0
    malformed_printed = 0
    omitted_reads = 0
    blank_line_reads = 0
    non_blank_invalid_reads = 0
    frame_class_counts: dict[str, int] = {}
    malformed_samples: list[dict[str, Any]] = []
    consecutive_valid_nl_excl_blank = 0
    max_consecutive_valid_nl_excl_blank = 0
    first_valid_elapsed_s: float | None = None
    first_valid_nl_elapsed_s: float | None = None
    stable_recovery_elapsed_s: float | None = None
    read_error: str | None = None
    lengths_seen: list[int] = []
    null_prefix_reads = 0
    no_newline_reads = 0

    while time.monotonic() < deadline:
        try:
            iw_pre = ser.in_waiting
        except (serial.SerialException, OSError):
            iw_pre = None
        t_r0 = time.monotonic()
        try:
            raw_bytes = ser.readline()
        except (serial.SerialException, OSError) as exc:
            read_error = f"{type(exc).__name__}: {exc}"
            append_jsonl(events_path, {
                "event": "read_error",
                "phase": phase,
                "ts": round(time.time(), 6),
                "elapsed_since_open_s": round(time.monotonic() - open_mono, 4),
                "error": read_error,
            })
            print(f"  [{phase}] READ_ERROR {read_error}", flush=True)
            break
        t_r1 = time.monotonic()
        try:
            iw_post = ser.in_waiting
        except (serial.SerialException, OSError):
            iw_post = None

        if not raw_bytes:
            empty_timeouts += 1
            continue

        non_empty_reads += 1
        info = classify_chunk(raw_bytes, max_bytes)
        lengths_seen.append(info["raw_len"])
        if info["leading_null_count"] > 0:
            null_prefix_reads += 1
        if not info["ends_newline"]:
            no_newline_reads += 1
        if info["rom_boot_hint"]:
            rom_boot_hits += 1

        elapsed_s = round(t_r1 - open_mono, 4)
        fclass = str(info["frame_class"])
        is_blank_line = fclass in ("blank_crlf", "blank_lf", "blank_cr", "blank_whitespace")
        frame_class_counts[fclass] = frame_class_counts.get(fclass, 0) + 1
        if is_blank_line:
            blank_line_reads += 1
        elif not info["valid_nl_temp"]:
            non_blank_invalid_reads += 1
            if len(malformed_samples) < 10:
                malformed_samples.append({
                    "idx": non_empty_reads,
                    "elapsed_since_open_s": elapsed_s,
                    "frame_class": fclass,
                    "raw_len": info["raw_len"],
                    "ends_newline": info["ends_newline"],
                    "leading_null_count": info["leading_null_count"],
                    "raw_hex_preview": info["raw_hex"][:128],
                    "decoded_preview": info["decoded_preview"][:80],
                })

        if info["valid_temp"]:
            cumulative_valid_count += 1
            if first_valid_elapsed_s is None:
                first_valid_elapsed_s = elapsed_s
            if not info["ends_newline"]:
                valid_no_newline_reads += 1

        # Strict gating streak: resets on ANY non-valid_nl_temp read (unchanged policy).
        if info["valid_nl_temp"]:
            cumulative_valid_nl_count += 1
            if first_valid_nl_elapsed_s is None:
                first_valid_nl_elapsed_s = elapsed_s
            consecutive_valid_nl += 1
            if consecutive_valid_nl > max_consecutive_valid_nl:
                max_consecutive_valid_nl = consecutive_valid_nl
            if consecutive_valid_nl >= valid_target and stable_recovery_elapsed_s is None:
                stable_recovery_elapsed_s = elapsed_s
            consecutive_valid_nl_excl_blank += 1
            if consecutive_valid_nl_excl_blank > max_consecutive_valid_nl_excl_blank:
                max_consecutive_valid_nl_excl_blank = consecutive_valid_nl_excl_blank
        else:
            corrupt_reads += 1
            if consecutive_valid_nl > 0:
                streak_resets += 1
            consecutive_valid_nl = 0
            if not is_blank_line:
                consecutive_valid_nl_excl_blank = 0

        via_extra_cap = False
        if logged_reads < max_events:
            logged_reads += 1
            should_log_event = True
        elif (not is_blank_line) and (not info["valid_nl_temp"]) and malformed_extra_logged < 50:
            malformed_extra_logged += 1
            should_log_event = True
            via_extra_cap = True
        else:
            should_log_event = False
            omitted_reads += 1

        if should_log_event:
            append_jsonl(events_path, {
                "event": "read",
                "phase": phase,
                "idx": non_empty_reads,
                "ts": round(time.time(), 6),
                "elapsed_since_open_s": elapsed_s,
                "read_dt_s": round(t_r1 - t_r0, 4),
                "in_waiting_before": iw_pre,
                "in_waiting_after": iw_post,
                "cumulative_valid_any": cumulative_valid_count,
                "cumulative_valid_nl": cumulative_valid_nl_count,
                "consecutive_valid_nl": consecutive_valid_nl,
                "logged_via_extra_malformed_cap": via_extra_cap,
                **info,
            })

        should_print = (
            non_empty_reads <= 12
            or info["valid_temp"]
            or info["rom_boot_hint"]
            or ((not is_blank_line) and (not info["valid_nl_temp"]) and malformed_printed < 20)
            or (non_empty_reads % 500 == 0)
        )
        if should_print:
            if (not is_blank_line) and (not info["valid_nl_temp"]):
                malformed_printed += 1
            preview = info["decoded_preview"][:72].replace("\n", "\\n").replace("\r", "\\r")
            print(
                f"  [{phase} #{non_empty_reads:02d}] +{elapsed_s:6.2f}s dt={t_r1 - t_r0:.3f}s "
                f"cls={fclass} iw={iw_pre}->{iw_post} len={info['raw_len']} nl={info['ends_newline']} "
                f"null0={info['leading_null_count']} pr={info['printable_ratio']:.2f} "
                f"valid_nl={info['valid_nl_temp']} streak={consecutive_valid_nl}/{valid_target} "
                f"cum_nl={cumulative_valid_nl_count} rom={info['rom_boot_hint']} txt={preview!r}",
                flush=True,
            )

        if stop_on_valid_target and consecutive_valid_nl >= valid_target:
            break

    stable_ok = max_consecutive_valid_nl >= valid_target
    return {
        "phase": phase,
        "window_s": window_s,
        "consecutive_target": valid_target,
        "non_empty_reads": non_empty_reads,
        "empty_timeouts": empty_timeouts,
        "cumulative_valid_temp_reads": cumulative_valid_count,
        "cumulative_valid_nl_reads": cumulative_valid_nl_count,
        "valid_no_newline_reads": valid_no_newline_reads,
        "consecutive_valid_nl_max": max_consecutive_valid_nl,
        "consecutive_valid_nl_end": consecutive_valid_nl,
        "streak_resets": streak_resets,
        "corrupt_or_other_reads": corrupt_reads,
        "blank_line_reads": blank_line_reads,
        "non_blank_invalid_reads": non_blank_invalid_reads,
        "frame_class_counts": frame_class_counts,
        "consecutive_valid_nl_excl_blank_diag_only_max": max_consecutive_valid_nl_excl_blank,
        "malformed_extra_logged": malformed_extra_logged,
        "malformed_samples_first_10": malformed_samples,
        "null_prefix_reads": null_prefix_reads,
        "no_newline_reads": no_newline_reads,
        "rom_boot_hint_reads": rom_boot_hits,
        "first_valid_elapsed_s": first_valid_elapsed_s,
        "first_valid_nl_elapsed_s": first_valid_nl_elapsed_s,
        "stable_recovery_elapsed_s": stable_recovery_elapsed_s,
        "stable_recovery_achieved": stable_ok,
        "reached_valid_target": stable_ok,
        "lengths_first_20": lengths_seen[:20],
        "logged_reads": logged_reads,
        "omitted_reads": omitted_reads,
        "read_error": read_error,
    }


def close_safe(ser: serial.Serial | None, phase: str, events_path: Path) -> None:
    if ser is None:
        return
    err: str | None = None
    try:
        ser.close()
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"
    append_jsonl(events_path, {
        "event": "port_close",
        "phase": phase,
        "ts": round(time.time(), 6),
        "close_error": err,
    })


def main() -> int:
    ap = argparse.ArgumentParser(description="Standalone ESP32 USB hotplug & termios diagnostic")
    ap.add_argument("--mode", choices=("full", "en-reset-only"), default="full")
    ap.add_argument("--port", default=DEFAULT_PORT)
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--timeout", type=float, default=0.5)
    ap.add_argument("--reconnect-delay", type=float, default=1.5, help="1.5s matches p74d_hw_pilot.py; use 2.0 for serial_bridge default")
    ap.add_argument("--disconnect-hold-s", type=float, default=30.0, help="Target USB unplug hold duration matching original failed experiment")
    ap.add_argument("--reopen-delay", type=float, default=0.5)
    ap.add_argument("--baseline-window", type=float, default=20.0)
    ap.add_argument("--repro-window", type=float, default=25.0)
    ap.add_argument("--test-window", type=float, default=20.0)
    ap.add_argument("--valid-target", type=int, default=5, help="Consecutive valid newline-terminated readings required (>= 5)")
    ap.add_argument("--max-bytes", type=int, default=256)
    ap.add_argument("--max-events-per-phase", type=int, default=200)
    ap.add_argument("--always-test-reopen", action="store_true")
    ap.add_argument("--always-test-en-reset", action="store_true")
    ap.add_argument("--skip-en-reset", action="store_true")
    args = ap.parse_args()
    if args.valid_target < 5:
        raise SystemExit("--valid-target must be >= 5 (stable recovery requires 5 consecutive valid newline-terminated readings)")
    if args.disconnect_hold_s < 0:
        raise SystemExit("--disconnect-hold-s must be >= 0")

    utc_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = f"p74d_serial_hotplug_diag_{utc_tag}_{uuid.uuid4().hex[:8]}"
    run_dir = RUNS_DIR / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    events_path = run_dir / "events.jsonl"
    summary_path = run_dir / "summary.json"
    manifest_path = run_dir / "manifest.json"

    hashes_before = {
        "serial_bridge.py": sha256_file(SERIAL_BRIDGE_PATH),
        "data/monitor.db": sha256_file(MONITOR_DB_PATH),
        "p74d_usb_hotplug_diag.py": sha256_file(Path(__file__).resolve()),
    }
    prior_runs = sorted(p.name for p in RUNS_DIR.glob("p74*") if p.is_dir() and p.name != run_id)

    summary: dict[str, Any] = {
        "run_id": run_id,
        "mode": args.mode,
        "params": vars(args),
        "phases": {},
        "termios_diffs_vs_baseline": {},
        "holders": {},
        "aborted": False,
        "abort_reason": None,
        "prior_p74_dirs": prior_runs,
    }

    ser: serial.Serial | None = None
    baseline_tm: dict[str, Any] | None = None
    open_mono = time.monotonic()

    print(f"[diag] run_id={run_id}", flush=True)
    print(
        f"[diag] port={args.port} baud={args.baud} timeout={args.timeout}s "
        f"reconnect_delay={args.reconnect_delay}s disconnect_hold_s={args.disconnect_hold_s}s "
        f"consecutive_target={args.valid_target}",
        flush=True,
    )
    print(f"[diag] serial_bridge_sha256={hashes_before['serial_bridge.py']}", flush=True)

    try:
        # ---- Phase A: Baseline ----
        print("\n=== PHASE A: BASELINE OPEN & TERMIOS SNAPSHOT ===", flush=True)
        summary["holders"]["pre_open"] = scan_port_holders(args.port)
        print(
            f"  holders_pre_open={summary['holders']['pre_open']['other_fd_holders']} "
            f"competing={summary['holders']['pre_open']['competing_processes']}",
            flush=True,
        )
        ser, meta_a = open_mirror_port(args.port, args.baud, args.timeout, reset_buf=True)
        open_mono = meta_a["open_mono"]
        baseline_tm = meta_a["termios_after_reset"]
        append_jsonl(events_path, {"event": "port_open", "phase": "baseline", **{k: v for k, v in meta_a.items() if k != "open_mono"}})
        print(
            f"  termios baseline: ispeed={baseline_tm.get('ispeed')} ospeed={baseline_tm.get('ospeed')} "
            f"csize={baseline_tm.get('csize')} cflag={baseline_tm.get('cflag_set')} "
            f"lflag={baseline_tm.get('lflag_set')} iflag={baseline_tm.get('iflag_set')} "
            f"oflag={baseline_tm.get('oflag_set')} modem={(baseline_tm.get('modem') or {}).get('active')} "
            f"iw_reset={meta_a['in_waiting_before_reset']}->{meta_a['in_waiting_after_reset']}",
            flush=True,
        )
        summary["phases"]["baseline_open"] = {k: v for k, v in meta_a.items() if k != "open_mono"}
        summary["phases"]["baseline_read"] = read_phase(
            phase="baseline",
            ser=ser,
            open_mono=open_mono,
            window_s=args.baseline_window,
            valid_target=args.valid_target,
            max_bytes=args.max_bytes,
            max_events=args.max_events_per_phase,
            events_path=events_path,
        )
        br = summary["phases"]["baseline_read"]
        if not br["stable_recovery_achieved"]:
            reason = (
                f"baseline_failed: consecutive_valid_nl_max={br['consecutive_valid_nl_max']}/{args.valid_target} "
                f"(cumulative_valid_nl={br['cumulative_valid_nl_reads']}, "
                f"cumulative_valid_any={br['cumulative_valid_temp_reads']})"
            )
            summary["aborted"] = True
            summary["abort_reason"] = reason
            append_jsonl(events_path, {
                "event": "diagnostic_aborted",
                "phase": "baseline",
                "ts": round(time.time(), 6),
                "reason": reason,
            })
            print(f"\n  [ABORT] {reason}", flush=True)
            return 2

        need_reopen = False
        need_en_reset = False

        if args.mode == "full":
            # ---- Phase B: Hotplug reproduction ----
            print(f"\n=== PHASE B: HOTPLUG REPRODUCTION (TARGET UNPLUG HOLD={args.disconnect_hold_s:.1f}s) ===", flush=True)
            ans = input(
                f"  >> Press ENTER, then unplug ESP32 USB and KEEP IT UNPLUGGED until the replug cue "
                f"({args.disconnect_hold_s:.1f}s) appears (or type 'abort'): "
            )
            if ans.strip().lower() == "abort":
                summary["aborted"] = True
                summary["abort_reason"] = "operator_aborted_before_unplug"
                return 1
            unplug_prompt_wall = time.time()
            append_jsonl(events_path, {"event": "operator_ready_for_unplug", "ts": round(unplug_prompt_wall, 6)})
            print("  waiting up to 60s to detect SerialException/OSError from unplug...", flush=True)

            disc_detected = False
            disc_mono = 0.0
            disc_deadline = time.monotonic() + 60.0
            while time.monotonic() < disc_deadline:
                try:
                    raw_b = ser.readline()
                    if raw_b:
                        info = classify_chunk(raw_b, args.max_bytes)
                        append_jsonl(events_path, {"event": "pre_unplug_read", "ts": round(time.time(), 6), **info})
                except (serial.SerialException, OSError) as exc:
                    disc_detected = True
                    disc_mono = time.monotonic()
                    append_jsonl(events_path, {
                        "event": "disconnect_detected",
                        "ts": round(time.time(), 6),
                        "error": f"{type(exc).__name__}: {exc}",
                    })
                    print(f"  [disconnect] {type(exc).__name__}: {exc}", flush=True)
                    break

            if not disc_detected:
                print("  [error] no USB disconnect detected within 60s", flush=True)
                summary["phases"]["hotplug_repro"] = {"disconnect_detected": False}
                return 1

            close_safe(ser, "hotplug_disconnect", events_path)
            ser = None
            replug_prompted = args.disconnect_hold_s <= 0.0
            reopen_attempts = 0
            reopen_deadline = disc_mono + max(60.0, args.disconnect_hold_s + 60.0)
            meta_b: dict[str, Any] | None = None

            def _wait_with_cue(wait_s: float) -> None:
                nonlocal replug_prompted
                end_w = time.monotonic() + wait_s
                while time.monotonic() < end_w:
                    elapsed_disc = time.monotonic() - disc_mono
                    if not replug_prompted and elapsed_disc >= args.disconnect_hold_s:
                        replug_prompted = True
                        append_jsonl(events_path, {
                            "event": "replug_cue_shown",
                            "ts": round(time.time(), 6),
                            "elapsed_since_disconnect_s": round(elapsed_disc, 3),
                            "target_disconnect_hold_s": args.disconnect_hold_s,
                        })
                        print(
                            f"\n  >>> TARGET DISCONNECT HOLD REACHED "
                            f"({elapsed_disc:.1f}s >= {args.disconnect_hold_s:.1f}s) — "
                            f"REPLUG ESP32 USB NOW <<<\n",
                            flush=True,
                        )
                    rem = end_w - time.monotonic()
                    if rem > 0:
                        time.sleep(min(0.2, rem))

            _wait_with_cue(args.reconnect_delay)
            print(
                f"  retrying open every {args.reconnect_delay}s (mirroring serial_bridge.py) "
                f"target_hold={args.disconnect_hold_s:.1f}s...",
                flush=True,
            )
            while time.monotonic() < reopen_deadline:
                reopen_attempts += 1
                try:
                    ser, meta_b = open_mirror_port(args.port, args.baud, args.timeout, reset_buf=True)
                    open_mono = meta_b["open_mono"]
                    print(
                        f"  [reopened] attempt={reopen_attempts} "
                        f"downtime_s={open_mono - disc_mono:.2f}s "
                        f"target_hold={args.disconnect_hold_s:.1f}s "
                        f"iw_reset={meta_b['in_waiting_before_reset']}->{meta_b['in_waiting_after_reset']}",
                        flush=True,
                    )
                    break
                except (serial.SerialException, OSError) as exc:
                    elapsed_disc = time.monotonic() - disc_mono
                    append_jsonl(events_path, {
                        "event": "reopen_error",
                        "attempt": reopen_attempts,
                        "ts": round(time.time(), 6),
                        "elapsed_since_disconnect_s": round(elapsed_disc, 3),
                        "error": f"{type(exc).__name__}: {exc}",
                    })
                    print(
                        f"  [unplugged {elapsed_disc:.1f}s/{args.disconnect_hold_s:.1f}s "
                        f"attempt {reopen_attempts}] {type(exc).__name__}: {exc}",
                        flush=True,
                    )
                    _wait_with_cue(args.reconnect_delay)

            if ser is None or meta_b is None:
                print(
                    f"  [error] failed to reopen serial port before deadline "
                    f"(target_hold={args.disconnect_hold_s:.1f}s)",
                    flush=True,
                )
                summary["phases"]["hotplug_repro"] = {
                    "disconnect_detected": True,
                    "reopened": False,
                    "target_disconnect_hold_s": args.disconnect_hold_s,
                }
                return 1

            actual_downtime_s = round(open_mono - disc_mono, 3)
            comparable_hold_met = (
                (actual_downtime_s >= args.disconnect_hold_s * 0.9)
                if args.disconnect_hold_s > 0
                else None
            )
            if comparable_hold_met is False:
                print(
                    f"  [WARN] early replug: downtime_s={actual_downtime_s:.2f}s is below 90% of "
                    f"target_hold={args.disconnect_hold_s:.1f}s; a short hotplug alone does not establish resolution.",
                    flush=True,
                )

            holders_b = scan_port_holders(args.port)
            summary["holders"]["after_replug_open"] = holders_b
            diff_b = diff_termios(baseline_tm, meta_b["termios_after_reset"])
            summary["termios_diffs_vs_baseline"]["hotplug_repro"] = diff_b
            append_jsonl(events_path, {
                "event": "port_open",
                "phase": "hotplug_repro",
                "reopen_attempts": reopen_attempts,
                "downtime_s": round(open_mono - disc_mono, 3),
                "termios_diff_vs_baseline": diff_b,
                "holders": holders_b,
                **{k: v for k, v in meta_b.items() if k != "open_mono"},
            })
            print(f"  termios_diff_vs_baseline={diff_b}", flush=True)
            print(
                f"  holders_after_replug={holders_b['other_fd_holders']} "
                f"stat={holders_b['port_stat']} "
                f"competing={holders_b['competing_processes']}",
                flush=True,
            )

            res_b = read_phase(
                phase="hotplug_repro",
                ser=ser,
                open_mono=open_mono,
                window_s=args.repro_window,
                valid_target=args.valid_target,
                max_bytes=args.max_bytes,
                max_events=args.max_events_per_phase,
                events_path=events_path,
            )
            summary["phases"]["hotplug_repro"] = {
                "disconnect_detected": True,
                "reopened": True,
                "reopen_attempts": reopen_attempts,
                "target_disconnect_hold_s": args.disconnect_hold_s,
                "downtime_s": actual_downtime_s,
                "comparable_hold_met": comparable_hold_met,
                "open_meta": {k: v for k, v in meta_b.items() if k != "open_mono"},
                "read": res_b,
            }
            need_reopen = args.always_test_reopen or (not res_b["stable_recovery_achieved"])

            # ---- Phase C: Controlled close & reopen ----
            if need_reopen:
                print("\n=== PHASE C: CONTROLLED CLOSE & REOPEN (NO USB UNPLUG, NO EN PRESS) ===", flush=True)
                print(
                    "  [note] A pyserial close/reopen may toggle DTR/RTS depending on HUPCL/cp210x; "
                    "check rom_boot_hint_reads in the output below.",
                    flush=True,
                )
                close_safe(ser, "controlled_reopen_close", events_path)
                ser = None
                time.sleep(args.reopen_delay)
                holders_c = scan_port_holders(args.port)
                summary["holders"]["before_controlled_reopen"] = holders_c
                ser, meta_c = open_mirror_port(args.port, args.baud, args.timeout, reset_buf=True)
                open_mono = meta_c["open_mono"]
                diff_c = diff_termios(baseline_tm, meta_c["termios_after_reset"])
                summary["termios_diffs_vs_baseline"]["close_reopen_test"] = diff_c
                append_jsonl(events_path, {
                    "event": "port_open",
                    "phase": "close_reopen_test",
                    "termios_diff_vs_baseline": diff_c,
                    "holders": holders_c,
                    **{k: v for k, v in meta_c.items() if k != "open_mono"},
                })
                print(
                    f"  termios_diff_vs_baseline={diff_c} "
                    f"iw_reset={meta_c['in_waiting_before_reset']}->{meta_c['in_waiting_after_reset']}",
                    flush=True,
                )
                res_c = read_phase(
                    phase="close_reopen_test",
                    ser=ser,
                    open_mono=open_mono,
                    window_s=args.test_window,
                    valid_target=args.valid_target,
                    max_bytes=args.max_bytes,
                    max_events=args.max_events_per_phase,
                    events_path=events_path,
                )
                summary["phases"]["close_reopen_test"] = {
                    "open_meta": {k: v for k, v in meta_c.items() if k != "open_mono"},
                    "read": res_c,
                }
                need_en_reset = (not args.skip_en_reset) and (args.always_test_en_reset or (not res_c["stable_recovery_achieved"]))
            else:
                need_en_reset = (not args.skip_en_reset) and args.always_test_en_reset
        else:
            need_en_reset = not args.skip_en_reset

        # ---- Phase D: Separate ESP32 EN reset on SAME open fd ----
        if need_en_reset and ser is not None:
            print("\n=== PHASE D: ESP32 EN/RST RESET (SAME OPEN FD, NO REOPEN, NO BUFFER FLUSH) ===", flush=True)
            ans_en = input("  >> Press ENTER right before pressing ESP32 EN/RST button (or type 'skip'): ")
            if ans_en.strip().lower() == "skip":
                summary["phases"]["en_reset_test"] = {"skipped": True}
            else:
                en_pre_wall = time.time()
                en_mono = time.monotonic()
                try:
                    iw_pre_en = ser.in_waiting
                except (serial.SerialException, OSError):
                    iw_pre_en = None
                input("  >> Press and release EN/RST NOW, then press ENTER immediately: ")
                en_post_wall = time.time()
                append_jsonl(events_path, {
                    "event": "en_reset_bracket",
                    "pre_wall": round(en_pre_wall, 6),
                    "post_wall": round(en_post_wall, 6),
                    "in_waiting_before_en": iw_pre_en,
                })
                res_d = read_phase(
                    phase="en_reset_test",
                    ser=ser,
                    open_mono=en_mono,
                    window_s=args.test_window,
                    valid_target=args.valid_target,
                    max_bytes=args.max_bytes,
                    max_events=args.max_events_per_phase,
                    events_path=events_path,
                )
                summary["phases"]["en_reset_test"] = {
                    "skipped": False,
                    "en_pre_wall": round(en_pre_wall, 6),
                    "en_post_wall": round(en_post_wall, 6),
                    "read": res_d,
                }
    finally:
        close_safe(ser, "shutdown_finally", events_path)
        hashes_after = {
            "serial_bridge.py": sha256_file(SERIAL_BRIDGE_PATH),
            "data/monitor.db": sha256_file(MONITOR_DB_PATH),
        }
        summary["hashes_before"] = hashes_before
        summary["hashes_after"] = hashes_after
        summary["serial_bridge_unchanged"] = (hashes_before["serial_bridge.py"] == hashes_after["serial_bridge.py"])
        summary["monitor_db_unchanged"] = (hashes_before["data/monitor.db"] == hashes_after["data/monitor.db"])
        summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        manifest_path.write_text(
            json.dumps({
                "run_id": run_id,
                "run_dir": str(run_dir),
                "events_sha256": sha256_file(events_path),
                "summary_sha256": sha256_file(summary_path),
                "hashes_before": hashes_before,
                "hashes_after": hashes_after,
            }, indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"\n[diag] artifacts_dir={run_dir}", flush=True)
        print(
            f"[diag] serial_bridge_unchanged={summary['serial_bridge_unchanged']} "
            f"monitor_db_unchanged={summary['monitor_db_unchanged']}",
            flush=True,
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
