from __future__ import annotations

import argparse
import math
import os
import re
import signal
import sys
import threading
import time
import uuid
from typing import Any

import serial

import collector_http

DEFAULT_PORT = (
    "/dev/serial/by-id/"
    "usb-Silicon_Labs_CP2102_USB_to_UART_Bridge_Controller_0001-if00-port0"
)
TEMP_LINE_RE = re.compile(r"^Temperature:\s*([+-]?\d+(?:\.\d+)?)\s*C\b", re.IGNORECASE)
DISCONNECT_LINE_RE = re.compile(
    r"\b(disconnect(?:ed)?|not\s+found|no\s+sensor)\b",
    re.IGNORECASE,
)
ERROR_LINE_RE = re.compile(
    r"\b(sensor\s+error|crc|nan)\b",
    re.IGNORECASE,
)


def parse_serial_line(raw_line: str) -> dict[str, Any] | None:
    """Parse one stripped ESP32 serial line into hardware sensor state.

    Returns None for boot chatter or corrupted connect-time fragments.
    """
    line = raw_line.strip()
    if not line:
        return None

    m = TEMP_LINE_RE.match(line)
    if m:
        temp_c = float(m.group(1))
        if not math.isfinite(temp_c):
            return {
                "sensor_ok": False,
                "surface": None,
                "raw_status": "out_of_range",
                "reason": "non_finite_temp",
            }
        if temp_c <= -126.9:
            return {
                "sensor_ok": False,
                "surface": None,
                "raw_status": "sensor_disconnected",
                "reason": f"ds18b20_sentinel_{temp_c}",
            }
        if temp_c < -55.0 or temp_c > 125.0:
            return {
                "sensor_ok": False,
                "surface": None,
                "raw_status": "out_of_range",
                "reason": f"out_of_range_{temp_c}",
            }
        if math.isclose(temp_c, 85.0, abs_tol=1e-6):
            return {
                "sensor_ok": False,
                "surface": None,
                "raw_status": "power_on_reset_85c",
                "reason": "ds18b20_reset_85c",
            }
        return {
            "sensor_ok": True,
            "surface": round(temp_c, 2),
            "raw_status": "ok",
            "reason": "ok",
        }

    if DISCONNECT_LINE_RE.search(line):
        return {
            "sensor_ok": False,
            "surface": None,
            "raw_status": "sensor_disconnected",
            "reason": "disconnect_line",
        }

    if ERROR_LINE_RE.search(line):
        return {
            "sensor_ok": False,
            "surface": None,
            "raw_status": "read_error",
            "reason": "error_line",
        }

    return None


def build_hardware_payload(
    cfg: dict[str, Any],
    boot_id: str,
    session_id: str,
    seq: int,
    collected_at: float,
    parsed: dict[str, Any],
) -> dict[str, Any]:
    return {
        "device_id": cfg["device_id"],
        "target_device_id": cfg["target_device_id"],
        "device_profile": cfg["device_profile"],
        "boot_id": boot_id,
        "session_id": session_id,
        "seq": seq,
        "collected_at": round(collected_at, 3),
        "surface": parsed["surface"],
        "sensor_ok": parsed["sensor_ok"],
        "raw_status": parsed["raw_status"],
        "voltage": None,
        "current": None,
    }


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="AIOps ESP32 DS18B20 serial-to-HTTP bridge")
    p.add_argument("--port", default=os.environ.get("AIOPS_SERIAL_PORT", DEFAULT_PORT))
    p.add_argument("--baud", type=int, default=int(os.environ.get("AIOPS_SERIAL_BAUD", "115200")))
    p.add_argument("--url", default=os.environ.get("AIOPS_INGEST_URL", "http://127.0.0.1:5000"))
    p.add_argument("--device-id", default=os.environ.get("AIOPS_HW_DEVICE_ID", "esp32-01"))
    p.add_argument("--token-name", default=os.environ.get("AIOPS_HW_TOKEN_NAME", "esp32-bridge"))
    p.add_argument("--interval", type=float, default=2.0)
    p.add_argument("--silence-timeout", type=float, default=5.0)
    p.add_argument("--reconnect-delay", type=float, default=2.0)
    p.add_argument("--once", action="store_true")
    p.add_argument("--max-samples", type=int, default=0)
    return p.parse_args()


def main() -> int:
    args = parse_args()
    cfg = collector_http.load_collector_config(args.token_name, args.device_id)
    if not cfg.get("target_device_id"):
        print(
            f"[bridge] sensor_targets entry missing for '{cfg['device_id']}' in tokens.json",
            file=sys.stderr,
            flush=True,
        )
        return 1

    endpoint = args.url.rstrip("/") + "/api/hardware"
    session_id = collector_http.new_session_id("bridge")
    interval_s = max(0.5, args.interval)
    silence_s = max(interval_s + 1.5, args.silence_timeout)
    reconnect_s = max(0.5, args.reconnect_delay)

    stop_event = threading.Event()

    def _stop(_sig: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    seq = 1
    boot_id = f"esp-boot-{uuid.uuid4().hex[:8]}"
    last_send_mono = 0.0
    ignored_lines = 0
    ser: serial.Serial | None = None
    last_valid_mono = time.monotonic()

    diag_enabled = False
    diag_limit = 8
    diag_max_bytes = 256
    try:
        diag_enabled = os.environ.get("P74D_SERIAL_DIAG", "").strip().lower() in ("1", "true", "yes", "on")
        if diag_enabled:
            raw_lim = os.environ.get("P74D_SERIAL_DIAG_LIMIT", "8").strip()
            raw_mb = os.environ.get("P74D_SERIAL_DIAG_MAX_BYTES", "256").strip()
            diag_limit = max(1, min(50, int(raw_lim))) if raw_lim else 8
            diag_max_bytes = max(32, min(1024, int(raw_mb))) if raw_mb else 256
    except Exception:
        diag_limit = 8
        diag_max_bytes = 256

    diag_conn_seq = 0
    diag_port_open_mono: float | None = None
    diag_lines_seen = 0
    diag_accepted_logged = 0
    diag_rejected_logged = 0

    def _diag(msg: str) -> None:
        if not diag_enabled:
            return
        try:
            print(f"[serial-diag] {msg}", flush=True)
        except Exception:
            pass

    def send_event(parsed: dict[str, Any], collected_at: float, collected_mono: float) -> bool:
        nonlocal seq, last_send_mono
        payload = build_hardware_payload(cfg, boot_id, session_id, seq, collected_at, parsed)
        t0 = time.monotonic()
        ok, status, resp = collector_http.post_sample(
            endpoint, cfg["token"], payload, collected_mono=collected_mono
        )
        last_send_mono = time.monotonic()
        print(
            f"[bridge] seq={seq} status={status} ok={ok} dup={resp.get('duplicate')} "
            f"delayed={resp.get('is_delayed')} sensor_ok={parsed['sensor_ok']} "
            f"raw_status={parsed['raw_status']} surface={parsed['surface']} "
            f"target={cfg['target_device_id']} ignored={ignored_lines}",
            flush=True,
        )
        if not ok:
            print(f"[bridge] detail={resp}", file=sys.stderr, flush=True)
        if ser is not None and ser.is_open and (time.monotonic() - t0) > 1.0:
            try:
                if ser.in_waiting > 512:
                    ser.reset_input_buffer()
            except (serial.SerialException, OSError):
                pass
        done = args.once or (args.max_samples > 0 and seq >= args.max_samples)
        seq += 1
        return (not done) or ok

    try:
        while not stop_event.is_set():
            if ser is None:
                try:
                    ser = serial.Serial(args.port, args.baud, timeout=0.5)
                    try:
                        ser.reset_input_buffer()
                    except (serial.SerialException, OSError):
                        pass
                    boot_id = f"esp-boot-{uuid.uuid4().hex[:8]}"
                    last_valid_mono = time.monotonic()
                    try:
                        diag_conn_seq += 1
                        diag_port_open_mono = last_valid_mono
                        diag_lines_seen = 0
                        diag_accepted_logged = 0
                        diag_rejected_logged = 0
                        _diag(
                            f"event=port_open conn_seq={diag_conn_seq} serial_conn_id={boot_id} "
                            f"ts={time.time():.6f} port={args.port!r} "
                            f"realpath={os.path.realpath(args.port)!r} baud={args.baud} "
                            f"timeout_s={getattr(ser, 'timeout', None)}"
                        )
                    except Exception:
                        pass
                    print(
                        f"[bridge] opened {args.port} ({os.path.realpath(args.port)}) @ {args.baud} "
                        f"boot_id={boot_id}",
                        flush=True,
                    )
                except (serial.SerialException, OSError) as exc:
                    print(f"[bridge] serial_open_error={type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
                    now_mono = time.monotonic()
                    if last_send_mono == 0.0 or (now_mono - last_send_mono) >= interval_s:
                        parsed_err = {
                            "sensor_ok": False,
                            "surface": None,
                            "raw_status": "sensor_disconnected",
                            "reason": "serial_open_error",
                        }
                        ok = send_event(parsed_err, time.time(), now_mono)
                        if args.once or (args.max_samples > 0 and seq - 1 >= args.max_samples):
                            return 0 if ok else 1
                    stop_event.wait(reconnect_s)
                    continue

            try:
                raw_bytes = ser.readline()
            except (serial.SerialException, OSError) as exc:
                print(f"[bridge] serial_read_error={type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
                _close_err: str | None = None
                try:
                    ser.close()
                except Exception as close_exc:
                    _close_err = f"{type(close_exc).__name__}: {close_exc}"
                try:
                    _elapsed = (
                        f"{time.monotonic() - diag_port_open_mono:.4f}"
                        if diag_port_open_mono is not None
                        else "None"
                    )
                    _diag(
                        f"event=port_close reason=serial_read_error conn_seq={diag_conn_seq} "
                        f"serial_conn_id={boot_id} ts={time.time():.6f} "
                        f"elapsed_since_open_s={_elapsed} lines_seen={diag_lines_seen} "
                        f"accepted_logged={diag_accepted_logged} rejected_logged={diag_rejected_logged} "
                        f"read_error={type(exc).__name__!r} close_error={_close_err!r}"
                    )
                except Exception:
                    pass
                ser = None
                now_mono = time.monotonic()
                if last_send_mono == 0.0 or (now_mono - last_send_mono) >= interval_s:
                    parsed_err = {
                        "sensor_ok": False,
                        "surface": None,
                        "raw_status": "sensor_disconnected",
                        "reason": "serial_read_error",
                    }
                    ok = send_event(parsed_err, time.time(), now_mono)
                    if args.once or (args.max_samples > 0 and seq - 1 >= args.max_samples):
                        return 0 if ok else 1
                stop_event.wait(reconnect_s)
                continue

            now_mono = time.monotonic()
            if not raw_bytes:
                if (now_mono - last_valid_mono) >= silence_s and (
                    last_send_mono == 0.0 or (now_mono - last_send_mono) >= interval_s
                ):
                    parsed_silent = {
                        "sensor_ok": False,
                        "surface": None,
                        "raw_status": "missing",
                        "reason": "serial_silence",
                    }
                    ok = send_event(parsed_silent, time.time(), now_mono)
                    if args.once or (args.max_samples > 0 and seq - 1 >= args.max_samples):
                        return 0 if ok else 1
                continue

            read_ts = time.time()
            text = raw_bytes.decode("utf-8", errors="replace").strip()
            parsed = parse_serial_line(text)
            if diag_enabled:
                try:
                    diag_lines_seen += 1
                    _is_accepted = parsed is not None
                    _should_log = (
                        (diag_accepted_logged < diag_limit)
                        if _is_accepted
                        else (diag_rejected_logged < diag_limit)
                    )
                    if _should_log:
                        if _is_accepted:
                            diag_accepted_logged += 1
                            _bucket_idx = diag_accepted_logged
                            _verdict = "accepted"
                        else:
                            diag_rejected_logged += 1
                            _bucket_idx = diag_rejected_logged
                            _verdict = "rejected"
                        _elapsed = (
                            f"{now_mono - diag_port_open_mono:.4f}"
                            if diag_port_open_mono is not None
                            else "None"
                        )
                        _raw_len = len(raw_bytes)
                        _raw_trunc = _raw_len > diag_max_bytes
                        _raw_slice = raw_bytes[:diag_max_bytes]
                        _ends_nl = raw_bytes.endswith(b"\n")
                        _ends_crlf = raw_bytes.endswith(b"\r\n")
                        _txt_trunc = len(text) > diag_max_bytes
                        _diag(
                            f"event=line verdict={_verdict} bucket_idx={_bucket_idx}/{diag_limit} "
                            f"line_idx={diag_lines_seen} conn_seq={diag_conn_seq} "
                            f"serial_conn_id={boot_id} ts={read_ts:.6f} "
                            f"elapsed_since_open_s={_elapsed} raw_len={_raw_len} "
                            f"raw_truncated={_raw_trunc} ends_newline={_ends_nl} "
                            f"ends_crlf={_ends_crlf} "
                            f"raw_bytes={_raw_slice!r} raw_hex={_raw_slice.hex()} "
                            f"text_len={len(text)} text_truncated={_txt_trunc} "
                            f"decoded={text[:diag_max_bytes]!r} parser_result={parsed!r}"
                        )
                except Exception:
                    pass
            if parsed is None:
                ignored_lines += 1
                continue

            last_valid_mono = now_mono
            if last_send_mono != 0.0 and (now_mono - last_send_mono) < interval_s:
                continue

            ok = send_event(parsed, read_ts, now_mono)
            if args.once or (args.max_samples > 0 and seq - 1 >= args.max_samples):
                return 0 if ok else 1
    finally:
        if ser is not None:
            _close_err = None
            try:
                ser.close()
            except Exception as close_exc:
                _close_err = f"{type(close_exc).__name__}: {close_exc}"
            try:
                _elapsed = (
                    f"{time.monotonic() - diag_port_open_mono:.4f}"
                    if diag_port_open_mono is not None
                    else "None"
                )
                _diag(
                    f"event=port_close reason=shutdown_finally conn_seq={diag_conn_seq} "
                    f"serial_conn_id={boot_id} ts={time.time():.6f} "
                    f"elapsed_since_open_s={_elapsed} lines_seen={diag_lines_seen} "
                    f"accepted_logged={diag_accepted_logged} rejected_logged={diag_rejected_logged} "
                    f"close_error={_close_err!r}"
                )
            except Exception:
                pass

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
