from __future__ import annotations

import argparse
import ipaddress
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from typing import Any

import collector_http

APP_PROBE_ORDER = ("web", "api", "db")


def get_default_gateway() -> str | None:
    override = (os.environ.get("AIOPS_GATEWAY_HOST") or "").strip()
    if override:
        try:
            return str(ipaddress.ip_address(override))
        except ValueError:
            print(
                f"[probe] gateway skipped cause=invalid_gateway_host value={override!r} "
                "(skip_reason='not_configured')",
                file=sys.stderr,
                flush=True,
            )
            return None
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as fh:
            next(fh, None)  # skip header
            for line in fh:
                parts = line.strip().split()
                if len(parts) < 4:
                    continue
                dest, gw, flags_hex = parts[1], parts[2], parts[3]
                flags = int(flags_hex, 16)
                if dest == "00000000" and (flags & 0x2):
                    addr = socket.inet_ntoa(struct.pack("<L", int(gw, 16)))
                    return str(ipaddress.ip_address(addr))
    except (OSError, ValueError):
        return None
    return None


def probe_gateway(gw_ip: str | None, skip_cause: str = "no_default_gateway") -> dict[str, Any]:
    if not gw_ip:
        print(
            f"[probe] gateway skipped cause={skip_cause} (skip_reason='not_configured')",
            file=sys.stderr,
            flush=True,
        )
        return {"layer": "gateway", "status": "skipped", "ok": None, "skip_reason": "not_configured"}
    try:
        ip_obj = ipaddress.ip_address(gw_ip)
    except ValueError:
        print(
            f"[probe] gateway skipped cause=invalid_gateway_ip value={gw_ip!r} "
            "(skip_reason='not_configured')",
            file=sys.stderr,
            flush=True,
        )
        return {"layer": "gateway", "status": "skipped", "ok": None, "skip_reason": "not_configured"}

    cmd = ["ping", "-n", "-c", "1", "-W", "1", str(ip_obj)]
    t0 = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=2.0)
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        if proc.returncode == 0:
            return {"layer": "gateway", "status": "ok", "ok": True, "latency_ms": latency_ms}
        return {
            "layer": "gateway",
            "status": "fail",
            "ok": False,
            "latency_ms": latency_ms,
            "error_detail": f"ping_rc_{proc.returncode}",
        }
    except subprocess.TimeoutExpired:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "layer": "gateway",
            "status": "fail",
            "ok": False,
            "latency_ms": latency_ms,
            "error_detail": "ping_timeout",
        }
    except FileNotFoundError:
        print(
            "[probe] gateway skipped cause=ping_unavailable (skip_reason='not_configured')",
            file=sys.stderr,
            flush=True,
        )
        return {"layer": "gateway", "status": "skipped", "ok": None, "skip_reason": "not_configured"}


def probe_http_layer(
    layer: str,
    url: str,
    timeout_s: float,
    expect_substr: str = "",
    expect_json_ok: bool = False,
) -> dict[str, Any]:
    opener = collector_http.build_opener(url)
    req = urllib.request.Request(url, method="GET")
    t0 = time.monotonic()
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
            code = int(resp.status)
            if not (200 <= code <= 299):
                return {
                    "layer": layer,
                    "status": "fail",
                    "ok": False,
                    "http_status": code,
                    "latency_ms": latency_ms,
                    "error_detail": f"http_{code}",
                    "target_url": url,
                }
            if expect_substr and expect_substr not in body:
                return {
                    "layer": layer,
                    "status": "fail",
                    "ok": False,
                    "http_status": code,
                    "latency_ms": latency_ms,
                    "error_detail": "unexpected_body",
                    "target_url": url,
                }
            if expect_json_ok:
                try:
                    parsed = json.loads(body)
                except ValueError:
                    return {
                        "layer": layer,
                        "status": "fail",
                        "ok": False,
                        "http_status": code,
                        "latency_ms": latency_ms,
                        "error_detail": "invalid_json",
                        "target_url": url,
                    }
                ok_json = isinstance(parsed, dict) and parsed.get("ok") is True
                if layer == "db":
                    ok_json = ok_json and parsed.get("db") == "ok"
                if not ok_json:
                    return {
                        "layer": layer,
                        "status": "fail",
                        "ok": False,
                        "http_status": code,
                        "latency_ms": latency_ms,
                        "error_detail": "health_json_not_ok",
                        "target_url": url,
                    }
            return {
                "layer": layer,
                "status": "ok",
                "ok": True,
                "http_status": code,
                "latency_ms": latency_ms,
                "target_url": url,
            }
    except urllib.error.HTTPError as exc:
        _ = exc.read()
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "layer": layer,
            "status": "fail",
            "ok": False,
            "http_status": int(exc.code),
            "latency_ms": latency_ms,
            "error_detail": f"http_{exc.code}",
            "target_url": url,
        }
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "layer": layer,
            "status": "fail",
            "ok": False,
            "latency_ms": latency_ms,
            "error_detail": f"{type(exc).__name__}",
            "target_url": url,
        }


def run_cycle(
    device_id: str,
    device_profile: str,
    session_id: str,
    seq: int,
    gw_ip: str | None,
    layer_urls: dict[str, str],
    timeout_s: float,
    web_expect: str,
    expect_json_ok: bool,
    gateway_skip_cause: str = "no_default_gateway",
) -> dict[str, Any]:
    collected_at = round(time.time(), 3)
    checks: list[dict[str, Any]] = []

    # Gateway probe runs independently and does NOT mask web/api/db checks.
    checks.append(probe_gateway(gw_ip, skip_cause=gateway_skip_cause))

    # Application layers follow strict cascading masking: web -> api -> db.
    masked_by: str | None = None
    for layer in APP_PROBE_ORDER:
        if masked_by is not None:
            checks.append({"layer": layer, "status": "skipped", "ok": None, "skip_reason": masked_by})
            continue
        url = (layer_urls.get(layer) or "").strip()
        if not url or url.lower() == "none":
            checks.append({"layer": layer, "status": "skipped", "ok": None, "skip_reason": "not_configured"})
            continue
        res = probe_http_layer(
            layer=layer,
            url=url,
            timeout_s=timeout_s,
            expect_substr=(web_expect if layer == "web" else ""),
            expect_json_ok=(expect_json_ok if layer in ("api", "db") else False),
        )
        checks.append(res)
        if res["status"] == "fail":
            masked_by = f"masked_by_{layer}"

    return {
        "device_id": device_id,
        "device_profile": device_profile,
        "session_id": session_id,
        "seq": seq,
        "collected_at": collected_at,
        "probe_cycle_id": f"cyc-{uuid.uuid4().hex[:12]}",
        "checks": checks,
    }


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="AIOps layered service probe runner")
    p.add_argument("--url", default=os.environ.get("AIOPS_INGEST_URL", "http://127.0.0.1:5000"))
    p.add_argument("--device-id", default=os.environ.get("AIOPS_DEVICE_ID", "laptop-01"))
    p.add_argument("--token-name", default=os.environ.get("AIOPS_PROBE_TOKEN_NAME", "probe-runner"))
    p.add_argument("--web-url", default=os.environ.get("AIOPS_PROBE_WEB_URL", "http://127.0.0.1:8080/"))
    p.add_argument("--api-url", default=os.environ.get("AIOPS_PROBE_API_URL", "http://127.0.0.1:8080/api/health/live"))
    p.add_argument("--db-url", default=os.environ.get("AIOPS_PROBE_DB_URL", "http://127.0.0.1:8080/api/health/db"))
    p.add_argument("--web-expect", default=os.environ.get("AIOPS_PROBE_WEB_EXPECT", ""))
    p.add_argument("--expect-json-ok", action="store_true")
    p.add_argument("--skip-gateway", action="store_true")
    p.add_argument("--timeout", type=float, default=2.0)
    p.add_argument("--interval", type=float, default=5.0)
    p.add_argument("--once", action="store_true")
    p.add_argument("--max-cycles", type=int, default=0)
    return p.parse_args()


def main() -> int:
    args = parse_args()
    cfg = collector_http.load_collector_config(args.token_name, args.device_id)
    endpoint = args.url.rstrip("/") + "/api/probes"
    session_id = collector_http.new_session_id("probe")
    layer_urls = {"web": args.web_url, "api": args.api_url, "db": args.db_url}

    stop_event = threading.Event()

    def _stop(_sig: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    seq = 1
    while not stop_event.is_set():
        gw_ip = None if args.skip_gateway else get_default_gateway()
        gw_skip_cause = "disabled_by_flag" if args.skip_gateway else "no_default_gateway"
        collected_mono = time.monotonic()
        payload = run_cycle(
            device_id=cfg["device_id"],
            device_profile=cfg["device_profile"],
            session_id=session_id,
            seq=seq,
            gw_ip=gw_ip,
            layer_urls=layer_urls,
            timeout_s=args.timeout,
            web_expect=args.web_expect,
            expect_json_ok=args.expect_json_ok,
            gateway_skip_cause=gw_skip_cause,
        )
        ok, status, resp = collector_http.post_sample(
            endpoint, cfg["token"], payload, collected_mono=collected_mono
        )
        print(
            f"[probe] seq={seq} status={status} ok={ok} cycle={payload['probe_cycle_id']} "
            f"health={resp.get('layer_health')}",
            flush=True,
        )
        if not ok:
            print(f"[probe] detail={resp}", file=sys.stderr, flush=True)

        if args.once or (args.max_cycles > 0 and seq >= args.max_cycles):
            return 0 if ok else 1
        seq += 1
        stop_event.wait(max(1.0, args.interval))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
