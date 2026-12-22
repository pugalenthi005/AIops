from __future__ import annotations

import argparse
import math
import os
import signal
import sys
import threading
import time
from typing import Any

import psutil

import collector_http

PREFERRED_TEMP_CHIPS = ("coretemp", "k10temp", "zenpower", "cpu_thermal", "soc_thermal", "acpitz")
PREFERRED_TEMP_LABELS = ("package", "tctl", "tdie", "cpu", "core 0")


def read_cpu_temp_detail() -> tuple[float | None, str | None, str | None]:
    """Return (temp_c, chip, label) from recognised CPU/SoC thermal drivers only."""
    try:
        sensors = psutil.sensors_temperatures()
    except (AttributeError, NotImplementedError, OSError):
        return None, None, None
    if not sensors:
        return None, None, None

    for chip in PREFERRED_TEMP_CHIPS:
        entries = sensors.get(chip) or []
        best_match: tuple[int, float, str, str] | None = None
        chip_fallback: tuple[float, str, str] | None = None
        for entry in entries:
            cur = getattr(entry, "current", None)
            if isinstance(cur, bool) or cur is None:
                continue
            try:
                val = float(cur)
            except (TypeError, ValueError):
                continue
            if not math.isfinite(val) or not (0.0 < val < 150.0):
                continue
            raw_label = getattr(entry, "label", "") or ""
            label_l = raw_label.lower()
            for rank, tok in enumerate(PREFERRED_TEMP_LABELS):
                if tok in label_l:
                    if best_match is None or rank < best_match[0]:
                        best_match = (rank, round(val, 2), chip, raw_label)
                    break
            if chip_fallback is None:
                chip_fallback = (round(val, 2), chip, raw_label)
        if best_match is not None:
            return best_match[1], best_match[2], best_match[3]
        if chip_fallback is not None:
            return chip_fallback
    return None, None, None


def read_cpu_temp_c() -> float | None:
    temp_c, _, _ = read_cpu_temp_detail()
    return temp_c


def collect_metrics(
    device_id: str,
    device_profile: str,
    boot_id: str,
    session_id: str,
    seq: int,
    disk_path: str,
    cpu_interval: float | None,
) -> dict[str, Any]:
    cpu = round(float(psutil.cpu_percent(interval=cpu_interval)), 2)
    ram = round(float(psutil.virtual_memory().percent), 2)
    disk = round(float(psutil.disk_usage(disk_path).percent), 2)
    temp = read_cpu_temp_c()
    net = psutil.net_io_counters()
    rx = int(net.bytes_recv) if net is not None else None
    tx = int(net.bytes_sent) if net is not None else None
    now = time.time()
    uptime_s = round(max(0.0, now - float(psutil.boot_time())), 2)
    return {
        "device_id": device_id,
        "device_profile": device_profile,
        "boot_id": boot_id,
        "session_id": session_id,
        "seq": seq,
        "collected_at": round(now, 3),
        "cpu": cpu,
        "ram": ram,
        "disk": disk,
        "disk_path": disk_path,
        "temp": temp,
        "rx": rx,
        "tx": tx,
        "device_uptime_s": uptime_s,
    }


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="AIOps laptop software metrics collector")
    p.add_argument("--url", default=os.environ.get("AIOPS_INGEST_URL", "http://127.0.0.1:5000"))
    p.add_argument("--device-id", default=os.environ.get("AIOPS_DEVICE_ID", "laptop-01"))
    p.add_argument("--token-name", default=os.environ.get("AIOPS_AGENT_TOKEN_NAME", "laptop-agent"))
    p.add_argument("--disk-path", default="/")
    p.add_argument("--interval", type=float, default=2.0)
    p.add_argument("--once", action="store_true")
    p.add_argument("--max-samples", type=int, default=0)
    return p.parse_args()


def main() -> int:
    args = parse_args()
    cfg = collector_http.load_collector_config(args.token_name, args.device_id)
    endpoint = args.url.rstrip("/") + "/api/metrics"
    boot_id = f"boot-{int(psutil.boot_time())}"
    session_id = collector_http.new_session_id("agent")

    stop_event = threading.Event()

    def _stop(_sig: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    seq = 1
    sent_ok = 0
    while not stop_event.is_set():
        cpu_interval = 0.2 if seq == 1 else None
        payload = collect_metrics(
            device_id=cfg["device_id"],
            device_profile=cfg["device_profile"],
            boot_id=boot_id,
            session_id=session_id,
            seq=seq,
            disk_path=args.disk_path,
            cpu_interval=cpu_interval,
        )
        collected_mono = time.monotonic()
        ok, status, resp = collector_http.post_sample(
            endpoint, cfg["token"], payload, collected_mono=collected_mono
        )
        if ok:
            sent_ok += 1
        print(
            f"[agent] seq={seq} status={status} ok={ok} dup={resp.get('duplicate')} "
            f"delayed={resp.get('is_delayed')} cpu={payload['cpu']} ram={payload['ram']} "
            f"disk={payload['disk']} temp={payload['temp']}",
            flush=True,
        )
        if not ok:
            print(f"[agent] detail={resp}", file=sys.stderr, flush=True)

        if args.once or (args.max_samples > 0 and seq >= args.max_samples):
            return 0 if ok else 1
        seq += 1
        stop_event.wait(max(0.5, args.interval))

    return 0 if sent_ok > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
