from __future__ import annotations

import argparse
import json
import math
import os
import signal
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Any

import db

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_PATH = os.path.join(BASE_DIR, "data", "monitor.db")

CATEGORY_META: dict[str, tuple[str, str]] = {
    "cpu": ("system", "high"),
    "ram": ("system", "high"),
    "disk": ("system", "high"),
    "thermal": ("hardware", "high"),
    "web": ("application", "high"),
    "api": ("application", "high"),
    "db": ("database", "critical"),
    "unreachable": ("infrastructure", "critical"),
    "anomaly": ("hardware", "high"),
}

# Gateway failure alone is intentionally excluded from server unreachability.
PROBE_LAYER_CATEGORY: dict[str, str] = {
    "web": "web",
    "api": "api",
    "db": "db",
}

STREAMS = (
    ("telemetry", "telemetry"),
    ("hardware_telemetry", "hardware_telemetry"),
    ("probe_cycles", "probe_cycles"),
)


@dataclass(frozen=True)
class EvalConfig:
    """Evaluator thresholds and window semantics.

    Opening strikes:
      - By default (consecutive_strikes=False), opening requires `strikes` distinct fresh
        abnormal observations within `strike_window_s` (non-consecutive, catching flapping).
      - Setting consecutive_strikes=True requires them to be uninterrupted by healthy samples.
    Recovery:
      - Always requires `recoveries` consecutive distinct fresh healthy observations within
        `recovery_window_s`. Any fresh abnormal, deadband, or unknown observation resets
        recovery progress.
    Reopening:
      - Any single fresh abnormal observation (or recurring heartbeat silence) immediately
        transitions a RECOVERED ticket back to OPEN, invalidating operator close eligibility.
    """

    strikes: int = 3
    strike_window_s: float = 60.0
    consecutive_strikes: bool = False
    recoveries: int = 3
    recovery_window_s: float = 60.0
    max_sample_age_s: float = 15.0
    heartbeat_timeout_s: float = 30.0
    max_future_skew_s: float = 5.0
    cpu_open_threshold: float = 85.0
    cpu_recover_threshold: float = 75.0
    ram_open_threshold: float = 85.0
    ram_recover_threshold: float = 75.0
    disk_open_threshold: float = 90.0
    disk_recover_threshold: float = 80.0
    cpu_temp_open_threshold: float = 85.0
    cpu_temp_recover_threshold: float = 75.0
    surface_temp_open_threshold: float = 45.0
    surface_temp_recover_threshold: float = 40.0

    def __post_init__(self) -> None:
        if self.strikes < 1 or self.recoveries < 1:
            raise ValueError("strikes and recoveries must be >= 1")
        if (
            self.strike_window_s <= 0
            or self.recovery_window_s <= 0
            or self.max_sample_age_s <= 0
            or self.heartbeat_timeout_s <= 0
        ):
            raise ValueError("windows, max_sample_age_s, and heartbeat_timeout_s must be > 0")
        pairs = (
            ("cpu", self.cpu_recover_threshold, self.cpu_open_threshold),
            ("ram", self.ram_recover_threshold, self.ram_open_threshold),
            ("disk", self.disk_recover_threshold, self.disk_open_threshold),
            ("cpu_temp", self.cpu_temp_recover_threshold, self.cpu_temp_open_threshold),
            ("surface_temp", self.surface_temp_recover_threshold, self.surface_temp_open_threshold),
        )
        for name, rec_t, open_t in pairs:
            if not (rec_t < open_t):
                raise ValueError(f"{name}: recover threshold ({rec_t}) must be < open threshold ({open_t})")


def is_sample_fresh(
    received_at: float,
    send_delay_s: float | None,
    is_delayed: int | bool,
    now_ts: float,
    cfg: EvalConfig,
) -> tuple[bool, float, float]:
    """Return (is_fresh, estimated_sample_age_s, estimated_sample_ts)."""
    try:
        recv = float(received_at)
        tx = 0.0 if send_delay_s is None else float(send_delay_s)
    except (TypeError, ValueError):
        return False, math.inf, 0.0

    if not math.isfinite(recv) or not math.isfinite(tx) or not math.isfinite(now_ts):
        return False, math.inf, 0.0

    tx_delay = max(0.0, tx)
    elapsed_receipt_age = max(0.0, now_ts - recv)
    estimated_age = tx_delay + elapsed_receipt_age
    estimated_sample_ts = recv - tx_delay

    if int(bool(is_delayed)) != 0:
        return False, estimated_age, estimated_sample_ts
    if recv - now_ts > cfg.max_future_skew_s:
        return False, math.inf, estimated_sample_ts
    if estimated_age > cfg.max_sample_age_s:
        return False, estimated_age, estimated_sample_ts
    if not db.is_fresh_for_recovery(recv, is_delayed, now_ts=now_ts):
        return False, estimated_age, estimated_sample_ts
    return True, estimated_age, estimated_sample_ts


def _classify_threshold(value: float, open_threshold: float, recover_threshold: float) -> str:
    if value >= open_threshold:
        return "bad"
    if value <= recover_threshold:
        return "good"
    return "band"


def _load_state(conn: sqlite3.Connection, stream_key: str) -> tuple[int, dict[str, Any]]:
    row = conn.execute(
        "SELECT last_evaluated_id, state_json FROM evaluator_state WHERE stream_key = ?",
        (stream_key,),
    ).fetchone()
    if row is None:
        return 0, {}
    try:
        parsed = json.loads(row["state_json"])
        if not isinstance(parsed, dict):
            parsed = {}
    except ValueError:
        parsed = {}
    return int(row["last_evaluated_id"]), parsed


def _save_state(
    conn: sqlite3.Connection,
    stream_key: str,
    last_id: int,
    state: dict[str, Any],
    now_ts: float,
) -> None:
    payload = json.dumps(state, separators=(",", ":"), sort_keys=True)
    conn.execute(
        """
        INSERT INTO evaluator_state (stream_key, last_evaluated_id, state_json, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(stream_key) DO UPDATE SET
            last_evaluated_id = excluded.last_evaluated_id,
            state_json = excluded.state_json,
            updated_at = excluded.updated_at
        """,
        (stream_key, last_id, payload, now_ts),
    )


def init_cursors_latest(conn: sqlite3.Connection, now_ts: float | None = None) -> dict[str, int]:
    """Initialize missing stream cursors to MAX(id) and seed heartbeat grace periods once."""
    now = time.time() if now_ts is None else now_ts
    initialized: dict[str, int] = {}
    with db.write_transaction(conn):
        for stream_key, table_name in STREAMS:
            exists = conn.execute(
                "SELECT 1 FROM evaluator_state WHERE stream_key = ?",
                (stream_key,),
            ).fetchone()
            if exists is not None:
                continue
            max_id = int(conn.execute(f"SELECT COALESCE(MAX(id), 0) FROM {table_name}").fetchone()[0])
            _save_state(conn, stream_key, max_id, {}, now)
            initialized[stream_key] = max_id

        hb_exists = conn.execute(
            "SELECT 1 FROM evaluator_state WHERE stream_key = 'heartbeats'"
        ).fetchone()
        if hb_exists is None:
            hb_state: dict[str, Any] = {"telemetry": {}, "hardware": {}}
            for r in conn.execute("SELECT DISTINCT device_id FROM telemetry").fetchall():
                hb_state["telemetry"][str(r["device_id"])] = {
                    "last_fresh_ts": now,
                    "last_obs_id": 0,
                    "last_stale_note_ts": 0.0,
                    "good_obs": [],
                }
            for r in conn.execute(
                "SELECT device_id, target_device_id FROM hardware_telemetry GROUP BY device_id"
            ).fetchall():
                hb_state["hardware"][str(r["device_id"])] = {
                    "target_device_id": str(r["target_device_id"]),
                    "last_fresh_ts": now,
                    "last_obs_id": 0,
                    "last_stale_note_ts": 0.0,
                }
            _save_state(conn, "heartbeats", 0, hb_state, now)
            initialized["heartbeats"] = len(hb_state["telemetry"]) + len(hb_state["hardware"])
    return initialized


def _get_active_ticket(
    conn: sqlite3.Connection,
    device_id: str,
    category: str,
) -> sqlite3.Row | None:
    return conn.execute(
        """
        SELECT id, device_id, category, severity, owner, status, strike_count, recovery_count
        FROM tickets
        WHERE device_id = ? AND category = ? AND status IN ('OPEN', 'RECOVERED')
        """,
        (device_id, category),
    ).fetchone()


def _log_event(
    conn: sqlite3.Connection,
    ticket_id: int,
    now_ts: float,
    event_type: str,
    evidence: str,
    obs_id: int | None,
) -> None:
    conn.execute(
        """
        INSERT INTO ticket_events (ticket_id, event_time, event_type, role, evidence, obs_id)
        VALUES (?, ?, ?, 'evaluator', ?, ?)
        """,
        (ticket_id, now_ts, event_type, evidence, obs_id),
    )


def _enqueue_alert(
    conn: sqlite3.Connection,
    ticket_id: int,
    event_type: str,
    owner: str,
    device_id: str,
    category: str,
    severity: str,
    evidence: str,
    now_ts: float,
) -> None:
    subject = f"[AIOps][{severity.upper()}][{event_type}] {device_id} {category} (ticket #{ticket_id})"
    body = (
        f"Ticket ID: {ticket_id}\n"
        f"Event: {event_type}\n"
        f"Device: {device_id}\n"
        f"Category: {category}\n"
        f"Severity: {severity}\n"
        f"Owner: {owner}\n"
        f"Evidence: {evidence}\n"
    )
    conn.execute(
        """
        INSERT INTO notification_outbox (
            ticket_id, event_type, recipient_role, subject, body,
            delivery_status, attempt_count, max_attempts, next_retry_at,
            created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 'PENDING', 0, 5, ?, ?, ?)
        """,
        (ticket_id, event_type, owner, subject, body, now_ts, now_ts, now_ts),
    )


def _open_ticket(
    conn: sqlite3.Connection,
    device_id: str,
    category: str,
    evidence: str,
    strike_count: int,
    obs_id: int | None,
    now_ts: float,
) -> int:
    owner, severity = CATEGORY_META[category]
    cur = conn.execute(
        """
        INSERT INTO tickets (
            device_id, category, severity, owner, evidence, status,
            strike_count, recovery_count, last_eval_obs_id, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 'OPEN', ?, 0, ?, ?, ?)
        """,
        (device_id, category, severity, owner, evidence, strike_count, obs_id, now_ts, now_ts),
    )
    ticket_id = int(cur.lastrowid)
    _log_event(conn, ticket_id, now_ts, "OPENED", evidence, obs_id)
    _enqueue_alert(conn, ticket_id, "OPENED", owner, device_id, category, severity, evidence, now_ts)
    return ticket_id


def _reopen_ticket(
    conn: sqlite3.Connection,
    ticket_id: int,
    device_id: str,
    category: str,
    evidence: str,
    strike_count: int,
    obs_id: int | None,
    now_ts: float,
) -> None:
    owner, severity = CATEGORY_META[category]
    conn.execute(
        """
        UPDATE tickets
        SET status = 'OPEN', evidence = ?, strike_count = ?, recovery_count = 0,
            recovered_at = NULL, last_eval_obs_id = ?, updated_at = ?
        WHERE id = ?
        """,
        (evidence, strike_count, obs_id, now_ts, ticket_id),
    )
    _log_event(conn, ticket_id, now_ts, "REOPENED", evidence, obs_id)
    _enqueue_alert(conn, ticket_id, "REOPENED", owner, device_id, category, severity, evidence, now_ts)


def _recover_ticket(
    conn: sqlite3.Connection,
    ticket_id: int,
    device_id: str,
    category: str,
    evidence: str,
    recovery_count: int,
    obs_id: int | None,
    now_ts: float,
) -> None:
    owner, severity = CATEGORY_META[category]
    conn.execute(
        """
        UPDATE tickets
        SET status = 'RECOVERED', evidence = ?, recovery_count = ?,
            recovered_at = ?, last_eval_obs_id = ?, updated_at = ?
        WHERE id = ?
        """,
        (evidence, recovery_count, now_ts, obs_id, now_ts, ticket_id),
    )
    _log_event(conn, ticket_id, now_ts, "RECOVERED", evidence, obs_id)
    _enqueue_alert(conn, ticket_id, "RECOVERED", owner, device_id, category, severity, evidence, now_ts)


def _prune_windowed_obs(
    entries: list[Any],
    ref_ts: float,
    window_s: float,
) -> list[dict[str, Any]]:
    cutoff = ref_ts - window_s
    kept: list[dict[str, Any]] = []
    for item in entries:
        if isinstance(item, dict) and "key" in item and "ts" in item:
            ts = float(item["ts"])
            if ts >= cutoff:
                kept.append({"key": str(item["key"]), "ts": ts})
    return kept


def _record_windowed_obs(
    entries: list[Any],
    obs_key: str,
    sample_ts: float,
    window_s: float,
) -> list[dict[str, Any]]:
    timestamps = [sample_ts] + [
        float(x["ts"]) for x in entries if isinstance(x, dict) and "ts" in x
    ]
    ref_ts = max(timestamps)
    pruned = _prune_windowed_obs(entries, ref_ts, window_s)
    if not any(x["key"] == obs_key for x in pruned):
        pruned.append({"key": obs_key, "ts": sample_ts})
    return pruned


def _apply_signal(
    conn: sqlite3.Connection,
    signals: dict[str, Any],
    device_id: str,
    category: str,
    outcome: str,  # 'bad' | 'band' | 'good' | 'unknown'
    evidence: str,
    obs_key: str,
    obs_id: int,
    sample_ts: float,
    cfg: EvalConfig,
    now_ts: float,
    stats: dict[str, int],
) -> None:
    sig_key = f"{device_id}:{category}"
    sig = signals.setdefault(sig_key, {"bad_obs": [], "good_obs": []})
    sig["bad_obs"] = list(sig.get("bad_obs") or [])
    sig["good_obs"] = list(sig.get("good_obs") or [])
    ticket = _get_active_ticket(conn, device_id, category)

    if outcome == "unknown":
        sig["bad_obs"] = _prune_windowed_obs(sig["bad_obs"], sample_ts, cfg.strike_window_s)
        sig["good_obs"] = []
        if ticket is not None and ticket["status"] == "OPEN" and int(ticket["recovery_count"]) != 0:
            conn.execute(
                "UPDATE tickets SET recovery_count = 0, last_eval_obs_id = ?, updated_at = ? WHERE id = ?",
                (obs_id, now_ts, ticket["id"]),
            )
        stats["unknown_obs"] += 1
        return

    if outcome == "band":
        # Inside hysteresis deadband: do not add strikes and do not advance recovery.
        sig["bad_obs"] = _prune_windowed_obs(sig["bad_obs"], sample_ts, cfg.strike_window_s)
        sig["good_obs"] = []
        if ticket is not None and ticket["status"] == "OPEN" and int(ticket["recovery_count"]) != 0:
            conn.execute(
                "UPDATE tickets SET recovery_count = 0, last_eval_obs_id = ?, updated_at = ? WHERE id = ?",
                (obs_id, now_ts, ticket["id"]),
            )
        return

    if outcome == "bad":
        sig["good_obs"] = []
        sig["bad_obs"] = _record_windowed_obs(sig["bad_obs"], obs_key, sample_ts, cfg.strike_window_s)
        if ticket is None:
            if len(sig["bad_obs"]) >= cfg.strikes:
                _open_ticket(conn, device_id, category, evidence, len(sig["bad_obs"]), obs_id, now_ts)
                sig["bad_obs"] = []
                stats["opened"] += 1
        elif ticket["status"] == "OPEN":
            new_strikes = int(ticket["strike_count"]) + 1
            conn.execute(
                """
                UPDATE tickets
                SET evidence = ?, strike_count = ?, recovery_count = 0,
                    last_eval_obs_id = ?, updated_at = ?
                WHERE id = ?
                """,
                (evidence, new_strikes, obs_id, now_ts, ticket["id"]),
            )
            _log_event(conn, int(ticket["id"]), now_ts, "EVIDENCE_UPDATED", evidence, obs_id)
            sig["bad_obs"] = []
        elif ticket["status"] == "RECOVERED":
            # Immediately invalidate RECOVERED closure eligibility upon fresh abnormal evidence.
            new_strikes = int(ticket["strike_count"]) + 1
            _reopen_ticket(
                conn, int(ticket["id"]), device_id, category, evidence, new_strikes, obs_id, now_ts
            )
            sig["bad_obs"] = []
            stats["reopened"] += 1
        return

    # outcome == 'good' (caller already verified freshness)
    if cfg.consecutive_strikes:
        sig["bad_obs"] = []
    else:
        sig["bad_obs"] = _prune_windowed_obs(sig["bad_obs"], sample_ts, cfg.strike_window_s)

    if ticket is None or ticket["status"] == "RECOVERED":
        sig["good_obs"] = []
        return

    sig["good_obs"] = _record_windowed_obs(sig["good_obs"], obs_key, sample_ts, cfg.recovery_window_s)
    if len(sig["good_obs"]) >= cfg.recoveries:
        _recover_ticket(
            conn, int(ticket["id"]), device_id, category, evidence, len(sig["good_obs"]), obs_id, now_ts
        )
        sig["good_obs"] = []
        stats["recovered"] += 1
    else:
        conn.execute(
            """
            UPDATE tickets
            SET recovery_count = ?, last_eval_obs_id = ?, updated_at = ?
            WHERE id = ?
            """,
            (len(sig["good_obs"]), obs_id, now_ts, ticket["id"]),
        )
        _log_event(conn, int(ticket["id"]), now_ts, "RECOVERY_PROGRESS", evidence, obs_id)


def _evaluate_group_recovery(
    conn: sqlite3.Connection,
    dev_map: dict[str, Any],
    ticket: sqlite3.Row,
    device_id: str,
    category: str,
    updated_sub_key: str,
    evidence: str,
    obs_id: int | None,
    cfg: EvalConfig,
    now_ts: float,
    stats: dict[str, int],
) -> None:
    """Evaluate overall multi-subsignal recovery independently from per-subsignal state."""
    if ticket["status"] != "OPEN":
        return

    fault_keys = [
        k for k, v in dev_map.items() if isinstance(v, dict) and v.get("state") == "fault"
    ]
    elevated_keys = [
        k for k, v in dev_map.items() if isinstance(v, dict) and bool(v.get("elevated"))
    ]

    if not fault_keys and not elevated_keys:
        _recover_ticket(
            conn, int(ticket["id"]), device_id, category, evidence, cfg.recoveries, obs_id, now_ts
        )
        stats["recovered"] += 1
        return

    # Expose recovery progress only when the updated subsignal is the sole remaining blocker.
    blockers = set(fault_keys) | set(elevated_keys)
    if blockers == {updated_sub_key}:
        sub = dev_map[updated_sub_key]
        prog = len(sub.get("good_obs") or [])
        if prog > 0:
            conn.execute(
                """
                UPDATE tickets
                SET recovery_count = ?, last_eval_obs_id = ?, updated_at = ?
                WHERE id = ?
                """,
                (prog, obs_id, now_ts, ticket["id"]),
            )
            _log_event(conn, int(ticket["id"]), now_ts, "RECOVERY_PROGRESS", evidence, obs_id)
            return

    if int(ticket["recovery_count"]) != 0:
        conn.execute(
            "UPDATE tickets SET recovery_count = 0, last_eval_obs_id = ?, updated_at = ? WHERE id = ?",
            (obs_id, now_ts, ticket["id"]),
        )


def _apply_subsignal(
    conn: sqlite3.Connection,
    group_state: dict[str, Any],
    device_id: str,
    category: str,
    sub_key: str,
    outcome: str,  # 'bad' | 'band' | 'good'
    evidence: str,
    obs_key: str,
    obs_id: int | None,
    sample_ts: float,
    cfg: EvalConfig,
    now_ts: float,
    stats: dict[str, int],
    *,
    immediate_open: bool = False,
    throttle_update_s: float = 0.0,
) -> None:
    """Maintain independent per-subsignal fault/recovery state, then evaluate overall recovery."""
    dev_map = group_state.setdefault(device_id, {})
    ticket = _get_active_ticket(conn, device_id, category)

    if ticket is None:
        # Operator closed prior ticket; reset old fault/elevated flags only.
        for entry in dev_map.values():
            if isinstance(entry, dict) and (entry.get("state") == "fault" or entry.get("elevated")):
                entry["state"] = "ok"
                entry["elevated"] = False
                entry["good_obs"] = []

    sub = dev_map.setdefault(
        sub_key,
        {
            "state": "ok",
            "elevated": False,
            "bad_obs": [],
            "good_obs": [],
            "last_update_ts": 0.0,
        },
    )
    sub["bad_obs"] = list(sub.get("bad_obs") or [])
    sub["good_obs"] = list(sub.get("good_obs") or [])

    if outcome == "band":
        sub["bad_obs"] = _prune_windowed_obs(sub["bad_obs"], sample_ts, cfg.strike_window_s)
        sub["good_obs"] = []
        if ticket is not None and ticket["status"] == "OPEN":
            _evaluate_group_recovery(
                conn, dev_map, ticket, device_id, category, sub_key, evidence, obs_id, cfg, now_ts, stats
            )
        return

    if outcome == "bad":
        sub["elevated"] = True
        sub["good_obs"] = []
        if immediate_open:
            strike_target = 1
            sub["bad_obs"] = [{"key": obs_key, "ts": sample_ts}]
        else:
            strike_target = cfg.strikes
            sub["bad_obs"] = _record_windowed_obs(sub["bad_obs"], obs_key, sample_ts, cfg.strike_window_s)

        if ticket is None:
            if len(sub["bad_obs"]) >= strike_target:
                sub["state"] = "fault"
                sub["last_update_ts"] = now_ts
                _open_ticket(conn, device_id, category, evidence, len(sub["bad_obs"]), obs_id, now_ts)
                sub["bad_obs"] = []
                stats["opened"] += 1
        elif ticket["status"] == "OPEN":
            # Never clear an unconfirmed subsignal's bad_obs before it reaches strike_target.
            if sub.get("state") != "fault" and len(sub["bad_obs"]) >= strike_target:
                sub["state"] = "fault"
                sub["bad_obs"] = []
            elif sub.get("state") == "fault":
                sub["bad_obs"] = []

            should_log = (
                throttle_update_s <= 0.0
                or (now_ts - float(sub.get("last_update_ts", 0.0))) >= throttle_update_s
                or int(ticket["recovery_count"]) != 0
            )
            if should_log:
                sub["last_update_ts"] = now_ts
                new_strikes = int(ticket["strike_count"]) + 1
                conn.execute(
                    """
                    UPDATE tickets
                    SET evidence = ?, strike_count = ?, recovery_count = 0,
                        last_eval_obs_id = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (evidence, new_strikes, obs_id, now_ts, ticket["id"]),
                )
                _log_event(conn, int(ticket["id"]), now_ts, "EVIDENCE_UPDATED", evidence, obs_id)
        elif ticket["status"] == "RECOVERED":
            # Immediately invalidate RECOVERED closure eligibility upon fresh abnormal evidence.
            sub["state"] = "fault"
            sub["last_update_ts"] = now_ts
            new_strikes = int(ticket["strike_count"]) + 1
            _reopen_ticket(
                conn, int(ticket["id"]), device_id, category, evidence, new_strikes, obs_id, now_ts
            )
            sub["bad_obs"] = []
            stats["reopened"] += 1
        return

    # outcome == 'good' (caller already verified freshness)
    if cfg.consecutive_strikes:
        sub["bad_obs"] = []
    else:
        sub["bad_obs"] = _prune_windowed_obs(sub["bad_obs"], sample_ts, cfg.strike_window_s)

    if ticket is None or ticket["status"] == "RECOVERED":
        sub["state"] = "ok"
        sub["elevated"] = False
        sub["good_obs"] = []
        return

    # Independent per-subsignal recovery progression:
    if sub.get("state") == "fault":
        sub["good_obs"] = _record_windowed_obs(sub["good_obs"], obs_key, sample_ts, cfg.recovery_window_s)
        if len(sub["good_obs"]) >= cfg.recoveries:
            sub["state"] = "ok"
            sub["elevated"] = False
            sub["good_obs"] = []
    elif bool(sub.get("elevated")):
        # Sub-threshold elevation: if another formal fault is active, clear immediately on cool;
        # if this elevation is the sole remaining blocker of the OPEN ticket, require full windowed recovery.
        other_faults = [
            k for k, v in dev_map.items() if k != sub_key and isinstance(v, dict) and v.get("state") == "fault"
        ]
        if other_faults:
            sub["elevated"] = False
            sub["good_obs"] = []
        else:
            sub["good_obs"] = _record_windowed_obs(sub["good_obs"], obs_key, sample_ts, cfg.recovery_window_s)
            if len(sub["good_obs"]) >= cfg.recoveries:
                sub["elevated"] = False
                sub["good_obs"] = []
    else:
        # Healthy subsignal that was never faulted/elevated cannot recover another subsignal's fault.
        return

    # Evaluate overall ticket recovery separately from subsignal updates.
    _evaluate_group_recovery(
        conn, dev_map, ticket, device_id, category, sub_key, evidence, obs_id, cfg, now_ts, stats
    )


def _evaluate_heartbeats(
    conn: sqlite3.Connection,
    cfg: EvalConfig,
    now_ts: float,
    stats: dict[str, int],
) -> None:
    """Periodic per-active-device staleness check even when no new rows arrive."""
    with db.write_transaction(conn):
        _, hb_state = _load_state(conn, "heartbeats")
        _, sensor_state = _load_state(conn, "sensor_health")
        tel_map = hb_state.setdefault("telemetry", {})
        hw_map = hb_state.setdefault("hardware", {})
        changed = False
        sensor_changed = False
        throttle_s = max(10.0, cfg.heartbeat_timeout_s / 2.0)

        for dev, entry in sorted(tel_map.items()):
            last_ts = float(entry.get("last_fresh_ts", now_ts))
            silence_s = max(0.0, now_ts - last_ts)
            if silence_s < cfg.heartbeat_timeout_s:
                continue
            stats["heartbeat_stale_checks"] += 1
            ev = f"heartbeat_stale: no fresh telemetry for {silence_s:.1f}s (timeout={cfg.heartbeat_timeout_s:.1f}s)"
            ticket = _get_active_ticket(conn, dev, "unreachable")
            if ticket is None:
                _open_ticket(conn, dev, "unreachable", ev, 1, None, now_ts)
                entry["good_obs"] = []
                entry["last_stale_note_ts"] = now_ts
                stats["opened"] += 1
                changed = True
            elif ticket["status"] == "RECOVERED":
                new_strikes = int(ticket["strike_count"]) + 1
                _reopen_ticket(conn, int(ticket["id"]), dev, "unreachable", ev, new_strikes, None, now_ts)
                entry["good_obs"] = []
                entry["last_stale_note_ts"] = now_ts
                stats["reopened"] += 1
                changed = True
            else:
                if entry.get("good_obs"):
                    entry["good_obs"] = []
                    changed = True
                if (now_ts - float(entry.get("last_stale_note_ts", 0.0))) >= throttle_s or int(ticket["recovery_count"]) != 0:
                    entry["last_stale_note_ts"] = now_ts
                    conn.execute(
                        """
                        UPDATE tickets
                        SET evidence = ?, recovery_count = 0, updated_at = ?
                        WHERE id = ?
                        """,
                        (ev, now_ts, ticket["id"]),
                    )
                    _log_event(conn, int(ticket["id"]), now_ts, "EVIDENCE_UPDATED", ev, None)
                    changed = True

        for sensor_dev, entry in sorted(hw_map.items()):
            last_ts = float(entry.get("last_fresh_ts", now_ts))
            silence_s = max(0.0, now_ts - last_ts)
            if silence_s < cfg.heartbeat_timeout_s:
                continue
            stats["heartbeat_stale_checks"] += 1
            target_dev = str(entry.get("target_device_id", "unknown"))
            ev = (
                f"{sensor_dev} heartbeat_stale: no fresh hardware telemetry for {silence_s:.1f}s "
                f"(timeout={cfg.heartbeat_timeout_s:.1f}s, target={target_dev})"
            )
            _apply_subsignal(
                conn,
                sensor_state,
                sensor_dev,
                "anomaly",
                "sensor_heartbeat",
                "bad",
                ev,
                f"hw_hb:{sensor_dev}:{int(now_ts)}",
                None,
                now_ts,
                cfg,
                now_ts,
                stats,
                immediate_open=True,
                throttle_update_s=throttle_s,
            )
            sensor_changed = True

        if changed:
            _save_state(conn, "heartbeats", 0, hb_state, now_ts)
        if sensor_changed:
            _save_state(conn, "sensor_health", 0, sensor_state, now_ts)


def evaluate_once(
    conn: sqlite3.Connection,
    cfg: EvalConfig,
    now_ts: float | None = None,
) -> dict[str, int]:
    now = time.time() if now_ts is None else now_ts
    stats = {
        "telemetry_rows": 0,
        "hardware_rows": 0,
        "probe_rows": 0,
        "skipped_stale_or_delayed": 0,
        "unknown_obs": 0,
        "gateway_failed_obs": 0,
        "heartbeat_stale_checks": 0,
        "opened": 0,
        "recovered": 0,
        "reopened": 0,
    }

    # 1. Telemetry stream (CPU, RAM, disk, CPU temp, host heartbeat)
    last_t_id, _ = _load_state(conn, "telemetry")
    t_rows = conn.execute(
        """
        SELECT id, received_at, collected_at, send_delay_s, is_delayed, device_id, cpu, ram, disk, temp
        FROM telemetry
        WHERE id > ?
        ORDER BY id
        """,
        (last_t_id,),
    ).fetchall()
    for row in t_rows:
        obs_id = int(row["id"])
        stats["telemetry_rows"] += 1
        with db.write_transaction(conn):
            last_t_id, t_state = _load_state(conn, "telemetry")
            _, thermal_state = _load_state(conn, "shared_thermal")
            _, hb_state = _load_state(conn, "heartbeats")
            if obs_id <= last_t_id:
                continue
            signals = t_state.setdefault("signals", {})
            tel_hb = hb_state.setdefault("telemetry", {})
            fresh, est_age, sample_ts = is_sample_fresh(
                row["received_at"], row["send_delay_s"], row["is_delayed"], now, cfg
            )
            if not fresh:
                stats["skipped_stale_or_delayed"] += 1
            else:
                dev = str(row["device_id"])
                obs_key = f"telemetry:{obs_id}"

                # Record fresh heartbeat and advance windowed unreachable recovery if open.
                hb_entry = tel_hb.setdefault(
                    dev, {"last_fresh_ts": sample_ts, "last_obs_id": 0, "last_stale_note_ts": 0.0, "good_obs": []}
                )
                hb_entry["last_fresh_ts"] = max(float(hb_entry.get("last_fresh_ts", sample_ts)), sample_ts)
                hb_entry["last_obs_id"] = obs_id
                hb_ticket = _get_active_ticket(conn, dev, "unreachable")
                if hb_ticket is not None and hb_ticket["status"] == "OPEN":
                    good_obs = _record_windowed_obs(
                        hb_entry.get("good_obs") or [], obs_key, sample_ts, cfg.recovery_window_s
                    )
                    hb_entry["good_obs"] = good_obs
                    hb_ev = f"heartbeat_recovered: fresh telemetry obs={obs_id} (est_age={est_age:.2f}s)"
                    if len(good_obs) >= cfg.recoveries:
                        _recover_ticket(
                            conn, int(hb_ticket["id"]), dev, "unreachable", hb_ev, len(good_obs), obs_id, now
                        )
                        hb_entry["good_obs"] = []
                        stats["recovered"] += 1
                    else:
                        conn.execute(
                            """
                            UPDATE tickets
                            SET recovery_count = ?, last_eval_obs_id = ?, updated_at = ?
                            WHERE id = ?
                            """,
                            (len(good_obs), obs_id, now, hb_ticket["id"]),
                        )
                        _log_event(conn, int(hb_ticket["id"]), now, "RECOVERY_PROGRESS", hb_ev, obs_id)
                else:
                    hb_entry["good_obs"] = []
                _save_state(conn, "heartbeats", 0, hb_state, now)

                for cat, val, open_t, rec_t in (
                    ("cpu", float(row["cpu"]), cfg.cpu_open_threshold, cfg.cpu_recover_threshold),
                    ("ram", float(row["ram"]), cfg.ram_open_threshold, cfg.ram_recover_threshold),
                    ("disk", float(row["disk"]), cfg.disk_open_threshold, cfg.disk_recover_threshold),
                ):
                    outcome = _classify_threshold(val, open_t, rec_t)
                    ev = f"{cat}={val:.2f}% (open>={open_t:.2f}%, recover<={rec_t:.2f}%, est_age={est_age:.2f}s)"
                    _apply_signal(conn, signals, dev, cat, outcome, ev, obs_key, obs_id, sample_ts, cfg, now, stats)

                if row["temp"] is not None:
                    temp_v = float(row["temp"])
                    t_out = _classify_threshold(
                        temp_v, cfg.cpu_temp_open_threshold, cfg.cpu_temp_recover_threshold
                    )
                    t_ev = (
                        f"cpu_temp={temp_v:.2f}C "
                        f"(open>={cfg.cpu_temp_open_threshold:.2f}C, recover<={cfg.cpu_temp_recover_threshold:.2f}C, "
                        f"est_age={est_age:.2f}s)"
                    )
                    _apply_subsignal(
                        conn,
                        thermal_state,
                        dev,
                        "thermal",
                        "cpu_temp",
                        t_out,
                        t_ev,
                        obs_key,
                        obs_id,
                        sample_ts,
                        cfg,
                        now,
                        stats,
                    )
                    _save_state(conn, "shared_thermal", 0, thermal_state, now)
            _save_state(conn, "telemetry", obs_id, t_state, now)

    # 2. Hardware telemetry stream (sensor health isolated from thermal overheating)
    last_h_id, _ = _load_state(conn, "hardware_telemetry")
    h_rows = conn.execute(
        """
        SELECT id, received_at, collected_at, send_delay_s, is_delayed,
               device_id, target_device_id, sensor_ok, raw_status, surface
        FROM hardware_telemetry
        WHERE id > ?
        ORDER BY id
        """,
        (last_h_id,),
    ).fetchall()
    for row in h_rows:
        obs_id = int(row["id"])
        stats["hardware_rows"] += 1
        with db.write_transaction(conn):
            last_h_id, h_state = _load_state(conn, "hardware_telemetry")
            _, thermal_state = _load_state(conn, "shared_thermal")
            _, sensor_state = _load_state(conn, "sensor_health")
            _, hb_state = _load_state(conn, "heartbeats")
            if obs_id <= last_h_id:
                continue
            fresh, est_age, sample_ts = is_sample_fresh(
                row["received_at"], row["send_delay_s"], row["is_delayed"], now, cfg
            )
            if not fresh:
                stats["skipped_stale_or_delayed"] += 1
            else:
                sensor_dev = str(row["device_id"])
                target_dev = str(row["target_device_id"])
                obs_key = f"hardware_telemetry:{obs_id}"

                hw_hb = hb_state.setdefault("hardware", {})
                hb_entry = hw_hb.setdefault(
                    sensor_dev,
                    {"target_device_id": target_dev, "last_fresh_ts": sample_ts, "last_obs_id": 0, "last_stale_note_ts": 0.0},
                )
                hb_entry["target_device_id"] = target_dev
                hb_entry["last_fresh_ts"] = max(float(hb_entry.get("last_fresh_ts", sample_ts)), sample_ts)
                hb_entry["last_obs_id"] = obs_id
                _save_state(conn, "heartbeats", 0, hb_state, now)

                _apply_subsignal(
                    conn,
                    sensor_state,
                    sensor_dev,
                    "anomaly",
                    "sensor_heartbeat",
                    "good",
                    f"{sensor_dev} heartbeat_ok obs={obs_id} (est_age={est_age:.2f}s, target={target_dev})",
                    obs_key,
                    obs_id,
                    sample_ts,
                    cfg,
                    now,
                    stats,
                )

                if int(row["sensor_ok"]) == 1:
                    s_ev = f"{sensor_dev} sensor_ok=true raw_status={row['raw_status']} (target={target_dev})"
                    _apply_subsignal(
                        conn,
                        sensor_state,
                        sensor_dev,
                        "anomaly",
                        "sensor_fault",
                        "good",
                        s_ev,
                        obs_key,
                        obs_id,
                        sample_ts,
                        cfg,
                        now,
                        stats,
                    )
                    if row["surface"] is not None:
                        surf = float(row["surface"])
                        sf_out = _classify_threshold(
                            surf, cfg.surface_temp_open_threshold, cfg.surface_temp_recover_threshold
                        )
                        sf_ev = (
                            f"{sensor_dev} surface={surf:.2f}C "
                            f"(open>={cfg.surface_temp_open_threshold:.2f}C, "
                            f"recover<={cfg.surface_temp_recover_threshold:.2f}C, est_age={est_age:.2f}s)"
                        )
                        _apply_subsignal(
                            conn,
                            thermal_state,
                            target_dev,
                            "thermal",
                            "hw_surface",
                            sf_out,
                            sf_ev,
                            obs_key,
                            obs_id,
                            sample_ts,
                            cfg,
                            now,
                            stats,
                        )
                        _save_state(conn, "shared_thermal", 0, thermal_state, now)
                else:
                    s_ev = (
                        f"{sensor_dev} sensor_ok=false raw_status={row['raw_status']} "
                        f"(target={target_dev}, est_age={est_age:.2f}s)"
                    )
                    _apply_subsignal(
                        conn,
                        sensor_state,
                        sensor_dev,
                        "anomaly",
                        "sensor_fault",
                        "bad",
                        s_ev,
                        obs_key,
                        obs_id,
                        sample_ts,
                        cfg,
                        now,
                        stats,
                    )
                _save_state(conn, "sensor_health", 0, sensor_state, now)
            _save_state(conn, "hardware_telemetry", obs_id, h_state, now)

    # 3. Layered probe cycles (gateway failure alone does NOT trigger unreachable)
    last_p_id, _ = _load_state(conn, "probe_cycles")
    p_rows = conn.execute(
        """
        SELECT id, received_at, collected_at, send_delay_s, is_delayed, device_id, probe_cycle_id
        FROM probe_cycles
        WHERE id > ?
        ORDER BY id
        """,
        (last_p_id,),
    ).fetchall()
    for row in p_rows:
        obs_id = int(row["id"])
        stats["probe_rows"] += 1
        with db.write_transaction(conn):
            last_p_id, p_state = _load_state(conn, "probe_cycles")
            if obs_id <= last_p_id:
                continue
            signals = p_state.setdefault("signals", {})
            gw_meta = p_state.setdefault("gateway_status", {})
            fresh, est_age, sample_ts = is_sample_fresh(
                row["received_at"], row["send_delay_s"], row["is_delayed"], now, cfg
            )
            if not fresh:
                stats["skipped_stale_or_delayed"] += 1
            else:
                dev = str(row["device_id"])
                cyc_id = str(row["probe_cycle_id"])
                obs_key = f"probe_cycles:{obs_id}"
                check_rows = conn.execute(
                    """
                    SELECT layer, status, ok, http_status, latency_ms, error_detail, skip_reason
                    FROM probe_results
                    WHERE cycle_id = ?
                    """,
                    (obs_id,),
                ).fetchall()
                checks = [dict(r) for r in check_rows]
                by_layer = {c["layer"]: c for c in checks}
                health = db.classify_probe_cycle(checks)

                if health.get("gateway") == "failed":
                    stats["gateway_failed_obs"] += 1
                    gw_meta[dev] = {
                        "streak": int((gw_meta.get(dev) or {}).get("streak", 0)) + 1,
                        "last_cycle": cyc_id,
                    }
                elif health.get("gateway") == "healthy":
                    gw_meta[dev] = {"streak": 0, "last_cycle": cyc_id}

                for layer, cat in PROBE_LAYER_CATEGORY.items():
                    h_val = health[layer]
                    chk = by_layer.get(layer) or {}
                    if h_val == "healthy":
                        ev = (
                            f"cycle={cyc_id} layer={layer} healthy "
                            f"http={chk.get('http_status')} latency_ms={chk.get('latency_ms')} "
                            f"est_age={est_age:.2f}s"
                        )
                        outcome = "good"
                    elif h_val == "failed":
                        ev = (
                            f"cycle={cyc_id} layer={layer} failed "
                            f"http={chk.get('http_status')} error={chk.get('error_detail')} "
                            f"est_age={est_age:.2f}s"
                        )
                        outcome = "bad"
                    else:
                        ev = (
                            f"cycle={cyc_id} layer={layer} unknown "
                            f"status={chk.get('status')} skip={chk.get('skip_reason')}"
                        )
                        outcome = "unknown"
                    _apply_signal(conn, signals, dev, cat, outcome, ev, obs_key, obs_id, sample_ts, cfg, now, stats)
            _save_state(conn, "probe_cycles", obs_id, p_state, now)

    # 4. Always evaluate periodic heartbeat staleness even when no new rows arrived.
    _evaluate_heartbeats(conn, cfg, now, stats)
    return stats


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="AIOps incident evaluator and ticket lifecycle worker")
    p.add_argument("--db", default=os.environ.get("AIOPS_DB_PATH", DEFAULT_DB_PATH))
    p.add_argument("--strikes", type=int, default=3)
    p.add_argument("--strike-window", type=float, default=60.0)
    p.add_argument("--consecutive-strikes", action="store_true")
    p.add_argument("--recoveries", type=int, default=3)
    p.add_argument("--recovery-window", type=float, default=60.0)
    p.add_argument("--max-sample-age", type=float, default=15.0)
    p.add_argument("--heartbeat-timeout", type=float, default=30.0)
    p.add_argument("--cpu-open", type=float, default=85.0)
    p.add_argument("--cpu-recover", type=float, default=75.0)
    p.add_argument("--ram-open", type=float, default=85.0)
    p.add_argument("--ram-recover", type=float, default=75.0)
    p.add_argument("--disk-open", type=float, default=90.0)
    p.add_argument("--disk-recover", type=float, default=80.0)
    p.add_argument("--cpu-temp-open", type=float, default=85.0)
    p.add_argument("--cpu-temp-recover", type=float, default=75.0)
    p.add_argument("--surface-temp-open", type=float, default=45.0)
    p.add_argument("--surface-temp-recover", type=float, default=40.0)
    p.add_argument("--poll-interval", type=float, default=1.0)
    p.add_argument("--init-cursors-latest", action="store_true")
    p.add_argument("--once", action="store_true")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    cfg = EvalConfig(
        strikes=args.strikes,
        strike_window_s=args.strike_window,
        consecutive_strikes=args.consecutive_strikes,
        recoveries=args.recoveries,
        recovery_window_s=args.recovery_window,
        max_sample_age_s=args.max_sample_age,
        heartbeat_timeout_s=args.heartbeat_timeout,
        cpu_open_threshold=args.cpu_open,
        cpu_recover_threshold=args.cpu_recover,
        ram_open_threshold=args.ram_open,
        ram_recover_threshold=args.ram_recover,
        disk_open_threshold=args.disk_open,
        disk_recover_threshold=args.disk_recover,
        cpu_temp_open_threshold=args.cpu_temp_open,
        cpu_temp_recover_threshold=args.cpu_temp_recover,
        surface_temp_open_threshold=args.surface_temp_open,
        surface_temp_recover_threshold=args.surface_temp_recover,
    )
    db.init_db(args.db)
    conn = db.get_connection(args.db, busy_timeout_ms=db.WORKER_BUSY_TIMEOUT_MS)
    try:
        if args.init_cursors_latest:
            inited = init_cursors_latest(conn)
            print(f"[evaluator] init_cursors_latest={inited}", flush=True)

        stop_event = threading.Event()

        def _stop(_sig: int, _frame: Any) -> None:
            stop_event.set()

        signal.signal(signal.SIGINT, _stop)
        signal.signal(signal.SIGTERM, _stop)

        while not stop_event.is_set():
            stats = evaluate_once(conn, cfg)
            if (
                any(stats[k] > 0 for k in ("opened", "recovered", "reopened", "heartbeat_stale_checks"))
                or args.once
            ):
                print(f"[evaluator] {stats}", flush=True)
            if args.once:
                return 0
            stop_event.wait(max(0.2, args.poll_interval))
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
