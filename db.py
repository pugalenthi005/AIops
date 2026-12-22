from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from contextlib import contextmanager
from typing import Any, Iterator

# Aligned timeout constants (single source of truth):
# Collectors use a 3.0s HTTP timeout and retry idempotently with backoff.
# Ingest API waits at most 1.0s on SQLite locks, then returns 503 + Retry-After: 1
# so callers receive a clean retryable error before their 3.0s HTTP timeout.
COLLECTOR_HTTP_TIMEOUT_S = 3.0
COLLECTOR_RETRY_BACKOFF_S = (0.5, 1.0, 2.0)
INGEST_BUSY_TIMEOUT_MS = 1000
WORKER_BUSY_TIMEOUT_MS = 5000
MAX_FRESH_SAMPLE_AGE_S = 15.0
MAX_SQLITE_INT = 9223372036854775807

SCHEMA_STATEMENTS = [
    # 1. Software telemetry from agent.py
    """
    CREATE TABLE IF NOT EXISTS telemetry (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        received_at REAL NOT NULL,
        collected_at REAL NOT NULL CHECK (collected_at >= 0),
        send_delay_s REAL NOT NULL CHECK (send_delay_s >= 0),
        is_delayed INTEGER NOT NULL DEFAULT 0 CHECK (is_delayed IN (0, 1)),
        delay_reason TEXT CHECK (delay_reason IS NULL OR delay_reason IN ('send_delay', 'out_of_order')),
        device_id TEXT NOT NULL,
        device_profile TEXT NOT NULL CHECK (device_profile IN ('laptop_rehearsal', 'pi4_prod')),
        source TEXT NOT NULL CHECK (source = 'agent'),
        boot_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        seq INTEGER NOT NULL CHECK (seq >= 0),
        device_uptime_s REAL CHECK (device_uptime_s IS NULL OR device_uptime_s >= 0),
        cpu REAL NOT NULL CHECK (cpu >= 0 AND cpu <= 100),
        ram REAL NOT NULL CHECK (ram >= 0 AND ram <= 100),
        disk REAL NOT NULL CHECK (disk >= 0 AND disk <= 100),
        disk_path TEXT NOT NULL DEFAULT '/',
        temp REAL CHECK (temp IS NULL OR (temp >= -55 AND temp <= 150)),
        rx INTEGER CHECK (rx IS NULL OR rx >= 0),
        tx INTEGER CHECK (tx IS NULL OR tx >= 0),
        payload_hash TEXT NOT NULL,
        CHECK (
            (is_delayed = 0 AND delay_reason IS NULL)
            OR
            (is_delayed = 1 AND delay_reason IS NOT NULL)
        ),
        UNIQUE(device_id, source, session_id, seq)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_telemetry_device_source_time
    ON telemetry(device_id, source, received_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_telemetry_device_source_fresh_time
    ON telemetry(device_id, source, is_delayed, received_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_telemetry_device_source_id
    ON telemetry(device_id, source, id)
    """,

    # 2. Hardware telemetry from serial_bridge.py (ESP32 + DS18B20)
    """
    CREATE TABLE IF NOT EXISTS hardware_telemetry (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        received_at REAL NOT NULL,
        collected_at REAL NOT NULL CHECK (collected_at >= 0),
        send_delay_s REAL NOT NULL CHECK (send_delay_s >= 0),
        is_delayed INTEGER NOT NULL DEFAULT 0 CHECK (is_delayed IN (0, 1)),
        delay_reason TEXT CHECK (delay_reason IS NULL OR delay_reason IN ('send_delay', 'out_of_order')),
        device_id TEXT NOT NULL,
        target_device_id TEXT NOT NULL,
        device_profile TEXT NOT NULL CHECK (device_profile IN ('laptop_rehearsal', 'pi4_prod')),
        source TEXT NOT NULL CHECK (source = 'serial_bridge'),
        boot_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        seq INTEGER NOT NULL CHECK (seq >= 0),
        device_uptime_s REAL CHECK (device_uptime_s IS NULL OR device_uptime_s >= 0),
        surface REAL CHECK (surface IS NULL OR (surface >= -55 AND surface <= 125)),
        sensor_ok INTEGER NOT NULL CHECK (sensor_ok IN (0, 1)),
        voltage REAL CHECK (voltage IS NULL OR (voltage >= 0 AND voltage <= 60)),
        current REAL CHECK (current IS NULL OR (current >= 0 AND current <= 50)),
        raw_status TEXT NOT NULL CHECK (
            raw_status IN ('ok', 'sensor_disconnected', 'power_on_reset_85c', 'out_of_range', 'missing', 'read_error')
        ),
        payload_hash TEXT NOT NULL,
        CHECK (
            (sensor_ok = 1 AND surface IS NOT NULL AND raw_status = 'ok')
            OR
            (sensor_ok = 0 AND surface IS NULL AND raw_status != 'ok')
        ),
        CHECK (
            (is_delayed = 0 AND delay_reason IS NULL)
            OR
            (is_delayed = 1 AND delay_reason IS NOT NULL)
        ),
        UNIQUE(device_id, source, session_id, seq)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_hw_device_source_time
    ON hardware_telemetry(device_id, source, received_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_hw_target_fresh_time
    ON hardware_telemetry(target_device_id, is_delayed, received_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_hw_device_source_id
    ON hardware_telemetry(device_id, source, id)
    """,

    # 3. Atomic probe cycles (parent) and per-layer results (child)
    """
    CREATE TABLE IF NOT EXISTS probe_cycles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        received_at REAL NOT NULL,
        collected_at REAL NOT NULL CHECK (collected_at >= 0),
        send_delay_s REAL NOT NULL CHECK (send_delay_s >= 0),
        is_delayed INTEGER NOT NULL DEFAULT 0 CHECK (is_delayed IN (0, 1)),
        delay_reason TEXT CHECK (delay_reason IS NULL OR delay_reason IN ('send_delay', 'out_of_order')),
        probe_cycle_id TEXT NOT NULL UNIQUE,
        device_id TEXT NOT NULL,
        device_profile TEXT NOT NULL CHECK (device_profile IN ('laptop_rehearsal', 'pi4_prod')),
        source TEXT NOT NULL CHECK (source = 'probe_runner'),
        session_id TEXT NOT NULL,
        seq INTEGER NOT NULL CHECK (seq >= 0),
        payload_hash TEXT NOT NULL,
        CHECK (
            (is_delayed = 0 AND delay_reason IS NULL)
            OR
            (is_delayed = 1 AND delay_reason IS NOT NULL)
        ),
        UNIQUE(device_id, source, session_id, seq)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_probe_cycles_device_source_time
    ON probe_cycles(device_id, source, received_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_probe_cycles_device_source_fresh_time
    ON probe_cycles(device_id, source, is_delayed, received_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_probe_cycles_device_source_id
    ON probe_cycles(device_id, source, id)
    """,
    """
    CREATE TABLE IF NOT EXISTS probe_results (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        cycle_id INTEGER NOT NULL REFERENCES probe_cycles(id) ON DELETE CASCADE,
        layer TEXT NOT NULL CHECK (layer IN ('gateway', 'web', 'api', 'db')),
        target_url TEXT,
        status TEXT NOT NULL CHECK (status IN ('ok', 'fail', 'skipped')),
        ok INTEGER CHECK (ok IS NULL OR ok IN (0, 1)),
        http_status INTEGER CHECK (http_status IS NULL OR (http_status >= 100 AND http_status <= 599)),
        latency_ms REAL CHECK (latency_ms IS NULL OR latency_ms >= 0),
        error_detail TEXT,
        skip_reason TEXT CHECK (
            skip_reason IS NULL OR skip_reason IN (
                'masked_by_gateway', 'masked_by_web', 'masked_by_api', 'not_configured'
            )
        ),
        CHECK (
            (
                status = 'ok'
                AND ok IS NOT NULL
                AND ok = 1
                AND error_detail IS NULL
                AND skip_reason IS NULL
                AND (
                    (
                        layer IN ('web', 'api', 'db')
                        AND http_status IS NOT NULL
                        AND http_status >= 200
                        AND http_status <= 299
                    )
                    OR
                    (
                        layer = 'gateway'
                        AND (http_status IS NULL OR (http_status >= 200 AND http_status <= 299))
                    )
                )
            )
            OR
            (
                status = 'fail'
                AND ok IS NOT NULL
                AND ok = 0
                AND skip_reason IS NULL
                AND (
                    (http_status IS NOT NULL AND (http_status < 200 OR http_status > 299))
                    OR
                    (error_detail IS NOT NULL AND length(trim(error_detail)) > 0)
                )
            )
            OR
            (
                status = 'skipped'
                AND ok IS NULL
                AND http_status IS NULL
                AND latency_ms IS NULL
                AND error_detail IS NULL
                AND skip_reason IS NOT NULL
            )
        ),
        UNIQUE(cycle_id, layer)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_probe_results_cycle_id
    ON probe_results(cycle_id)
    """,

    # 4. Tickets with partial unique index for active incidents
    """
    CREATE TABLE IF NOT EXISTS tickets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id TEXT NOT NULL,
        category TEXT NOT NULL CHECK (
            category IN ('cpu', 'ram', 'disk', 'thermal', 'web', 'api', 'db', 'unreachable', 'anomaly')
        ),
        severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
        owner TEXT NOT NULL CHECK (
            owner IN ('system', 'application', 'database', 'hardware', 'infrastructure')
        ),
        evidence TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('OPEN', 'RECOVERED', 'CLOSED')),
        strike_count INTEGER NOT NULL DEFAULT 0 CHECK (strike_count >= 0),
        recovery_count INTEGER NOT NULL DEFAULT 0 CHECK (recovery_count >= 0),
        last_eval_obs_id INTEGER,
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL,
        recovered_at REAL,
        closed_at REAL,
        feedback_label TEXT CHECK (feedback_label IS NULL OR feedback_label IN ('true_incident', 'false_alarm'))
    )
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS uq_tickets_active_device_category
    ON tickets(device_id, category)
    WHERE status IN ('OPEN', 'RECOVERED')
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_tickets_status_updated
    ON tickets(status, updated_at DESC)
    """,

    # 5. Append-only ticket lifecycle audit trail
    """
    CREATE TABLE IF NOT EXISTS ticket_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
        event_time REAL NOT NULL,
        event_type TEXT NOT NULL CHECK (
            event_type IN (
                'OPENED', 'EVIDENCE_UPDATED', 'RECOVERY_PROGRESS',
                'RECOVERED', 'REOPENED', 'CLOSED', 'FEEDBACK_TAGGED'
            )
        ),
        role TEXT NOT NULL,
        evidence TEXT NOT NULL,
        obs_id INTEGER
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_ticket_events_ticket_id
    ON ticket_events(ticket_id, id)
    """,

    # 6. Persisted evaluator cursors and hysteresis state (updated transactionally)
    """
    CREATE TABLE IF NOT EXISTS evaluator_state (
        stream_key TEXT PRIMARY KEY,
        last_evaluated_id INTEGER NOT NULL DEFAULT 0 CHECK (last_evaluated_id >= 0),
        state_json TEXT NOT NULL DEFAULT '{}',
        updated_at REAL NOT NULL
    )
    """,

    # 7. Persistent SMTP notification outbox (survives notifier restarts)
    """
    CREATE TABLE IF NOT EXISTS notification_outbox (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
        event_type TEXT NOT NULL,
        recipient_role TEXT NOT NULL CHECK (
            recipient_role IN ('system', 'application', 'database', 'hardware', 'infrastructure')
        ),
        subject TEXT NOT NULL,
        body TEXT NOT NULL,
        delivery_status TEXT NOT NULL DEFAULT 'PENDING' CHECK (
            delivery_status IN ('PENDING', 'SENDING', 'SENT', 'FAILED')
        ),
        attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
        max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts >= 1),
        next_retry_at REAL NOT NULL,
        last_error TEXT,
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL,
        sent_at REAL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_outbox_status_retry
    ON notification_outbox(delivery_status, next_retry_at)
    """,
]


def canonical_payload_hash(payload: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hex digest for canonical validated payload data."""
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def get_connection(db_path: str, busy_timeout_ms: int = WORKER_BUSY_TIMEOUT_MS) -> sqlite3.Connection:
    """Open a SQLite connection configured for explicit transactions and WAL safety."""
    if db_path != ":memory:":
        parent = os.path.dirname(os.path.abspath(db_path))
        os.makedirs(parent, exist_ok=True)

    conn = sqlite3.connect(db_path, timeout=busy_timeout_ms / 1000.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA synchronous = NORMAL")
    return conn


@contextmanager
def write_transaction(conn: sqlite3.Connection) -> Iterator[None]:
    """Run a block inside an explicit SQLite BEGIN IMMEDIATE transaction."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    else:
        if conn.in_transaction:
            conn.execute("COMMIT")


def init_db(db_path: str) -> str:
    """Enable WAL mode (for file-backed DBs) and initialize all tables and indexes."""
    conn = get_connection(db_path, busy_timeout_ms=WORKER_BUSY_TIMEOUT_MS)
    try:
        mode = str(conn.execute("PRAGMA journal_mode = WAL").fetchone()[0]).lower()
        if db_path != ":memory:" and mode != "wal":
            raise RuntimeError(f"Expected SQLite WAL mode, got '{mode}'")
        with write_transaction(conn):
            for statement in SCHEMA_STATEMENTS:
                conn.execute(statement)
        return mode
    finally:
        conn.close()


PROBE_LAYERS = ("gateway", "web", "api", "db")
HTTP_PROBE_LAYERS = ("web", "api", "db")


def is_fresh_for_recovery(
    received_at: float,
    is_delayed: int | bool,
    now_ts: float | None = None,
) -> bool:
    """Return True only for non-delayed observations within MAX_FRESH_SAMPLE_AGE_S."""
    if is_delayed:
        return False
    ref = time.time() if now_ts is None else now_ts
    age_s = ref - received_at
    return 0.0 <= age_s <= MAX_FRESH_SAMPLE_AGE_S


def classify_probe_cycle(checks: list[dict[str, Any]]) -> dict[str, str]:
    """Classify every layer as 'healthy', 'failed', or 'unknown'.

    Missing layers, skipped layers, and HTTP layers ('web', 'api', 'db') without
    2xx http_status evidence are treated as 'unknown', never 'healthy'.
    """
    by_layer = {chk["layer"]: chk for chk in checks}
    health: dict[str, str] = {}
    for layer in PROBE_LAYERS:
        chk = by_layer.get(layer)
        if chk is None:
            health[layer] = "unknown"
            continue
        status = chk.get("status")
        ok = chk.get("ok")
        http_status = chk.get("http_status")
        ok_is_true = ok is True or (type(ok) is int and ok == 1)
        ok_is_false = ok is False or (type(ok) is int and ok == 0)
        valid_http_code = (
            isinstance(http_status, int)
            and not isinstance(http_status, bool)
            and 200 <= http_status <= 299
        )
        if status == "ok" and ok_is_true:
            if layer in HTTP_PROBE_LAYERS:
                health[layer] = "healthy" if valid_http_code else "unknown"
            else:
                health[layer] = "healthy" if (http_status is None or valid_http_code) else "unknown"
        elif status == "fail" and ok_is_false:
            health[layer] = "failed"
        else:
            health[layer] = "unknown"
    return health
