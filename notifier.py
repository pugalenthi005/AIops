from __future__ import annotations

import argparse
import json
import os
import signal
import smtplib
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any

import db

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_PATH = os.path.join(BASE_DIR, "data", "monitor.db")

DEFAULT_ROLE_RECIPIENTS: dict[str, str] = {
    "system": "system@aiops.local",
    "application": "application@aiops.local",
    "database": "database@aiops.local",
    "hardware": "hardware@aiops.local",
    "infrastructure": "infrastructure@aiops.local",
}


@dataclass(frozen=True)
class SMTPConfig:
    host: str = "127.0.0.1"
    port: int = 1025
    tls_mode: str = "none"  # 'none' | 'starttls' | 'ssl'
    username: str = ""
    password: str = ""
    mail_from: str = "aiops-lab@aiops.local"
    timeout_s: float = 5.0
    retry_base_s: float = 2.0
    retry_max_s: float = 60.0
    stale_sending_s: float = 60.0
    recipients: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_ROLE_RECIPIENTS))


def _clean_header(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ").strip()


def _short_error(exc: Exception) -> str:
    text = f"{type(exc).__name__}: {exc}".replace("\r", " ").replace("\n", " ").strip()
    return text[:300]


def send_smtp_email(cfg: SMTPConfig, to_addr: str, subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["From"] = _clean_header(cfg.mail_from)
    msg["To"] = _clean_header(to_addr)
    msg["Subject"] = _clean_header(subject)
    msg.set_content(body)

    if cfg.tls_mode == "ssl":
        client_cm: Any = smtplib.SMTP_SSL(cfg.host, cfg.port, timeout=cfg.timeout_s)
    else:
        client_cm = smtplib.SMTP(cfg.host, cfg.port, timeout=cfg.timeout_s)

    with client_cm as smtp:
        if cfg.tls_mode == "starttls":
            smtp.starttls()
        if cfg.username and cfg.password:
            smtp.login(cfg.username, cfg.password)
        smtp.send_message(msg)


def recover_stale_sending(conn: sqlite3.Connection, now_ts: float, stale_after_s: float) -> int:
    cutoff = now_ts - stale_after_s
    with db.write_transaction(conn):
        cur_fail = conn.execute(
            """
            UPDATE notification_outbox
            SET delivery_status = 'FAILED', last_error = 'stale_sending_max_attempts', updated_at = ?
            WHERE delivery_status = 'SENDING' AND updated_at <= ? AND attempt_count >= max_attempts
            """,
            (now_ts, cutoff),
        )
        cur_retry = conn.execute(
            """
            UPDATE notification_outbox
            SET delivery_status = 'PENDING', next_retry_at = ?, last_error = 'recovered_stale_sending', updated_at = ?
            WHERE delivery_status = 'SENDING' AND updated_at <= ? AND attempt_count < max_attempts
            """,
            (now_ts, now_ts, cutoff),
        )
        return int(cur_fail.rowcount) + int(cur_retry.rowcount)


def process_outbox_once(
    conn: sqlite3.Connection,
    cfg: SMTPConfig,
    now_ts: float | None = None,
    limit: int = 20,
) -> dict[str, int]:
    now = time.time() if now_ts is None else now_ts
    stats = {"recovered_stale": 0, "attempted": 0, "sent": 0, "retried": 0, "failed": 0}
    stats["recovered_stale"] = recover_stale_sending(conn, now, cfg.stale_sending_s)

    due_ids = [
        int(r["id"])
        for r in conn.execute(
            """
            SELECT id FROM notification_outbox
            WHERE delivery_status = 'PENDING' AND next_retry_at <= ?
            ORDER BY id
            LIMIT ?
            """,
            (now, max(1, limit)),
        ).fetchall()
    ]

    for row_id in due_ids:
        with db.write_transaction(conn):
            upd = conn.execute(
                """
                UPDATE notification_outbox
                SET delivery_status = 'SENDING', attempt_count = attempt_count + 1, updated_at = ?
                WHERE id = ? AND delivery_status = 'PENDING'
                """,
                (now, row_id),
            )
            if upd.rowcount != 1:
                continue
            item = conn.execute(
                """
                SELECT id, ticket_id, event_type, recipient_role, subject, body, attempt_count, max_attempts
                FROM notification_outbox
                WHERE id = ?
                """,
                (row_id,),
            ).fetchone()
        if item is None:
            continue

        stats["attempted"] += 1
        role = str(item["recipient_role"])
        to_addr = cfg.recipients.get(role) or cfg.recipients.get("system") or "system@aiops.local"
        err_text: str | None = None
        try:
            send_smtp_email(cfg, to_addr, str(item["subject"]), str(item["body"]))
        except (smtplib.SMTPException, OSError) as exc:
            err_text = _short_error(exc)

        finish_ts = time.time() if now_ts is None else now_ts
        with db.write_transaction(conn):
            if err_text is None:
                conn.execute(
                    """
                    UPDATE notification_outbox
                    SET delivery_status = 'SENT', sent_at = ?, last_error = NULL, updated_at = ?
                    WHERE id = ?
                    """,
                    (finish_ts, finish_ts, row_id),
                )
                stats["sent"] += 1
            else:
                attempts = int(item["attempt_count"])
                max_attempts = int(item["max_attempts"])
                if attempts >= max_attempts:
                    conn.execute(
                        """
                        UPDATE notification_outbox
                        SET delivery_status = 'FAILED', last_error = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (err_text, finish_ts, row_id),
                    )
                    stats["failed"] += 1
                else:
                    delay_s = min(cfg.retry_max_s, cfg.retry_base_s * (2 ** max(0, attempts - 1)))
                    conn.execute(
                        """
                        UPDATE notification_outbox
                        SET delivery_status = 'PENDING', next_retry_at = ?, last_error = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (finish_ts + delay_s, err_text, finish_ts, row_id),
                    )
                    stats["retried"] += 1

    return stats


def _load_recipients(path: str | None) -> dict[str, str]:
    merged = dict(DEFAULT_ROLE_RECIPIENTS)
    if not path:
        return merged
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict):
        raise ValueError("recipients config must be a JSON object")
    for k, v in raw.items():
        if isinstance(k, str) and isinstance(v, str) and v.strip():
            merged[k] = v.strip()
    return merged


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="AIOps persistent notification_outbox SMTP worker")
    p.add_argument("--db", default=os.environ.get("AIOPS_DB_PATH", DEFAULT_DB_PATH))
    p.add_argument("--smtp-host", default=os.environ.get("AIOPS_SMTP_HOST", "127.0.0.1"))
    p.add_argument("--smtp-port", type=int, default=int(os.environ.get("AIOPS_SMTP_PORT", "1025")))
    p.add_argument("--tls-mode", choices=("none", "starttls", "ssl"), default=os.environ.get("AIOPS_SMTP_TLS", "none"))
    p.add_argument("--mail-from", default=os.environ.get("AIOPS_SMTP_FROM", "aiops-lab@aiops.local"))
    p.add_argument("--recipients-file", default=os.environ.get("AIOPS_SMTP_RECIPIENTS_FILE", ""))
    p.add_argument("--timeout", type=float, default=float(os.environ.get("AIOPS_SMTP_TIMEOUT_S", "5.0")))
    p.add_argument("--retry-base", type=float, default=2.0)
    p.add_argument("--poll-interval", type=float, default=1.0)
    p.add_argument("--once", action="store_true")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    cfg = SMTPConfig(
        host=args.smtp_host,
        port=args.smtp_port,
        tls_mode=args.tls_mode,
        username=os.environ.get("AIOPS_SMTP_USER", ""),
        password=os.environ.get("AIOPS_SMTP_PASSWORD", ""),
        mail_from=args.mail_from,
        timeout_s=args.timeout,
        retry_base_s=max(0.1, args.retry_base),
        recipients=_load_recipients(args.recipients_file or None),
    )
    db.init_db(args.db)
    conn = db.get_connection(args.db, busy_timeout_ms=db.WORKER_BUSY_TIMEOUT_MS)
    try:
        stop_event = threading.Event()

        def _stop(_sig: int, _frame: Any) -> None:
            stop_event.set()

        signal.signal(signal.SIGINT, _stop)
        signal.signal(signal.SIGTERM, _stop)

        while not stop_event.is_set():
            stats = process_outbox_once(conn, cfg)
            if stats["attempted"] > 0 or stats["recovered_stale"] > 0 or args.once:
                print(f"[notifier] {stats}", flush=True)
            if args.once:
                return 0
            stop_event.wait(max(0.2, args.poll_interval))
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
