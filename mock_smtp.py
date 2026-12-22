"""Minimal stdlib local SMTP capture server for safe AIOps alert rehearsal."""
from __future__ import annotations

import argparse
import json
import os
import signal
import socketserver
import threading
import time


class MockSMTPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        inbox_path: str,
        fail_first: int = 0,
        fail_code: int = 451,
    ) -> None:
        self.inbox_path = inbox_path
        self.fail_remaining = max(0, fail_first)
        self.fail_code = fail_code
        self.lock = threading.Lock()
        parent = os.path.dirname(os.path.abspath(inbox_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        super().__init__(server_address, MockSMTPHandler)


class MockSMTPHandler(socketserver.StreamRequestHandler):
    def _send(self, line: str) -> None:
        self.wfile.write((line + "\r\n").encode("utf-8"))
        self.wfile.flush()

    def handle(self) -> None:
        srv: MockSMTPServer = self.server  # type: ignore[assignment]
        mail_from = ""
        rcpt_to: list[str] = []
        try:
            self._send("220 localhost mock-smtp ready")
            while True:
                raw = self.rfile.readline(65536)
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                upper = line.upper()
                if upper.startswith("EHLO") or upper.startswith("HELO"):
                    self._send("250 localhost")
                elif upper.startswith("MAIL FROM:"):
                    mail_from = line[10:].strip()
                    rcpt_to = []
                    self._send("250 OK")
                elif upper.startswith("RCPT TO:"):
                    rcpt_to.append(line[8:].strip())
                    self._send("250 OK")
                elif upper == "DATA":
                    self._send("354 End data with <CR><LF>.<CR><LF>")
                    data_lines: list[str] = []
                    while True:
                        d_raw = self.rfile.readline(65536)
                        if not d_raw:
                            return
                        d_line = d_raw.decode("utf-8", errors="replace").rstrip("\r\n")
                        if d_line == ".":
                            break
                        if d_line.startswith(".."):
                            d_line = d_line[1:]
                        data_lines.append(d_line)
                    with srv.lock:
                        if srv.fail_remaining > 0:
                            srv.fail_remaining -= 1
                            should_fail = True
                        else:
                            should_fail = False
                            rec = {
                                "ts": round(time.time(), 3),
                                "mail_from": mail_from,
                                "rcpt_to": rcpt_to,
                                "data": "\n".join(data_lines),
                            }
                            with open(srv.inbox_path, "a", encoding="utf-8") as fh:
                                fh.write(json.dumps(rec) + "\n")
                    if should_fail:
                        self._send(f"{srv.fail_code} Temporary failure (simulated)")
                    else:
                        self._send("250 OK queued")
                    mail_from = ""
                    rcpt_to = []
                elif upper == "RSET":
                    mail_from = ""
                    rcpt_to = []
                    self._send("250 OK")
                elif upper == "NOOP":
                    self._send("250 OK")
                elif upper == "QUIT":
                    self._send("221 Bye")
                    break
                else:
                    self._send("250 OK")
        except (BrokenPipeError, ConnectionResetError, OSError):
            return


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Local mock SMTP capture server (rehearsal only)")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=1025)
    p.add_argument("--inbox", default=os.path.join("logs", "mock_smtp_inbox.jsonl"))
    p.add_argument("--fail-first", type=int, default=0)
    p.add_argument("--fail-code", type=int, default=451)
    return p.parse_args()


def main() -> int:
    args = parse_args()
    srv = MockSMTPServer((args.host, args.port), args.inbox, fail_first=args.fail_first, fail_code=args.fail_code)

    def _stop(_sig: int, _frame: object) -> None:
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    print(
        f"[mock_smtp] listening on {args.host}:{srv.server_address[1]} "
        f"inbox={args.inbox} fail_first={args.fail_first}",
        flush=True,
    )
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
