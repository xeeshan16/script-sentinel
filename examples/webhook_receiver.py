"""A minimal webhook receiver that checks script-sentinel's signatures.

    python examples/webhook_receiver.py --port 9100 --secret whsec_... --out alerts.jsonl
    python examples/webhook_receiver.py --port 9100 --secret whsec_... --fail-first 2

Each request is verified with :func:`script_sentinel.webhooks.verify` (the Standard
Webhooks scheme: ``webhook-id``, ``webhook-timestamp`` and ``webhook-signature``) and
answered 204 when the signature holds, 401 when it doesn't. One JSON line per request goes
to ``--out`` (or stdout): the id, whether it verified, and the payload. ``--fail-first N``
answers 503 to the first N requests, to watch the worker retry. The secret can also come
from ``WEBHOOK_SECRET``.

A real receiver should also remember the ``webhook-id`` values it has handled, since a
delivery can arrive more than once.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from script_sentinel.webhooks import verify

MAX_BODY = 1024 * 1024


@dataclass
class Receiver:
    secret: str
    fail_first: int = 0
    received: list[dict[str, Any]] = field(default_factory=list)
    write: Callable[[str], None] | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def handle(self, headers: dict[str, str], body: bytes) -> int:
        ok = verify(self.secret, headers, body)
        try:
            payload: Any = json.loads(body)
        except ValueError:
            payload = None
        with self._lock:
            failing = len(self.received) < self.fail_first
            record = {
                "id": headers.get("webhook-id"),
                "verified": ok,
                "answered": 503 if failing else 204 if ok else 401,
                "payload": payload,
            }
            self.received.append(record)
            if self.write is not None:
                self.write(json.dumps(record))
        return int(record["answered"])


def make_server(receiver: Receiver, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("content-length") or 0)
            if length > MAX_BODY:
                self.send_response(413)
                self.end_headers()
                return
            body = self.rfile.read(length)
            headers = {key.lower(): value for key, value in self.headers.items()}
            self.send_response(receiver.handle(headers, body))
            self.send_header("content-length", "0")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            pass

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server


@contextmanager
def start(receiver: Receiver, host: str = "127.0.0.1", port: int = 0) -> Iterator[str]:
    """Run the receiver in a thread; yields its URL."""
    server = make_server(receiver, host, port)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    try:
        yield f"http://{host}:{server.server_address[1]}/hooks/sentinel"
    finally:
        server.shutdown()
        server.server_close()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9100)
    parser.add_argument("--secret", default=os.environ.get("WEBHOOK_SECRET"))
    parser.add_argument("--out", help="Append JSON lines here instead of stdout.")
    parser.add_argument("--fail-first", type=int, default=0, metavar="N")
    args = parser.parse_args(argv)
    if not args.secret:
        parser.error("--secret (or WEBHOOK_SECRET) is required")

    out = open(args.out, "a", encoding="utf-8") if args.out else sys.stdout  # noqa: SIM115

    def write(line: str) -> None:
        out.write(line + "\n")
        out.flush()

    receiver = Receiver(args.secret, fail_first=args.fail_first, write=write)
    server = make_server(receiver, args.host, args.port)
    print(f"listening on http://{args.host}:{args.port}/", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if out is not sys.stdout:
            out.close()


if __name__ == "__main__":
    main()
