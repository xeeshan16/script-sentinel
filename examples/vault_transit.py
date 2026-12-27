"""A toy of Vault's Transit engine, to try a wrapped webhook keyring without running Vault.

    python examples/vault_transit.py --port 8200 --token dev-token --key sentinel
    export SENTINEL_VAULT_ADDR=http://127.0.0.1:8200 SENTINEL_VAULT_TOKEN=dev-token \\
           SENTINEL_VAULT_TRANSIT_KEY=sentinel

It answers the few Transit requests script-sentinel makes, in Vault's JSON shapes, under
``/v1/<mount>/`` (``transit`` by default): ``encrypt``, ``decrypt``, ``rewrap``,
``datakey/wrapped`` and ``datakey/plaintext``, reading a key (``GET keys/<name>``),
creating one (``POST keys/<name>``) and rotating it (``POST keys/<name>/rotate``). Keys are
AES-256-GCM and versioned like Vault's, so ciphertext reads ``vault:v<version>:…`` and
rotation shows up in it. It keeps its keys in memory (they are gone when it stops) and
checks one static token. It is not Vault and doesn't try to be: no policies, no audit
device, no seal. Use it only on your own machine; CI runs the real thing.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import re
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_CIPHERTEXT = re.compile(r"vault:v([0-9]+):([A-Za-z0-9+/=]+)")


class RefusedError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


@dataclass
class Transit:
    """The keys and what the endpoints answer. ``calls`` lists ``(operation, key)``, for
    tests that count requests."""

    token: str
    mount: str = "transit"
    url: str = ""
    keys: dict[str, list[bytes]] = field(default_factory=dict)
    created: dict[str, list[int]] = field(default_factory=dict)
    calls: list[tuple[str, str]] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def create(self, name: str) -> None:
        with self.lock:
            if name not in self.keys:
                self.keys[name] = [AESGCM.generate_key(bit_length=256)]
                self.created[name] = [int(time.time())]

    def rotate(self, name: str) -> int:
        with self.lock:
            self._versions(name).append(AESGCM.generate_key(bit_length=256))
            self.created[name].append(int(time.time()))
            return len(self.keys[name])

    def _versions(self, name: str) -> list[bytes]:
        try:
            return self.keys[name]
        except KeyError:
            raise RefusedError(400, "encryption key not found") from None

    def encrypt(self, name: str, plaintext: bytes) -> str:
        versions = self._versions(name)
        nonce = os.urandom(12)
        box = AESGCM(versions[-1]).encrypt(nonce, plaintext, None)
        return f"vault:v{len(versions)}:{base64.b64encode(nonce + box).decode()}"

    def decrypt(self, name: str, ciphertext: object) -> bytes:
        versions = self._versions(name)
        match = _CIPHERTEXT.fullmatch(ciphertext) if isinstance(ciphertext, str) else None
        if match is None:
            raise RefusedError(400, "invalid ciphertext: no prefix")
        version = int(match.group(1))
        if not 1 <= version <= len(versions):
            raise RefusedError(400, "invalid ciphertext: key version not found")
        try:
            raw = base64.b64decode(match.group(2), validate=True)
            return AESGCM(versions[version - 1]).decrypt(raw[:12], raw[12:], None)
        except (binascii.Error, ValueError, InvalidTag):
            raise RefusedError(400, "invalid ciphertext: unable to decrypt") from None

    def handle(self, method: str, path: str, token: str | None, body: dict[str, Any]) -> Any:
        """The ``data`` of the answer to one request; raises RefusedError."""
        if token != self.token:
            raise RefusedError(403, "permission denied")
        prefix = f"/v1/{self.mount}/"
        if not path.startswith(prefix):
            raise RefusedError(404, f"no handler for route {path!r}")
        operation, _, name = path[len(prefix) :].rpartition("/")
        if operation.startswith("keys/") and name == "rotate" and method == "POST":
            key = operation[len("keys/") :]
            self.calls.append(("rotate", key))
            return {"latest_version": self.rotate(key)}
        self.calls.append((operation, name))
        if operation == "keys" and method == "GET":
            versions = self._versions(name)
            return {
                "name": name,
                "type": "aes256-gcm96",
                "latest_version": len(versions),
                "min_decryption_version": 1,
                "min_encryption_version": 0,
                "keys": {str(i + 1): t for i, t in enumerate(self.created[name])},
            }
        if operation == "keys" and method == "POST":
            self.create(name)
            return {"name": name}
        if method != "POST":
            raise RefusedError(405, "unsupported operation")
        if operation == "encrypt":
            try:
                plaintext = base64.b64decode(str(body.get("plaintext", "")), validate=True)
            except (binascii.Error, ValueError):
                raise RefusedError(400, "failed to base64-decode plaintext") from None
            return {"ciphertext": self.encrypt(name, plaintext)}
        if operation == "decrypt":
            plain = self.decrypt(name, body.get("ciphertext"))
            return {"plaintext": base64.b64encode(plain).decode()}
        if operation == "rewrap":
            plain = self.decrypt(name, body.get("ciphertext"))
            return {"ciphertext": self.encrypt(name, plain)}
        if operation in {"datakey/wrapped", "datakey/plaintext"}:
            bits = body.get("bits", 256)
            if bits not in (128, 256, 512):
                raise RefusedError(400, "invalid bits value")
            data_key = os.urandom(bits // 8)
            data = {"ciphertext": self.encrypt(name, data_key)}
            if operation == "datakey/plaintext":
                data["plaintext"] = base64.b64encode(data_key).decode()
            return data
        raise RefusedError(404, f"no handler for route {path!r}")


def make_server(
    port: int = 0, *, token: str = "dev-token", key: str = "sentinel", mount: str = "transit"
) -> tuple[Transit, ThreadingHTTPServer]:
    """The engine and a server for it on 127.0.0.1 (``port`` 0 picks a free one)."""
    transit = Transit(token=token, mount=mount)
    if key:
        transit.create(key)

    class Handler(BaseHTTPRequestHandler):
        def _serve(self, method: str) -> None:
            length = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(min(length, 1_048_576)) if length else b""
            try:
                body = json.loads(raw) if raw else {}
                if not isinstance(body, dict):
                    raise ValueError
            except ValueError:
                self._answer(400, {"errors": ["failed to parse JSON input"]})
                return
            try:
                data = transit.handle(method, self.path, self.headers.get("x-vault-token"), body)
            except RefusedError as exc:
                self._answer(exc.status, {"errors": [str(exc)]})
                return
            self._answer(200, {"request_id": os.urandom(8).hex(), "data": data})

        def do_GET(self) -> None:
            self._serve("GET")

        def do_POST(self) -> None:
            self._serve("POST")

        def do_PUT(self) -> None:
            self._serve("POST")

        def _answer(self, status: int, body: object) -> None:
            payload = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: object) -> None:
            pass

    # Loopback only: it hands out keys to anyone who knows the one token.
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    transit.url = f"http://127.0.0.1:{server.server_address[1]}"
    return transit, server


@contextmanager
def start(port: int = 0, **kwargs: Any) -> Iterator[Transit]:
    """Run the engine in a thread."""
    transit, server = make_server(port, **kwargs)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    try:
        yield transit
    finally:
        server.shutdown()
        server.server_close()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=8200)
    parser.add_argument("--token", default="dev-token")
    parser.add_argument("--key", default="sentinel", help="A key to create at startup.")
    parser.add_argument("--mount", default="transit")
    args = parser.parse_args(argv)
    transit, server = make_server(args.port, token=args.token, key=args.key, mount=args.mount)
    print(
        f"toy transit {transit.url}/v1/{transit.mount}/ (key {args.key!r}, keys in memory only)",
        file=sys.stderr,
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
