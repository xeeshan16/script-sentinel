"""A toy OpenID Connect issuer, to try people's sign-in without an identity provider.

    python examples/oidc_issuer.py --port 9400
    curl -s localhost:9400/token -d email=alice@example.com -d groups=sec-admins

It signs a token for whoever asks, so it authenticates nobody: use it only on your own
machine. It serves the two documents script-sentinel reads (the discovery document and the
keys), ``POST /token`` (form fields ``email``, ``groups`` (repeatable), ``aud`` and
``ttl`` in seconds) and ``POST /rotate``, which replaces the signing key the way a
provider does, to watch the new one get picked up.
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs

import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm

AUDIENCE = "script-sentinel"


class Issuer:
    """The signing key and what the endpoints answer."""

    def __init__(self, url: str) -> None:
        self.url = url
        self.rotate()

    def rotate(self) -> str:
        self._key = ec.generate_private_key(ec.SECP256R1())
        self.kid = uuid.uuid4().hex[:8]
        return self.kid

    def discovery(self) -> dict[str, Any]:
        return {"issuer": self.url, "jwks_uri": f"{self.url}/jwks"}

    def jwks(self) -> dict[str, Any]:
        public = ECAlgorithm.to_jwk(self._key.public_key(), as_dict=True)
        return {"keys": [{**public, "kid": self.kid, "use": "sig", "alg": "ES256"}]}

    def token(
        self, email: str, groups: list[str], *, audience: str = AUDIENCE, ttl: int = 3600
    ) -> str:
        now = int(time.time())
        claims = {
            "iss": self.url,
            "aud": audience,
            "sub": str(uuid.uuid5(uuid.NAMESPACE_URL, f"{self.url}/{email}")),
            "iat": now,
            "exp": now + ttl,
            "email": email,
            "email_verified": True,
            "groups": groups,
        }
        return jwt.encode(claims, self._key, algorithm="ES256", headers={"kid": self.kid})


def make_server(port: int = 0) -> tuple[Issuer, ThreadingHTTPServer]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/.well-known/openid-configuration":
                self._answer(200, issuer.discovery())
            elif self.path == "/jwks":
                self._answer(200, issuer.jwks())
            else:
                self._answer(404, {"error": "not found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("content-length") or 0)
            form = parse_qs(self.rfile.read(min(length, 65_536)).decode("utf-8", "replace"))
            if self.path == "/rotate":
                self._answer(200, {"kid": issuer.rotate()})
            elif self.path == "/token" and "email" in form:
                token = issuer.token(
                    form["email"][0],
                    form.get("groups", []),
                    audience=form.get("aud", [AUDIENCE])[0],
                    ttl=int(form.get("ttl", ["3600"])[0]),
                )
                self._answer(200, token)
            else:
                self._answer(400, {"error": "POST /token needs an email field"})

        def _answer(self, status: int, body: object) -> None:
            data = body if isinstance(body, str) else json.dumps(body, indent=2)
            payload = data.encode()
            self.send_response(status)
            kind = "text/plain" if isinstance(body, str) else "application/json"
            self.send_header("content-type", kind)
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: object) -> None:
            pass

    # Loopback only: anyone who can reach it can be anyone.
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    issuer = Issuer(f"http://127.0.0.1:{server.server_address[1]}")
    return issuer, server


@contextmanager
def start(port: int = 0) -> Iterator[Issuer]:
    """Run the issuer in a thread."""
    issuer, server = make_server(port)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    try:
        yield issuer
    finally:
        server.shutdown()
        server.server_close()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=9400)
    args = parser.parse_args(argv)
    issuer, server = make_server(args.port)
    print(f"issuer {issuer.url} (signs a token for anyone who asks)", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
