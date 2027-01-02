"""A toy OpenID Connect issuer, to try people's sign-in without an identity provider.

    python examples/oidc_issuer.py --port 9400
    curl -s localhost:9400/token -d email=alice@example.com -d groups=sec-admins

It signs a token for whoever asks, so it authenticates nobody: use it only on your own
machine. It serves the two documents script-sentinel reads (the discovery document and the
keys), ``POST /token`` (form fields ``email``, ``groups`` (repeatable), ``aud`` and
``ttl`` in seconds) and ``POST /rotate``, which replaces the signing key the way a
provider does, to watch the new one get picked up.

For the triage page's sign-in it also runs the authorization code flow with PKCE:
``GET /authorize`` shows a form that asks who to be (an email and groups) instead of a
password, and sends the browser back with a code; ``POST /token`` with
``grant_type=authorization_code`` checks the code, the client, the redirect URL and the
PKCE verifier, and answers with an ID token (audience: the client id, with the nonce), an
access token (audience: ``script-sentinel``) and a refresh token. Any client id is
accepted.

``grant_type=refresh_token`` renews them the way strict providers do: each refresh token
works once and is replaced by a new one, and one used twice is taken as stolen and ends
the whole grant. ``POST /revoke`` (RFC 7009) revokes a refresh token. ``--token-ttl``
sets how long the tokens from these flows last (default 3600 seconds), to watch the
triage page renew them.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import html
import json
import secrets
import sys
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm

AUDIENCE = "script-sentinel"
CODE_TTL = 60.0
PAGE = """<!doctype html><meta charset="utf-8"><title>Toy issuer</title>
<h1>Sign in to the toy issuer</h1>
<p>This issuer believes whoever you say you are. Use it only on your own machine.</p>
<form method="post" action="/authorize">{hidden}
<p><label>Email <input name="email" value="alice@example.com"></label></p>
<p><label>Groups <input name="groups" value="sec-admins"></label> (comma-separated)</p>
<p><button name="decision" value="allow">Sign in</button>
<button name="decision" value="deny">Cancel</button></p>
</form>
"""


class Issuer:
    """The signing key and what the endpoints answer."""

    def __init__(self, url: str, token_ttl: int = 3600) -> None:
        self.url = url
        self.token_ttl = token_ttl
        self._codes: dict[str, dict[str, Any]] = {}
        # Live refresh tokens, and the used ones by grant (to spot one used twice).
        self._refresh: dict[str, dict[str, Any]] = {}
        self._used: dict[str, str] = {}
        self._lock = threading.Lock()
        self.rotate()

    def rotate(self) -> str:
        self._key = ec.generate_private_key(ec.SECP256R1())
        self.kid = uuid.uuid4().hex[:8]
        return self.kid

    def discovery(self) -> dict[str, Any]:
        return {
            "issuer": self.url,
            "jwks_uri": f"{self.url}/jwks",
            "authorization_endpoint": f"{self.url}/authorize",
            "token_endpoint": f"{self.url}/token",
            "revocation_endpoint": f"{self.url}/revoke",
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256"],
        }

    def jwks(self) -> dict[str, Any]:
        public = ECAlgorithm.to_jwk(self._key.public_key(), as_dict=True)
        return {"keys": [{**public, "kid": self.kid, "use": "sig", "alg": "ES256"}]}

    def token(
        self,
        email: str,
        groups: list[str],
        *,
        audience: str = AUDIENCE,
        ttl: int = 3600,
        nonce: str | None = None,
    ) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": self.url,
            "aud": audience,
            "sub": str(uuid.uuid5(uuid.NAMESPACE_URL, f"{self.url}/{email}")),
            "iat": now,
            "exp": now + ttl,
            "email": email,
            "email_verified": True,
            "groups": groups,
        }
        if nonce is not None:
            claims["nonce"] = nonce
        return jwt.encode(claims, self._key, algorithm="ES256", headers={"kid": self.kid})

    # --- the authorization code flow ---

    def grant(self, request: dict[str, str], email: str, groups: list[str]) -> str:
        """A one-time code for what ``/authorize`` was asked, as the person picked."""
        code = secrets.token_urlsafe(24)
        self._codes[code] = {**request, "email": email, "groups": groups, "at": time.time()}
        return code

    def redeem(
        self, form: dict[str, list[str]], basic_client: str | None = None
    ) -> tuple[int, dict[str, Any]]:
        """The token endpoint's answer to a code (RFC 6749 4.1.3, RFC 7636 4.6). A client
        that authenticates with HTTP Basic is named there instead of in the form; any
        secret is accepted."""
        one = {name: values[0] for name, values in form.items() if values}
        found = self._codes.pop(one.get("code", ""), None)
        if found is None or time.time() - found["at"] > CODE_TTL:
            return 400, {"error": "invalid_grant", "error_description": "unknown or used code"}
        client = one.get("client_id") or basic_client
        if client != found["client_id"] or one.get("redirect_uri") != found["redirect_uri"]:
            return 400, {"error": "invalid_grant", "error_description": "not this client's code"}
        verifier = one.get("code_verifier", "").encode()
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier).digest()).rstrip(b"=")
        if challenge.decode() != found["code_challenge"]:
            return 400, {"error": "invalid_grant", "error_description": "PKCE check failed"}
        return 200, self._tokens(
            {"client_id": found["client_id"], "email": found["email"], "groups": found["groups"]},
            str(uuid.uuid4()),
            nonce=found.get("nonce"),
        )

    def renew(
        self, form: dict[str, list[str]], basic_client: str | None = None
    ) -> tuple[int, dict[str, Any]]:
        """The token endpoint's answer to a refresh token (RFC 6749 6), rotating it."""
        one = {name: values[0] for name, values in form.items() if values}
        presented = one.get("refresh_token", "")
        with self._lock:
            found = self._refresh.pop(presented, None)
            if found is None:
                family = self._used.get(presented)
                if family is not None:
                    self._end_grant(family)
                    return 400, {
                        "error": "invalid_grant",
                        "error_description": "refresh token used twice; the grant is revoked",
                    }
                return 400, {"error": "invalid_grant", "error_description": "unknown token"}
            self._used[presented] = found["family"]
        if (one.get("client_id") or basic_client) != found["client_id"]:
            return 400, {"error": "invalid_grant", "error_description": "not this client's"}
        # No nonce on a renewed ID token (OIDC Core 12.2 allows leaving it out).
        return 200, self._tokens(found, found["family"])

    def revoke(self, form: dict[str, list[str]]) -> None:
        """RFC 7009: forget a refresh token (and its grant). Unknown ones are fine."""
        token = form.get("token", [""])[0]
        with self._lock:
            found = self._refresh.get(token)
            if found is not None:
                self._end_grant(found["family"])

    def _end_grant(self, family: str) -> None:
        for token in [t for t, grant in self._refresh.items() if grant["family"] == family]:
            del self._refresh[token]

    def _tokens(
        self, grant: dict[str, Any], family: str, nonce: str | None = None
    ) -> dict[str, Any]:
        email, groups, client = grant["email"], grant["groups"], grant["client_id"]
        refresh = secrets.token_urlsafe(24)
        with self._lock:
            self._refresh[refresh] = {
                "client_id": client,
                "email": email,
                "groups": groups,
                "family": family,
            }
        return {
            "token_type": "Bearer",
            "expires_in": self.token_ttl,
            "id_token": self.token(email, groups, audience=client, ttl=self.token_ttl, nonce=nonce),
            "access_token": self.token(email, groups, ttl=self.token_ttl),
            "refresh_token": refresh,
        }


def _basic_client(header: str) -> str | None:
    """The client id in HTTP Basic credentials (any secret is accepted)."""
    if not header.lower().startswith("basic "):
        return None
    pair = base64.b64decode(header[6:]).decode("utf-8", "replace")
    return unquote(pair.partition(":")[0])


def make_server(port: int = 0, token_ttl: int = 3600) -> tuple[Issuer, ThreadingHTTPServer]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path, _, query = self.path.partition("?")
            if path == "/.well-known/openid-configuration":
                self._answer(200, issuer.discovery())
            elif path == "/jwks":
                self._answer(200, issuer.jwks())
            elif path == "/authorize":
                self._authorize(parse_qs(query))
            else:
                self._answer(404, {"error": "not found"})

        def _authorize(self, query: dict[str, list[str]]) -> None:
            asked = {name: values[0] for name, values in query.items() if values}
            needed = ("client_id", "redirect_uri", "state", "code_challenge")
            if (
                asked.get("response_type") != "code"
                or asked.get("code_challenge_method") != "S256"
                or not all(asked.get(name) for name in needed)
                or urlsplit(asked["redirect_uri"]).scheme not in ("http", "https")
            ):
                self._answer(400, {"error": "invalid_request"})
                return
            kept = ("client_id", "redirect_uri", "state", "code_challenge", "nonce", "scope")
            hidden = "".join(
                f'<input type="hidden" name="{name}" value="{html.escape(asked[name])}">'
                for name in kept
                if name in asked
            )
            self._answer(200, PAGE.format(hidden=hidden), kind="text/html")

        def _decide(self, form: dict[str, list[str]]) -> None:
            one = {name: values[0] for name, values in form.items() if values}
            if not all(one.get(n) for n in ("client_id", "redirect_uri", "state")):
                self._answer(400, {"error": "invalid_request"})
                return
            back: dict[str, str] = {"state": one["state"]}
            if one.get("decision") == "allow" and one.get("email"):
                groups = [g.strip() for g in one.get("groups", "").split(",") if g.strip()]
                back["code"] = issuer.grant(one, one["email"], groups)
            else:
                back["error"] = "access_denied"
                back["error_description"] = "The person cancelled the sign-in."
            self.send_response(303)
            self.send_header("location", f"{one['redirect_uri']}?{urlencode(back)}")
            self.send_header("content-length", "0")
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("content-length") or 0)
            form = parse_qs(self.rfile.read(min(length, 65_536)).decode("utf-8", "replace"))
            if self.path == "/rotate":
                self._answer(200, {"kid": issuer.rotate()})
            elif self.path == "/authorize":
                self._decide(form)
            elif self.path == "/token" and form.get("grant_type") == ["authorization_code"]:
                client = _basic_client(self.headers.get("authorization", ""))
                self._answer(*issuer.redeem(form, client))
            elif self.path == "/token" and form.get("grant_type") == ["refresh_token"]:
                client = _basic_client(self.headers.get("authorization", ""))
                self._answer(*issuer.renew(form, client))
            elif self.path == "/revoke":
                issuer.revoke(form)
                self._answer(200, {})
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

        def _answer(self, status: int, body: object, kind: str | None = None) -> None:
            data = body if isinstance(body, str) else json.dumps(body, indent=2)
            payload = data.encode()
            self.send_response(status)
            kind = kind or ("text/plain" if isinstance(body, str) else "application/json")
            self.send_header("content-type", kind)
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: object) -> None:
            pass

    # Loopback only: anyone who can reach it can be anyone.
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    issuer = Issuer(f"http://127.0.0.1:{server.server_address[1]}", token_ttl)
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
    parser.add_argument(
        "--token-ttl",
        type=int,
        default=3600,
        help="Seconds the sign-in flow's tokens last (default 3600).",
    )
    args = parser.parse_args(argv)
    issuer, server = make_server(args.port, args.token_ttl)
    print(f"issuer {issuer.url} (signs a token for anyone who asks)", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
