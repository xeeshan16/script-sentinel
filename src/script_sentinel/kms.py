"""Keeping the webhook keyring wrapped by a key service (HashiCorp Vault or OpenBao Transit).

A keyring entry is normally ``ID=BASE64``: the key itself, in the environment or a mounted
secret. With Transit the entry is ``ID=vault:v1:…`` instead: the same 32-byte data key,
encrypted by a Transit key that never leaves Vault (envelope encryption). The API, the
worker and the CLI ask Vault to unwrap each entry once, when they start, and keep the
plain key in memory only.

What that buys:

* The environment, the secret store, ``docker inspect``, a crash dump of the deployment
  config and a copy of the keys file hold ciphertext, not keys. Together with a database
  backup they still don't open a webhook's URL or secret.
* Every unwrap is a Vault request under a token and a policy: it shows in Vault's audit
  log, and revoking the policy stops new processes from getting the keys.
* Rotating the Transit key (``vault write -f transit/keys/<name>/rotate``) and
  ``sentinel webhooks wrap-keys`` re-wrap the entries with the new version, without
  touching the data: the data keys don't change, so nothing in the database is re-sealed.

What it doesn't: a running process holds the plain keys, as it must to sign webhooks, so a
compromised API or worker host still reads them; and whoever holds a token allowed to
``decrypt`` with the Transit key, plus the wrapped keyring, can unwrap it like the service
does.

How the process gets its Vault token:

* **A token** (``SENTINEL_VAULT_TOKEN``, or a file the Vault agent writes,
  ``SENTINEL_VAULT_TOKEN_FILE``), used as given and left alone.
* **AppRole** (``SENTINEL_VAULT_AUTH_METHOD=approle``): a role ID and a secret ID, which
  ``auth/approle/login`` exchanges for a token.
* **Kubernetes** (``SENTINEL_VAULT_AUTH_METHOD=kubernetes``): the pod's service account
  token, which ``auth/kubernetes/login`` checks with the cluster and exchanges for a token
  under a Vault role.

The token is used at startup only. One the process logged in for is its own, so it is
revoked (``auth/token/revoke-self``) as soon as the keys are unwrapped: it never outlives
the moment it was needed, and a token copied out of the process later is already dead.
"""

from __future__ import annotations

import base64
import binascii
import re
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol
from urllib.parse import quote, urlsplit

import httpx

from script_sentinel.sealing import KEY_BYTES, KeyringError

# Vault's ciphertext: "vault:v<key version>:<base64>".
_WRAPPED = re.compile(r"vault:v([1-9][0-9]{0,9}):[A-Za-z0-9+/]+={0,2}")
_MOUNT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*(/[A-Za-z0-9][A-Za-z0-9_.-]*)*")
_KEY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_MAX_ERROR = 200
_ERRORS_HEADER = re.compile(r"[0-9]+ errors? occurred:")


class KmsError(KeyringError):
    """The key service refused, couldn't be reached, or answered something unusable."""


def is_vault_ciphertext(text: str) -> bool:
    return _WRAPPED.fullmatch(text.strip()) is not None


def wrapped_version(text: str) -> int | None:
    """The Transit key version that wrapped ``text``, or None if it isn't Vault ciphertext."""
    match = _WRAPPED.fullmatch(text.strip())
    return int(match.group(1)) if match else None


def check_address(addr: str, *, setting: str = "SENTINEL_VAULT_ADDR") -> str:
    """``addr`` without a trailing slash, if credentials may be sent to it: HTTPS, or HTTP
    to this machine (a dev server)."""
    try:
        parts = urlsplit(addr)
        host = parts.hostname
    except ValueError:
        host = None
    if not host or parts.scheme not in {"http", "https"}:
        raise KeyringError(f"{setting} {addr!r} is not an http(s) URL")
    if parts.scheme == "http" and host not in _LOCAL_HOSTS:
        raise KeyringError(
            f"{setting} {addr!r} must use https (http only works for localhost): "
            "credentials would cross the network in the clear"
        )
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        raise KeyringError(f"{setting} must not contain credentials, a query or a fragment")
    return addr.rstrip("/")


@dataclass(frozen=True, slots=True)
class ServiceStatus:
    """What `sentinel webhooks keyring` and `wrap-keys` report about the key service, once
    the keyring has been opened with it."""

    service: str
    key: str
    #: The header line of the text report.
    summary: str
    #: The Transit key's newest version; None for AWS KMS.
    latest_version: int | None
    #: ``current(id, wrapped value)``: whether an entry is wrapped the way new entries
    #: would be (else ``wrap-keys`` re-wraps it).
    current: Callable[[str, str], bool]


class KeyService(Protocol):
    """A key service that wraps keyring entries: Vault Transit or AWS KMS."""

    service: str
    name: str

    @property
    def label(self) -> str: ...

    def owns(self, value: str) -> bool: ...

    def unwrap(self, kid: str, wrapped: str) -> bytes: ...

    def wrap_entry(self, kid: str, key: bytes) -> str: ...

    def new_entry(self, kid: str) -> str: ...

    def rewrap_entry(self, kid: str, wrapped: str) -> str: ...

    def stored_as(self, wrapped: str) -> str: ...

    def status(self) -> ServiceStatus: ...

    def close(self) -> None: ...

    def __enter__(self) -> KeyService: ...

    def __exit__(self, *_: object) -> None: ...


AuthMethod = Literal["approle", "kubernetes"]
_METHOD_NAMES: dict[str, str] = {"approle": "AppRole", "kubernetes": "Kubernetes"}


@dataclass(frozen=True, slots=True)
class VaultLogin:
    """Logging in to Vault for a token of the process's own: AppRole (a role ID and a
    secret ID) or Kubernetes (a Vault role and the pod's service account token)."""

    method: AuthMethod
    role: str
    secret: str = field(repr=False)
    mount: str = ""

    def __post_init__(self) -> None:
        if self.method not in _METHOD_NAMES:
            raise KeyringError(f"{self.method!r} is not a Vault login method")
        mount = (self.mount or self.method).strip("/")
        if not _MOUNT.fullmatch(mount):
            raise KeyringError(f"SENTINEL_VAULT_AUTH_MOUNT {self.mount!r} is not a mount path")
        object.__setattr__(self, "mount", mount)
        role = self.role.strip()
        if not role:
            what = "role ID" if self.method == "approle" else "role"
            raise KeyringError(f"the Vault {_METHOD_NAMES[self.method]} {what} is empty")
        object.__setattr__(self, "role", role)
        if not self.secret.strip():
            what = "secret ID" if self.method == "approle" else "service account token"
            raise KeyringError(
                f"the {what} for the Vault {_METHOD_NAMES[self.method]} login is empty"
            )
        object.__setattr__(self, "secret", self.secret.strip())

    @property
    def path(self) -> str:
        return f"auth/{quote(self.mount, safe='/')}/login"

    @property
    def label(self) -> str:
        """How messages name it: ``AppRole login at auth/approle``."""
        return f"{_METHOD_NAMES[self.method]} login at auth/{self.mount}"

    def body(self) -> dict[str, str]:
        if self.method == "approle":
            return {"role_id": self.role, "secret_id": self.secret}
        return {"role": self.role, "jwt": self.secret}


@dataclass(frozen=True, slots=True)
class TransitConfig:
    """Where the Transit key is and how to authenticate: a token, or a login."""

    addr: str
    key: str
    token: str | None = field(default=None, repr=False)
    mount: str = "transit"
    namespace: str | None = None
    ca_cert: str | None = None
    timeout: float = 5.0
    login: VaultLogin | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "addr", check_address(self.addr))
        mount = self.mount.strip("/")
        if not _MOUNT.fullmatch(mount):
            raise KeyringError(f"SENTINEL_VAULT_TRANSIT_MOUNT {self.mount!r} is not a mount path")
        object.__setattr__(self, "mount", mount)
        if not _KEY_NAME.fullmatch(self.key):
            raise KeyringError(f"SENTINEL_VAULT_TRANSIT_KEY {self.key!r} is not a key name")
        if self.login is not None:
            if self.token is not None:
                raise KeyringError("a Vault token and a Vault login don't go together")
        elif self.token is None or not self.token.strip():
            raise KeyringError("the Vault token is empty")

    @property
    def label(self) -> str:
        """How messages name the key: ``transit/sentinel at https://vault:8200``."""
        return f"{self.mount}/{self.key} at {self.addr}"


class VaultTransit:
    """Wraps and unwraps 32-byte data keys with one Transit key."""

    service = "vault-transit"
    name = "Vault Transit"

    def __init__(self, config: TransitConfig, transport: httpx.BaseTransport | None = None):
        self.config = config
        #: Whether the token this client logged in for was revoked when it closed (None:
        #: there was nothing of its own to revoke).
        self.revoked: bool | None = None
        self._logged_in = False
        headers = {"x-vault-request": "true"}
        if config.token is not None:
            headers["x-vault-token"] = config.token
        if config.namespace:
            headers["x-vault-namespace"] = config.namespace
        self._client = httpx.Client(
            base_url=f"{config.addr}/v1/",
            headers=headers,
            timeout=config.timeout,
            verify=_tls(config.ca_cert),
            transport=transport,
            follow_redirects=False,
            trust_env=False,
        )

    def close(self) -> None:
        """Revoke the token this client logged in for, if any, and close the connection. A
        given token is left alone: it isn't this process's to revoke."""
        try:
            if self._logged_in:
                self.revoked = self._revoke_self()
                self._logged_in = False
        finally:
            self._client.close()

    def _revoke_self(self) -> bool:
        # Best effort: the token dies at the end of its TTL anyway, and failing to revoke it
        # mustn't stop a process that already has its keys.
        try:
            response = self._client.post("auth/token/revoke-self")
        except httpx.HTTPError:
            return False
        return response.status_code < 300

    def _ensure_token(self) -> None:
        """Log in, the first time a request needs a token, when the config says how."""
        login = self.config.login
        if login is None or "x-vault-token" in self._client.headers:
            return
        try:
            response = self._client.post(login.path, json=login.body())
        except httpx.HTTPError as exc:
            raise KmsError(f"cannot reach the {login.label}: {type(exc).__name__}: {exc}") from None
        if response.status_code >= 300:
            raise KmsError(
                f"Vault refused the {login.label}: HTTP {response.status_code}{_errors(response)}"
            )
        try:
            token = response.json()["auth"]["client_token"]
        except (ValueError, KeyError, TypeError):
            token = None
        if not isinstance(token, str) or not token.strip():
            raise KmsError(f"Vault's answer to the {login.label} has no token")
        self._client.headers["x-vault-token"] = token.strip()
        self._logged_in = True

    def __enter__(self) -> VaultTransit:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @property
    def label(self) -> str:
        return self.config.label

    def _path(self, operation: str) -> str:
        return f"{quote(self.config.mount, safe='/')}/{operation}/{quote(self.config.key)}"

    def _call(self, method: str, operation: str, body: dict[str, Any] | None = None) -> Any:
        what = f"{operation} with {self.label}"
        self._ensure_token()
        try:
            response = self._client.request(method, self._path(operation), json=body)
        except httpx.HTTPError as exc:
            raise KmsError(f"cannot {what}: {type(exc).__name__}: {exc}") from None
        if response.status_code >= 300:
            raise KmsError(
                f"Vault refused to {what}: HTTP {response.status_code}{_errors(response)}"
            )
        try:
            data = response.json()["data"]
        except (ValueError, KeyError, TypeError):
            raise KmsError(f"Vault's answer to {what} has no data") from None
        if not isinstance(data, dict):
            raise KmsError(f"Vault's answer to {what} has no data")
        return data

    def owns(self, value: str) -> bool:
        return is_vault_ciphertext(value)

    def unwrap(self, kid: str, wrapped: str) -> bytes:
        """The data key behind keyring entry ``kid``."""
        if not is_vault_ciphertext(wrapped):
            raise KmsError(f"key {kid!r} is not Vault ciphertext (vault:v<N>:…)")
        try:
            data = self._call("POST", "decrypt", {"ciphertext": wrapped.strip()})
        except KmsError as exc:
            raise KmsError(f"key {kid!r}: {exc}") from None
        try:
            key = base64.b64decode(str(data.get("plaintext", "")), validate=True)
        except (binascii.Error, ValueError):
            raise KmsError(f"key {kid!r}: Vault's plaintext is not base64") from None
        if len(key) != KEY_BYTES:
            raise KmsError(
                f"key {kid!r} unwraps to {len(key)} bytes, not {KEY_BYTES}: it wraps something "
                "other than a keyring key"
            )
        return key

    def wrap(self, key: bytes) -> str:
        """``key`` encrypted with the latest version of the Transit key."""
        if len(key) != KEY_BYTES:
            raise KmsError(f"a keyring key is {KEY_BYTES} bytes, not {len(key)}")
        data = self._call("POST", "encrypt", {"plaintext": base64.b64encode(key).decode()})
        return _ciphertext(data, "encrypt")

    def rewrap(self, wrapped: str) -> str:
        """``wrapped`` re-encrypted with the latest Transit key version (Vault does it
        without returning the plaintext)."""
        data = self._call("POST", "rewrap", {"ciphertext": wrapped.strip()})
        return _ciphertext(data, "rewrap")

    def new_data_key(self) -> str:
        """A new 256-bit data key, generated by Vault and returned only wrapped: the plain
        key is never in this process."""
        data = self._call("POST", "datakey/wrapped", {"bits": KEY_BYTES * 8})
        return _ciphertext(data, "datakey")

    def latest_version(self) -> int:
        """The Transit key's newest version (the one ``wrap`` and ``rewrap`` use)."""
        data = self._call("GET", "keys")
        version = data.get("latest_version")
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise KmsError(f"Vault didn't say which version of {self.label} is the latest")
        return version

    # The KeyService interface (Transit entries aren't bound to their id, so ``kid`` only
    # names the entry in messages).

    def wrap_entry(self, kid: str, key: bytes) -> str:
        try:
            return self.wrap(key)
        except KmsError as exc:
            raise KmsError(f"key {kid!r}: {exc}") from None

    def new_entry(self, kid: str) -> str:
        return self.new_data_key()

    def rewrap_entry(self, kid: str, wrapped: str) -> str:
        try:
            return self.rewrap(wrapped)
        except KmsError as exc:
            raise KmsError(f"key {kid!r}: {exc}") from None

    def stored_as(self, wrapped: str) -> str:
        version = wrapped_version(wrapped)
        return f"vault v{version}" if version is not None else "wrapped"

    def status(self) -> ServiceStatus:
        """Reads the Transit key's latest version: an entry under an older one is stale."""
        latest = self.latest_version()

        def current(_kid: str, wrapped: str) -> bool:
            version = wrapped_version(wrapped)
            return version is not None and version >= latest

        return ServiceStatus(
            service=self.service,
            key=self.label,
            summary=f"transit key {self.label}, latest version v{latest}",
            latest_version=latest,
            current=current,
        )


def _tls(ca_cert: str | None) -> ssl.SSLContext | bool:
    if not ca_cert:
        return True
    try:
        return ssl.create_default_context(cafile=ca_cert)
    except (OSError, ssl.SSLError) as exc:
        raise KmsError(f"cannot load SENTINEL_VAULT_CA_CERT {ca_cert}: {exc}") from None


def _ciphertext(data: dict[str, Any], operation: str) -> str:
    text = data.get("ciphertext")
    if not isinstance(text, str) or not is_vault_ciphertext(text):
        raise KmsError(f"Vault's answer to {operation} is not ciphertext")
    return text


def _errors(response: httpx.Response) -> str:
    try:
        errors = response.json().get("errors")
    except (ValueError, AttributeError):
        return ""
    if not isinstance(errors, list) or not errors:
        return ""
    # Vault folds several errors into one multi-line string ("2 errors occurred:\n\t*
    # permission denied\n\t* invalid token"); a startup error reads better on one line.
    parts: list[str] = []
    for error in errors:
        for line in str(error).splitlines():
            line = line.strip().removeprefix("* ").strip()
            if line and not _ERRORS_HEADER.fullmatch(line):
                parts.append(line)
    text = "; ".join(parts)
    return f": {text[:_MAX_ERROR]}" if text else ""
