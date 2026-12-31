"""Encrypting credentials at rest with a keyring of AES-256-GCM keys.

A webhook's signing secret is an HMAC key, so it can't be hashed the way API keys are: the
dispatcher needs the key itself. Its URL can be a credential too (a Slack incoming webhook
URL is one). Both are stored *sealed* when a keyring is configured::

    sealed:v1:<key id>:<base64url(nonce || ciphertext || tag)>

* **AES-256-GCM** with a random 96-bit nonce per value. Each value is sealed once per write
  and keys are rotated by id, so the nonce space is never close to exhausted.
* **Bound to its row and field.** The additional authenticated data names what the value
  is (``webhook/<id>/secret``), so a sealed value copied into another row or field, by
  someone who can write the database but has no key, fails to open instead of being used.
* **A keyring, not a key.** Entries are ``ID=BASE64`` (32 random bytes). The first entry
  seals new values; the others only open old ones, so a key can be rotated without
  downtime: add the new key first, re-seal (``sentinel webhooks reseal``), then drop the
  old one.
* **Plaintext still reads.** A value without the prefix is a row written before a keyring
  was configured; it is returned as is, and ``reseal`` seals it.

The keys come from the environment or a file (a Docker or Kubernetes secret), never from
the database, so a copy of the database alone no longer gives away the credentials. A
process that can read both still can: this protects backups, replicas and read-only
database access, not a compromised host.

* **Wrapped entries.** An entry can hold its key wrapped by a key service instead
  (``ID=vault:v1:…`` or ``ID=aws-kms:…``, see :mod:`script_sentinel.kms` and
  :mod:`script_sentinel.aws_kms`). Such a value has a ``:``, which
  base64 never does; ``parse`` hands it to the ``unwrap`` it is given and keeps only the
  key that comes back, plus the wrapped text so the entry can be reported and re-wrapped.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SEALED_PREFIX = "sealed:v1:"
KEY_BYTES = 32
NONCE_BYTES = 12
_KEY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")
_AAD_PREFIX = b"script-sentinel:"


Unwrap = Callable[[str, str], bytes]
"""``unwrap(key id, wrapped value)`` -> the 32-byte key, or raises KeyringError."""


class KeyringError(ValueError):
    """The keyring configuration can't be used."""


class UnsealError(Exception):
    """A sealed value can't be opened: no keyring, an unknown key, or it was altered."""


def is_sealed(value: str) -> bool:
    return value.startswith(SEALED_PREFIX)


def key_id(value: str) -> str | None:
    """The id of the key that sealed ``value``, or None for a plaintext value."""
    if not is_sealed(value):
        return None
    return value[len(SEALED_PREFIX) :].split(":", 1)[0]


def generate_key() -> str:
    """A fresh key, base64-encoded."""
    return base64.b64encode(os.urandom(KEY_BYTES)).decode("ascii")


def validate_key_id(kid: str) -> str:
    if not _KEY_ID.fullmatch(kid):
        # Not echoed: a keyring entry missing its id would put the key itself here.
        raise KeyringError(
            "a key id must be 1-32 letters, digits, '_', '.' or '-', starting with a letter "
            "or digit (entries look like ID=BASE64)"
        )
    return kid


def _decode_key(kid: str, text: str) -> bytes:
    text = text.strip()
    try:
        # Standard or URL-safe alphabet, padding optional.
        raw = base64.b64decode(
            text.replace("-", "+").replace("_", "/") + "=" * (-len(text) % 4), validate=True
        )
    except (binascii.Error, ValueError):
        raise KeyringError(f"key {kid!r} is not valid base64") from None
    if len(raw) != KEY_BYTES:
        raise KeyringError(f"key {kid!r} must be {KEY_BYTES} bytes, not {len(raw)}")
    return raw


def is_wrapped_entry(value: str) -> bool:
    """Whether a keyring entry's value is a wrapped key rather than base64."""
    return ":" in value


def parse_entries(text: str) -> list[tuple[str, str]]:
    """``(id, value)`` for each ``ID=VALUE`` entry, separated by commas or newlines; ``#``
    starts a comment. The ids are checked; the values are not decoded."""
    entries: list[tuple[str, str]] = []
    for line in text.splitlines():
        for item in line.split("#", 1)[0].split(","):
            item = item.strip()
            if not item:
                continue
            kid, sep, value = item.partition("=")
            kid = kid.strip()
            if not sep or not kid:
                raise KeyringError("keyring entries look like ID=BASE64")
            entries.append((validate_key_id(kid), value.strip()))
    return entries


@dataclass(frozen=True, slots=True)
class Keyring:
    """Keys by id, in order; the first one seals. ``wrapped`` keeps, for the entries that
    were given wrapped, the wrapped value they came from."""

    keys: tuple[tuple[str, bytes], ...] = field(repr=False)  # never in a log line
    wrapped: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if not self.keys:
            raise KeyringError("a keyring needs at least one key")
        seen: set[str] = set()
        for kid, key in self.keys:
            validate_key_id(kid)
            if kid in seen:
                raise KeyringError(f"key id {kid!r} appears twice")
            if len(key) != KEY_BYTES:
                raise KeyringError(f"key {kid!r} must be {KEY_BYTES} bytes, not {len(key)}")
            seen.add(kid)
        if any(kid not in seen for kid, _ in self.wrapped):
            raise KeyringError("a wrapped value names a key that isn't in the keyring")

    @classmethod
    def parse(cls, text: str, unwrap: Unwrap | None = None) -> Keyring:
        """Entries ``ID=BASE64`` (or ``ID=<wrapped>``, opened with ``unwrap``), separated
        by commas or newlines; ``#`` starts a comment."""
        entries = parse_entries(text)
        seen: set[str] = set()
        for kid, _ in entries:
            if kid in seen:
                # Before anything is unwrapped, so a duplicate costs no key-service calls.
                raise KeyringError(f"key id {kid!r} appears twice")
            seen.add(kid)
        keys: list[tuple[str, bytes]] = []
        wrapped: list[tuple[str, str]] = []
        for kid, value in entries:
            if not is_wrapped_entry(value):
                keys.append((kid, _decode_key(kid, value)))
                continue
            if unwrap is None:
                raise KeyringError(
                    f"key {kid!r} is wrapped ({value.split(':', 1)[0]}:…), but no key service "
                    "is configured to unwrap it (set SENTINEL_VAULT_ADDR, "
                    "SENTINEL_VAULT_TRANSIT_KEY and a Vault token, or SENTINEL_AWS_KMS_KEY_ID)"
                )
            keys.append((kid, unwrap(kid, value)))
            wrapped.append((kid, value))
        return cls(tuple(keys), tuple(wrapped))

    def wrapped_value(self, kid: str) -> str | None:
        """The wrapped value entry ``kid`` was given as, or None if it was given plain."""
        return next((value for k, value in self.wrapped if k == kid), None)

    @property
    def primary(self) -> str:
        """The id of the key new values are sealed with."""
        return self.keys[0][0]

    @property
    def ids(self) -> tuple[str, ...]:
        return tuple(kid for kid, _ in self.keys)

    def _key(self, kid: str) -> bytes | None:
        return next((key for k, key in self.keys if k == kid), None)

    def seal(self, plaintext: str, context: str) -> str:
        """``plaintext`` sealed with the primary key, bound to ``context``."""
        nonce = os.urandom(NONCE_BYTES)
        box = AESGCM(self.keys[0][1]).encrypt(nonce, plaintext.encode("utf-8"), _aad(context))
        encoded = base64.urlsafe_b64encode(nonce + box).decode("ascii").rstrip("=")
        return f"{SEALED_PREFIX}{self.primary}:{encoded}"

    def open(self, value: str, context: str) -> str:
        """The plaintext of a sealed ``value`` (a plaintext ``value`` is returned as is)."""
        if not is_sealed(value):
            return value
        kid, _, encoded = value[len(SEALED_PREFIX) :].partition(":")
        key = self._key(kid)
        if key is None:
            raise UnsealError(
                f"sealed with key {kid!r}, which is not in the keyring ({', '.join(self.ids)})"
            )
        try:
            raw = base64.b64decode(
                encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True
            )
        except (binascii.Error, ValueError):
            raise UnsealError(f"sealed with key {kid!r} but not valid base64") from None
        if len(raw) < NONCE_BYTES + 16:
            raise UnsealError(f"sealed with key {kid!r} but too short to be valid")
        try:
            plain = AESGCM(key).decrypt(raw[:NONCE_BYTES], raw[NONCE_BYTES:], _aad(context))
        except InvalidTag:
            raise UnsealError(
                f"sealed with key {kid!r} but does not open: it was altered or belongs to "
                "another row or field"
            ) from None
        return plain.decode("utf-8")


def _aad(context: str) -> bytes:
    return _AAD_PREFIX + context.encode("utf-8")


def seal(value: str, context: str, keyring: Keyring | None) -> str:
    """``value`` as it should be stored: sealed with a keyring, as is without one."""
    return keyring.seal(value, context) if keyring is not None else value


def open_value(value: str, context: str, keyring: Keyring | None) -> str:
    """The plaintext of a stored ``value``."""
    if not is_sealed(value):
        return value
    if keyring is None:
        raise UnsealError(
            f"sealed with key {key_id(value)!r}, but no keyring is configured "
            "(SENTINEL_WEBHOOK_KEYS or SENTINEL_WEBHOOK_KEYS_FILE)"
        )
    return keyring.open(value, context)
