"""Ed25519 signatures for evidence exports.

An export's SHA-256 digest shows the file wasn't edited after it was written, and its
audit head lets ``evidence verify --against-db`` catch a trail rebuilt since. Neither
helps against someone who can rewrite the database *and* the stored exports: they rebuild
the trail, export again and recompute the digest. A signature made with a key they don't
hold closes that gap. The private key lives with whoever runs exports (a file, mounted
from a secret store), never in the database; assessors keep the public key and check
exports against it.

What is signed is the export's canonical JSON (sorted keys, no whitespace, UTF-8) with
everything but the ``signature`` member, so the digest is signed too. The signature
records the algorithm, the signer's public key (raw, base64) and its id: the first 128
bits of the SHA-256 of the raw public key, in hex. The embedded key only says *who claims*
to have signed. Verification without a trusted key checks the signature is intact and
names that key; only a check against a public key held elsewhere proves who signed.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ALGORITHM = "ed25519"
_RAW = serialization.Encoding.Raw, serialization.PublicFormat.Raw


class SigningError(ValueError):
    """A key can't be loaded or written, or a signature is malformed."""


def raw_public(public: Ed25519PublicKey) -> bytes:
    return public.public_bytes(*_RAW)


def key_id(public: Ed25519PublicKey) -> str:
    """A short, stable name for a public key: 32 hex digits of its SHA-256."""
    return hashlib.sha256(raw_public(public)).hexdigest()[:32]


def public_pem(public: Ed25519PublicKey) -> bytes:
    return public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def private_pem(key: Ed25519PrivateKey, passphrase: bytes | None = None) -> bytes:
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(passphrase)
        if passphrase
        else serialization.NoEncryption()
    )
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
    )


def _read(path: Path, what: str) -> bytes:
    try:
        return path.read_bytes()
    except OSError as exc:
        raise SigningError(f"can't read the {what} {path}: {exc.strerror or exc}") from None


def load_private_key(path: Path, passphrase: bytes | None = None) -> Ed25519PrivateKey:
    """An Ed25519 private key from a PKCS#8 PEM file, encrypted or not."""
    data = _read(path, "signing key")
    try:
        key = serialization.load_pem_private_key(data, password=passphrase or None)
    except TypeError:
        # Encrypted without a passphrase, or a passphrase for an unencrypted key.
        hint = "it is encrypted: set SENTINEL_EVIDENCE_SIGNING_KEY_PASSPHRASE"
        if passphrase:
            hint = "it is not encrypted: unset SENTINEL_EVIDENCE_SIGNING_KEY_PASSPHRASE"
        raise SigningError(f"can't load the signing key {path}: {hint}") from None
    except ValueError:
        raise SigningError(
            f"can't load the signing key {path}: not a PEM private key, or the wrong passphrase"
        ) from None
    if not isinstance(key, Ed25519PrivateKey):
        raise SigningError(
            f"the signing key {path} is not an Ed25519 key "
            "(create one with `sentinel evidence keygen`)"
        )
    return key


def load_public_key(path: Path) -> Ed25519PublicKey:
    """An Ed25519 public key from a PEM (SubjectPublicKeyInfo) file."""
    data = _read(path, "public key")
    try:
        key = serialization.load_pem_public_key(data)
    except ValueError:
        raise SigningError(f"{path} is not a PEM public key") from None
    if not isinstance(key, Ed25519PublicKey):
        raise SigningError(f"the public key {path} is not an Ed25519 key")
    return key


def write_key_pair(
    path: Path, *, passphrase: bytes | None = None
) -> tuple[Ed25519PrivateKey, Path]:
    """A new key pair: the private key at ``path`` (mode 0600, never overwritten) and the
    public key next to it as ``path`` + ``.pub``. Returns the key and the public path."""
    key = Ed25519PrivateKey.generate()
    public_path = path.with_name(path.name + ".pub")
    for target in (path, public_path):
        if target.exists():
            raise SigningError(f"{target} already exists; not overwriting a key")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(private_pem(key, passphrase))
        public_path.write_bytes(public_pem(key.public_key()))
    except OSError as exc:
        raise SigningError(f"can't write the key pair: {exc}") from None
    return key, public_path


@dataclass(frozen=True, slots=True)
class Signer:
    """Signs messages with one private key."""

    key: Ed25519PrivateKey

    @property
    def key_id(self) -> str:
        return key_id(self.key.public_key())

    def sign(self, message: bytes) -> dict[str, str]:
        return {
            "algorithm": ALGORITHM,
            "key_id": self.key_id,
            "public_key": base64.b64encode(raw_public(self.key.public_key())).decode(),
            "value": base64.b64encode(self.key.sign(message)).decode(),
        }


@dataclass(frozen=True, slots=True)
class SignatureCheck:
    """The result of checking one signature: who it names, and what is wrong with it."""

    key_id: str | None
    trusted: bool
    problems: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.problems


def _b64(value: Any, what: str, size: int) -> bytes:
    if not isinstance(value, str):
        raise SigningError(f"the signature's {what} is missing")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise SigningError(f"the signature's {what} is not base64") from None
    if len(raw) != size:
        raise SigningError(f"the signature's {what} is {len(raw)} bytes, expected {size}")
    return raw


def check(
    signature: Any, message: bytes, trusted: Sequence[Ed25519PublicKey] = ()
) -> SignatureCheck:
    """Check ``signature`` (as :meth:`Signer.sign` made it) over ``message``.

    With ``trusted`` keys, the signature must also come from one of them; without, the
    embedded public key is used and the result only says the signature is intact.
    """
    if not isinstance(signature, Mapping):
        return SignatureCheck(None, False, ("the signature is not an object",))
    if signature.get("algorithm") != ALGORITHM:
        return SignatureCheck(
            None, False, (f"unknown signature algorithm {signature.get('algorithm')!r}",)
        )
    try:
        raw_key = _b64(signature.get("public_key"), "public key", 32)
        value = _b64(signature.get("value"), "value", 64)
    except SigningError as exc:
        return SignatureCheck(None, False, (str(exc),))
    public = Ed25519PublicKey.from_public_bytes(raw_key)
    named = key_id(public)
    if signature.get("key_id") != named:
        return SignatureCheck(
            named, False, (f"the signature's key id doesn't match its public key ({named})",)
        )
    if trusted:
        # Match on the whole key, not the (shortened) id.
        match = next((k for k in trusted if raw_public(k) == raw_key), None)
        if match is None:
            known = ", ".join(sorted({key_id(k) for k in trusted}))
            return SignatureCheck(
                named, False, (f"signed by key {named}, which is not a trusted key ({known})",)
            )
        public = match
    try:
        public.verify(value, message)
    except InvalidSignature:
        return SignatureCheck(
            named,
            False,
            (f"the signature by key {named} doesn't match: the document changed after signing",),
        )
    return SignatureCheck(named, bool(trusted), ())


__all__ = [
    "ALGORITHM",
    "Ed25519PrivateKey",
    "Ed25519PublicKey",
    "SignatureCheck",
    "Signer",
    "SigningError",
    "check",
    "key_id",
    "load_private_key",
    "load_public_key",
    "private_pem",
    "public_pem",
    "raw_public",
    "write_key_pair",
]
