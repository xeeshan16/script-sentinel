"""Ed25519 keys and signatures for evidence exports."""

from __future__ import annotations

import base64
import os
import stat
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from script_sentinel import signing
from script_sentinel.config import Settings

MESSAGE = b'{"schema":"x"}'


def _signer() -> signing.Signer:
    return signing.Signer(Ed25519PrivateKey.generate())


def test_key_ids_are_short_stable_and_distinct() -> None:
    key = Ed25519PrivateKey.generate()
    public = key.public_key()
    assert signing.key_id(public) == signing.key_id(public)
    assert len(signing.key_id(public)) == 32
    assert signing.key_id(public) != signing.key_id(Ed25519PrivateKey.generate().public_key())
    assert signing.Signer(key).key_id == signing.key_id(public)


def test_signatures_verify_and_name_their_key() -> None:
    signer = _signer()
    signature = signer.sign(MESSAGE)
    assert set(signature) == {"algorithm", "key_id", "public_key", "value"}
    assert signature["algorithm"] == "ed25519"
    result = signing.check(signature, MESSAGE)
    assert result.ok
    assert result.key_id == signer.key_id
    assert result.trusted is False

    trusted = signing.check(signature, MESSAGE, [signer.key.public_key()])
    assert trusted.ok
    assert trusted.trusted


def test_changed_messages_and_untrusted_keys_fail() -> None:
    signer, other = _signer(), _signer()
    signature = signer.sign(MESSAGE)
    changed = signing.check(signature, MESSAGE + b" ")
    assert changed.problems == (
        f"the signature by key {signer.key_id} doesn't match: the document changed after signing",
    )
    untrusted = signing.check(signature, MESSAGE, [other.key.public_key()])
    assert untrusted.problems == (
        f"signed by key {signer.key_id}, which is not a trusted key ({other.key_id})",
    )
    # A copy re-signed with another key is intact, but only a trusted key tells them apart.
    resigned = other.sign(MESSAGE)
    assert signing.check(resigned, MESSAGE).ok
    assert not signing.check(resigned, MESSAGE, [signer.key.public_key()]).ok


def test_a_signature_with_a_swapped_public_key_fails() -> None:
    signer, other = _signer(), _signer()
    signature = signer.sign(MESSAGE)
    # Keep the claimed id but swap in another key: the id no longer matches.
    swapped = {**signature, "public_key": other.sign(MESSAGE)["public_key"]}
    assert signing.check(swapped, MESSAGE).problems == (
        f"the signature's key id doesn't match its public key ({other.key_id})",
    )
    # Swap both: then the value doesn't verify under the other key.
    both = {**swapped, "key_id": other.key_id}
    assert "doesn't match: the document changed" in signing.check(both, MESSAGE).problems[0]


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"algorithm": "rsa"}, "unknown signature algorithm 'rsa'"),
        ({"public_key": None}, "the signature's public key is missing"),
        ({"public_key": "***"}, "the signature's public key is not base64"),
        (
            {"value": base64.b64encode(b"x" * 10).decode()},
            "the signature's value is 10 bytes, expected 64",
        ),
    ],
)
def test_malformed_signatures_are_reported(change: dict[str, object], problem: str) -> None:
    signature = {**_signer().sign(MESSAGE), **change}
    result = signing.check(signature, MESSAGE)
    assert result.problems == (problem,)
    assert result.key_id is None


def test_a_signature_must_be_an_object() -> None:
    assert signing.check("sig", MESSAGE).problems == ("the signature is not an object",)


def test_key_pairs_are_written_privately_and_never_overwritten(tmp_path: Path) -> None:
    path = tmp_path / "evidence.key"
    key, public_path = signing.write_key_pair(path)
    assert public_path == tmp_path / "evidence.key.pub"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    loaded = signing.load_private_key(path)
    assert signing.key_id(loaded.public_key()) == signing.key_id(key.public_key())
    assert signing.key_id(signing.load_public_key(public_path)) == signing.key_id(key.public_key())
    with pytest.raises(signing.SigningError, match="already exists; not overwriting a key"):
        signing.write_key_pair(path)
    # Nor when only the public half is in the way.
    (tmp_path / "b.key.pub").write_text("x")
    with pytest.raises(signing.SigningError, match=r"b\.key\.pub already exists"):
        signing.write_key_pair(tmp_path / "b.key")
    assert not (tmp_path / "b.key").exists()
    with pytest.raises(signing.SigningError, match="can't write the key pair"):
        signing.write_key_pair(tmp_path / "missing-dir" / "c.key")


def test_encrypted_keys_need_their_passphrase(tmp_path: Path) -> None:
    path = tmp_path / "evidence.key"
    signing.write_key_pair(path, passphrase=b"s3cret")
    assert b"ENCRYPTED" in path.read_bytes()
    assert isinstance(signing.load_private_key(path, b"s3cret"), Ed25519PrivateKey)
    with pytest.raises(signing.SigningError, match="it is encrypted: set SENTINEL_EVIDENCE"):
        signing.load_private_key(path)
    with pytest.raises(signing.SigningError, match="or the wrong passphrase"):
        signing.load_private_key(path, b"wrong")
    plain = tmp_path / "plain.key"
    signing.write_key_pair(plain)
    with pytest.raises(signing.SigningError, match="it is not encrypted: unset"):
        signing.load_private_key(plain, b"s3cret")


def test_keys_must_be_readable_pem_ed25519(tmp_path: Path) -> None:
    with pytest.raises(signing.SigningError, match="can't read the signing key"):
        signing.load_private_key(tmp_path / "missing.key")
    with pytest.raises(signing.SigningError, match="can't read the public key"):
        signing.load_public_key(tmp_path / "missing.pub")
    junk = tmp_path / "junk.pem"
    junk.write_text("not a key")
    with pytest.raises(signing.SigningError, match="not a PEM private key"):
        signing.load_private_key(junk)
    with pytest.raises(signing.SigningError, match="is not a PEM public key"):
        signing.load_public_key(junk)

    ec = generate_private_key(SECP256R1())
    ec_private = tmp_path / "ec.key"
    ec_private.write_bytes(
        ec.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    ec_public = tmp_path / "ec.pub"
    ec_public.write_bytes(
        ec.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    with pytest.raises(signing.SigningError, match="is not an Ed25519 key"):
        signing.load_private_key(ec_private)
    with pytest.raises(signing.SigningError, match=r"the public key .* is not an Ed25519 key"):
        signing.load_public_key(ec_public)


def test_settings_load_the_signer(tmp_path: Path) -> None:
    assert Settings().make_evidence_signer() is None
    path = tmp_path / "evidence.key"
    key, _ = signing.write_key_pair(path, passphrase=b"pw")
    signer = Settings(
        evidence_signing_key_file=str(path), evidence_signing_key_passphrase="pw"
    ).make_evidence_signer()
    assert signer is not None
    assert signer.key_id == signing.key_id(key.public_key())
    # An empty passphrase means none.
    assert Settings(evidence_signing_key_passphrase="").signing_passphrase() is None
    with pytest.raises(signing.SigningError, match="it is encrypted"):
        Settings(evidence_signing_key_file=str(path)).make_evidence_signer()
