from __future__ import annotations

import base64
from pathlib import Path

import pytest
from pydantic import SecretStr

from script_sentinel import sealing
from script_sentinel.config import Settings
from script_sentinel.sealing import Keyring, KeyringError, UnsealError

K1 = base64.b64encode(b"1" * 32).decode()
K2 = base64.b64encode(b"2" * 32).decode()


def test_seal_and_open_round_trip() -> None:
    keyring = Keyring.parse(f"k1={K1}")
    sealed = keyring.seal("whsec_abc", "webhook/1/secret")
    assert sealed.startswith("sealed:v1:k1:")
    assert "whsec_abc" not in sealed
    assert sealing.is_sealed(sealed)
    assert sealing.key_id(sealed) == "k1"
    assert keyring.open(sealed, "webhook/1/secret") == "whsec_abc"
    # A fresh nonce every time: the same value seals differently.
    assert keyring.seal("whsec_abc", "webhook/1/secret") != sealed
    # Non-ASCII survives.
    assert keyring.open(keyring.seal("https://hooks.test/ü", "c"), "c") == "https://hooks.test/ü"


def test_plaintext_passes_through() -> None:
    keyring = Keyring.parse(f"k1={K1}")
    assert keyring.open("whsec_plain", "any") == "whsec_plain"
    assert sealing.key_id("whsec_plain") is None
    assert sealing.seal("whsec_plain", "any", None) == "whsec_plain"
    assert sealing.open_value("whsec_plain", "any", None) == "whsec_plain"
    assert sealing.open_value(keyring.seal("x", "c"), "c", keyring) == "x"


def test_a_value_is_bound_to_its_context() -> None:
    keyring = Keyring.parse(f"k1={K1}")
    sealed = keyring.seal("whsec_abc", "webhook/1/secret")
    for context in ("webhook/2/secret", "webhook/1/url"):
        with pytest.raises(UnsealError, match="altered or belongs to another row or field"):
            keyring.open(sealed, context)


def test_tampering_and_garbage_are_refused() -> None:
    keyring = Keyring.parse(f"k1={K1}")
    sealed = keyring.seal("whsec_abc", "c")
    body = sealed.rsplit(":", 1)[1]
    flipped = body[:-2] + ("A" if body[-2] != "A" else "B") + body[-1]
    with pytest.raises(UnsealError, match="does not open"):
        keyring.open(sealed.rsplit(":", 1)[0] + ":" + flipped, "c")
    with pytest.raises(UnsealError, match="not valid base64"):
        keyring.open("sealed:v1:k1:@@@@", "c")
    with pytest.raises(UnsealError, match="too short"):
        keyring.open("sealed:v1:k1:AAAA", "c")


def test_unknown_key_and_no_keyring() -> None:
    old = Keyring.parse(f"old={K1}")
    sealed = old.seal("whsec_abc", "c")
    with pytest.raises(UnsealError, match=r"key 'old', which is not in the keyring \(new\)"):
        Keyring.parse(f"new={K2}").open(sealed, "c")
    with pytest.raises(UnsealError, match="no keyring is configured"):
        sealing.open_value(sealed, "c", None)


def test_rotation_keeps_old_keys_for_opening() -> None:
    old = Keyring.parse(f"k1={K1}")
    sealed = old.seal("whsec_abc", "c")
    rotated = Keyring.parse(f"k2={K2}\nk1={K1}")
    assert rotated.primary == "k2"
    assert rotated.ids == ("k2", "k1")
    assert rotated.open(sealed, "c") == "whsec_abc"
    assert sealing.key_id(rotated.seal("whsec_abc", "c")) == "k2"


def test_parse_formats() -> None:
    urlsafe = base64.urlsafe_b64encode(b"\xfb" * 32).decode().rstrip("=")
    keyring = Keyring.parse(
        f"# webhook keys\n a={K1} , b={urlsafe}  # rotated out next week\n\n c = {K2}\n"
    )
    assert keyring.ids == ("a", "b", "c")
    assert keyring.open(keyring.seal("x", "c"), "c") == "x"


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "at least one key"),
        ("# only a comment", "at least one key"),
        (K1, "entries look like ID=BASE64"),
        (K1.rstrip("="), "look like ID=BASE64"),
        (f"={K1}", "look like ID=BASE64"),
        (f"-bad={K1}", "a key id must be 1-32 letters"),
        ("k1=!!!", "not valid base64"),
        (f"k1={base64.b64encode(b'x' * 16).decode()}", "must be 32 bytes, not 16"),
        (f"k1={K1},k1={K2}", "appears twice"),
    ],
)
def test_parse_errors(text: str, message: str) -> None:
    with pytest.raises(KeyringError, match=message):
        Keyring.parse(text)


def test_errors_never_echo_key_material() -> None:
    with pytest.raises(KeyringError) as info:
        Keyring.parse("k1=c2hvcnQ=")
    assert "c2hvcnQ" not in str(info.value)


def test_direct_construction_is_checked() -> None:
    with pytest.raises(KeyringError, match="must be 32 bytes, not 3"):
        Keyring((("k1", b"abc"),))
    with pytest.raises(KeyringError, match="at least one key"):
        Keyring(())


def test_generate_key() -> None:
    first, second = sealing.generate_key(), sealing.generate_key()
    assert first != second
    assert len(base64.b64decode(first)) == 32
    assert Keyring.parse(f"k={first}").primary == "k"


def test_settings_keyring(tmp_path: Path) -> None:
    assert Settings().webhook_keyring() is None
    # Empty counts as unset (Compose passes ${SENTINEL_WEBHOOK_KEYS:-} through).
    assert Settings(webhook_keys=SecretStr("  ")).webhook_keyring() is None
    keyring = Settings(webhook_keys=SecretStr(f"k1={K1}")).webhook_keyring()
    assert keyring is not None
    assert keyring.primary == "k1"

    path = tmp_path / "keys"
    path.write_text(f"k2={K2}\nk1={K1}\n")
    from_file = Settings(webhook_keys_file=str(path)).webhook_keyring()
    assert from_file is not None
    assert from_file.ids == ("k2", "k1")

    with pytest.raises(KeyringError, match="not both"):
        Settings(webhook_keys=SecretStr(f"k1={K1}"), webhook_keys_file=str(path)).webhook_keyring()
    with pytest.raises(KeyringError, match="cannot read the webhook keys file"):
        Settings(webhook_keys_file=str(tmp_path / "missing")).webhook_keyring()
    with pytest.raises(KeyringError, match="not valid base64"):
        Settings(webhook_keys=SecretStr("k1=???")).webhook_keyring()
