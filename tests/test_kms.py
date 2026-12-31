"""The webhook keyring wrapped by Vault Transit: the client, the settings and the CLI.

Most tests run the example engine (``examples/vault_transit.py``) for real on loopback.
With ``SENTINEL_TEST_VAULT_ADDR`` and ``SENTINEL_TEST_VAULT_TOKEN`` set (CI runs a Vault
dev server), the last tests run the same steps against real Vault.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import os
import socket
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from typer.testing import CliRunner

from script_sentinel.cli import EXIT_NOT_SEALED, app
from script_sentinel.config import Settings
from script_sentinel.kms import (
    KmsError,
    TransitConfig,
    VaultTransit,
    check_address,
    is_vault_ciphertext,
    wrapped_version,
)
from script_sentinel.sealing import Keyring, KeyringError
from tests.test_examples import _load

toy = _load("vault_transit")
runner = CliRunner()

K1 = base64.b64encode(b"1" * 32).decode()
TOKEN = "dev-token"


@pytest.fixture
def transit() -> Iterator[Any]:
    with toy.start(token=TOKEN, key="sentinel") as engine:
        yield engine


def _config(engine: Any, **overrides: Any) -> TransitConfig:
    fields: dict[str, Any] = {"addr": engine.url, "key": "sentinel", "token": TOKEN}
    fields.update(overrides)
    return TransitConfig(**fields)


def _settings(engine: Any | None = None, **overrides: Any) -> Settings:
    fields: dict[str, Any] = {}
    if engine is not None:
        fields = {
            "vault_addr": engine.url,
            "vault_transit_key": "sentinel",
            "vault_token": SecretStr(TOKEN),
        }
    fields.update(overrides)
    return Settings(**fields)


# --- the ciphertext and the address --------------------------------------------------------


def test_vault_ciphertext_is_recognised() -> None:
    assert is_vault_ciphertext("vault:v1:abcd+/==")
    assert wrapped_version("vault:v12:abcd") == 12
    assert wrapped_version(" vault:v3:abcd\n") == 3
    for text in ("vault:v0:abcd", "vault:vx:abcd", "vault:v1:", "aws:v1:abcd", K1, "vault:v1:a:b"):
        assert not is_vault_ciphertext(text)
        assert wrapped_version(text) is None


@pytest.mark.parametrize(
    ("addr", "expected"),
    [
        ("https://vault.example.com:8200/", "https://vault.example.com:8200"),
        ("https://vault.example.com/proxy/", "https://vault.example.com/proxy"),
        ("http://127.0.0.1:8200", "http://127.0.0.1:8200"),
        ("http://localhost:8200", "http://localhost:8200"),
    ],
)
def test_addresses_that_may_receive_the_token(addr: str, expected: str) -> None:
    assert check_address(addr) == expected


@pytest.mark.parametrize(
    ("addr", "message"),
    [
        ("http://vault.internal:8200", "must use https"),
        ("vault.example.com:8200", "not an http"),
        ("ftp://vault.example.com", "not an http"),
        ("https://user:pw@vault.example.com", "must not contain credentials"),
        ("https://vault.example.com/?x=1", "must not contain credentials"),
        ("https://[::1", "not an http"),
    ],
)
def test_addresses_that_may_not(addr: str, message: str) -> None:
    with pytest.raises(KeyringError, match=message):
        check_address(addr)


def test_config_checks_mount_key_and_token() -> None:
    base: dict[str, Any] = {"addr": "https://vault.example.com", "key": "sentinel", "token": "t"}
    assert TransitConfig(**base, mount="/team/transit/").mount == "team/transit"
    with pytest.raises(KeyringError, match="not a mount path"):
        TransitConfig(**base, mount="../sys")
    with pytest.raises(KeyringError, match="not a key name"):
        TransitConfig(**{**base, "key": "a/b"})
    with pytest.raises(KeyringError, match="token is empty"):
        TransitConfig(**{**base, "token": "  "})
    config = TransitConfig(**{**base, "token": "s.very-secret"})
    assert "very-secret" not in repr(config)
    assert config.label == "transit/sentinel at https://vault.example.com"


# --- the client against the example engine -------------------------------------------------


def test_wrap_unwrap_and_rewrap(transit: Any) -> None:
    key = os.urandom(32)
    with VaultTransit(_config(transit)) as client:
        wrapped = client.wrap(key)
        assert wrapped.startswith("vault:v1:")
        assert client.unwrap("k1", wrapped) == key
        assert client.latest_version() == 1
        transit.rotate("sentinel")
        assert client.latest_version() == 2
        # The old version still opens; rewrapping moves it to v2 with the same key inside.
        assert client.unwrap("k1", wrapped) == key
        rewrapped = client.rewrap(wrapped)
        assert wrapped_version(rewrapped) == 2
        assert client.unwrap("k1", rewrapped) == key
    assert ("rewrap", "sentinel") in transit.calls


def test_a_new_data_key_comes_back_wrapped_only(transit: Any) -> None:
    with VaultTransit(_config(transit)) as client:
        wrapped = client.new_data_key()
        assert is_vault_ciphertext(wrapped)
        assert len(client.unwrap("k1", wrapped)) == 32
    assert ("datakey/wrapped", "sentinel") in transit.calls


def test_the_key_service_interface(transit: Any) -> None:
    key = os.urandom(32)
    with VaultTransit(_config(transit)) as client:
        assert client.service == "vault-transit"
        wrapped = client.wrap_entry("k1", key)
        assert client.owns(wrapped)
        assert not client.owns("aws-kms:AAAA")
        assert client.stored_as(wrapped) == "vault v1"
        assert client.stored_as("kms:x:y") == "wrapped"
        assert len(client.unwrap("k2", client.new_entry("k2"))) == 32
        status = client.status()
        assert status.latest_version == 1
        assert status.summary == f"transit key transit/sentinel at {transit.url}, latest version v1"
        assert status.current("k1", wrapped)
        transit.rotate("sentinel")
        assert not client.status().current("k1", wrapped)
        assert not status.current("k1", "kms:x:y")
        rewrapped = client.rewrap_entry("k1", wrapped)
        assert client.status().current("k1", rewrapped)
    # Refusals name the entry they were for.
    with VaultTransit(_config(transit, key="missing")) as client:
        with pytest.raises(KmsError, match="key 'k1': Vault refused to encrypt"):
            client.wrap_entry("k1", key)
        with pytest.raises(KmsError, match="key 'k1': Vault refused to rewrap"):
            client.rewrap_entry("k1", wrapped)


def test_refusals_are_reported_without_the_token(transit: Any) -> None:
    client = VaultTransit(_config(transit, token="s.wrong-token"))
    with client, pytest.raises(KmsError, match="key 'k1': Vault refused to decrypt") as caught:
        client.unwrap("k1", "vault:v1:AAAA")
    assert "HTTP 403: permission denied" in str(caught.value)
    assert "wrong-token" not in str(caught.value)
    client = VaultTransit(_config(transit, key="missing"))
    with client, pytest.raises(KmsError, match="encryption key not found"):
        client.wrap(b"x" * 32)


def test_what_unwraps_must_be_a_keyring_key(transit: Any) -> None:
    short = transit.encrypt("sentinel", b"x" * 16)
    with VaultTransit(_config(transit)) as client:
        with pytest.raises(KmsError, match="unwraps to 16 bytes, not 32"):
            client.unwrap("k1", short)
        with pytest.raises(KmsError, match="is not Vault ciphertext"):
            client.unwrap("k1", "aws:v1:abcd")
        with pytest.raises(KmsError, match="invalid ciphertext"):
            client.unwrap("k1", "vault:v9:AAAA")
        with pytest.raises(KmsError, match="32 bytes, not 3"):
            client.wrap(b"abc")


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_an_unreachable_vault() -> None:
    config = TransitConfig(addr=f"http://127.0.0.1:{_free_port()}", key="k", token="t")
    client = VaultTransit(config)
    with client, pytest.raises(KmsError, match=r"cannot decrypt with transit/k at .*ConnectError"):
        client.unwrap("k1", "vault:v1:AAAA")


def _mock(handler: Any) -> VaultTransit:
    config = TransitConfig(
        addr="https://vault.example.com", key="sentinel", token="t", namespace="team-a"
    )
    return VaultTransit(config, httpx.MockTransport(handler))


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        (httpx.Response(200, text="not json"), "has no data"),
        (httpx.Response(200, json={"data": None}), "has no data"),
        (httpx.Response(200, json={"data": {"plaintext": "@@@"}}), "plaintext is not base64"),
        (httpx.Response(500, json={"errors": ["x" * 500]}), "HTTP 500: " + "x" * 200 + "$"),
        (httpx.Response(503, text="<html>"), "HTTP 503$"),
        (httpx.Response(500, json={"errors": []}), "HTTP 500$"),
        (
            # What Vault answers to a revoked token.
            httpx.Response(
                403,
                json={
                    "errors": ["2 errors occurred:\n\t* permission denied\n\t* invalid token\n\n"]
                },
            ),
            "HTTP 403: permission denied; invalid token$",
        ),
        (httpx.Response(400, json={"errors": ["a", " ", "b"]}), "HTTP 400: a; b$"),
        (httpx.Response(307, headers={"location": "https://elsewhere.test/"}), "HTTP 307"),
    ],
)
def test_answers_that_cant_be_used(answer: httpx.Response, message: str) -> None:
    with _mock(lambda _: answer) as client, pytest.raises(KmsError, match=message):
        client.unwrap("k1", "vault:v1:AAAA")


def test_requests_carry_the_token_namespace_and_path() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.method == "GET":
            return httpx.Response(200, json={"data": {"latest_version": 4}})
        return httpx.Response(200, json={"data": {"ciphertext": "not-vault"}})

    with _mock(handler) as client:
        assert client.latest_version() == 4
        with pytest.raises(KmsError, match="answer to encrypt is not ciphertext"):
            client.wrap(b"k" * 32)
    get, post = seen
    assert str(get.url) == "https://vault.example.com/v1/transit/keys/sentinel"
    assert get.headers["x-vault-token"] == "t"
    assert get.headers["x-vault-namespace"] == "team-a"
    assert str(post.url) == "https://vault.example.com/v1/transit/encrypt/sentinel"
    assert json.loads(post.content) == {"plaintext": base64.b64encode(b"k" * 32).decode()}


@pytest.mark.parametrize("version", [None, 0, True, "2"])
def test_a_latest_version_must_be_a_positive_number(version: object) -> None:
    answer = httpx.Response(200, json={"data": {"latest_version": version}})
    with _mock(lambda _: answer) as client, pytest.raises(KmsError, match="which version"):
        client.latest_version()


def test_a_bad_ca_bundle_is_a_configuration_error(tmp_path: Path) -> None:
    bundle = tmp_path / "ca.pem"
    bundle.write_text("not a certificate")
    config = TransitConfig(addr="https://vault.example.com", key="k", token="t")
    for path in (str(bundle), str(tmp_path / "missing.pem")):
        with pytest.raises(KmsError, match="cannot load SENTINEL_VAULT_CA_CERT"):
            VaultTransit(dataclasses.replace(config, ca_cert=path))


# --- settings ------------------------------------------------------------------------------


def test_no_vault_settings_means_no_transit() -> None:
    assert _settings().vault_transit() is None
    # Empty values count as unset (Compose passes ${VAR:-} through).
    empty = _settings(vault_addr="", vault_transit_key="", vault_token=SecretStr(""))
    assert empty.vault_transit() is None


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"vault_transit_key": "k"}, "without SENTINEL_VAULT_ADDR"),
        ({"vault_token": SecretStr("t")}, "without SENTINEL_VAULT_ADDR"),
        ({"vault_addr": "https://v.test"}, "needs SENTINEL_VAULT_TRANSIT_KEY"),
        ({"vault_addr": "https://v.test", "vault_transit_key": "k"}, "needs a token"),
        (
            {
                "vault_addr": "https://v.test",
                "vault_transit_key": "k",
                "vault_token": SecretStr("t"),
                "vault_token_file": "/run/secrets/token",
            },
            "not both",
        ),
        (
            {
                "vault_addr": "http://v.test",
                "vault_transit_key": "k",
                "vault_token": SecretStr("t"),
            },
            "must use https",
        ),
    ],
)
def test_half_configured_vault(fields: dict[str, Any], message: str) -> None:
    with pytest.raises(KeyringError, match=message):
        _settings(**fields).vault_transit()


def test_the_token_can_come_from_a_file(tmp_path: Path, transit: Any) -> None:
    token = tmp_path / "token"
    token.write_text(f"{TOKEN}\n")
    settings = _settings(
        vault_addr=transit.url, vault_transit_key="sentinel", vault_token_file=str(token)
    )
    client = settings.vault_transit()
    assert client is not None
    with client:
        assert client.latest_version() == 1
    with pytest.raises(KeyringError, match="cannot read the Vault token file"):
        _settings(
            vault_addr=transit.url,
            vault_transit_key="sentinel",
            vault_token_file=str(tmp_path / "missing"),
        ).vault_transit()
    token.write_text("\n")
    with pytest.raises(KeyringError, match="needs a token"):
        settings.vault_transit()


def test_a_wrapped_keyring_opens_with_the_same_keys(transit: Any) -> None:
    plain = Keyring.parse(f"k1={K1}")
    sealed = plain.seal("whsec_abc", "webhook/1/secret")
    wrapped_k1 = transit.encrypt("sentinel", base64.b64decode(K1))
    new = transit.encrypt("sentinel", os.urandom(32))
    settings = _settings(transit, webhook_keys=SecretStr(f"k2={new}, k1={wrapped_k1}"))
    keyring = settings.webhook_keyring()
    assert keyring is not None
    # The data key didn't change by being wrapped: what it sealed still opens.
    assert keyring.open(sealed, "webhook/1/secret") == "whsec_abc"
    assert keyring.primary == "k2"
    assert keyring.wrapped_value("k1") == wrapped_k1
    assert keyring.wrapped_value("k2") == new
    assert dict(keyring.keys)["k1"] == base64.b64decode(K1)
    # One Vault request per wrapped key, made when the keyring is built.
    assert transit.calls.count(("decrypt", "sentinel")) == 2
    assert "keys=" not in repr(keyring)
    assert repr(base64.b64decode(K1)) not in repr(keyring)


def test_plain_and_wrapped_entries_mix(transit: Any) -> None:
    wrapped = transit.encrypt("sentinel", os.urandom(32))
    keyring = _settings(
        transit, webhook_keys=SecretStr(f"new={wrapped}\nold={K1}")
    ).webhook_keyring()
    assert keyring is not None
    assert keyring.ids == ("new", "old")
    assert keyring.wrapped_value("old") is None


def test_a_plain_keyring_makes_no_vault_requests(transit: Any) -> None:
    keyring = _settings(transit, webhook_keys=SecretStr(f"k1={K1}")).webhook_keyring()
    assert keyring is not None
    assert transit.calls == []


def test_keyring_errors_with_vault(transit: Any) -> None:
    wrapped = transit.encrypt("sentinel", os.urandom(32))
    with pytest.raises(KeyringError, match="no key service is configured"):
        _settings(webhook_keys=SecretStr(f"k1={wrapped}")).webhook_keyring()
    # A half-configured Vault fails even when nothing needs unwrapping.
    with pytest.raises(KeyringError, match="needs SENTINEL_VAULT_TRANSIT_KEY"):
        _settings(vault_addr=transit.url, webhook_keys=SecretStr(f"k1={K1}")).webhook_keyring()
    # A duplicate id stops parsing before anything is sent to Vault.
    with pytest.raises(KeyringError, match="appears twice"):
        _settings(transit, webhook_keys=SecretStr(f"k1={wrapped},k1={K1}")).webhook_keyring()
    assert transit.calls == []
    with pytest.raises(KmsError, match="key 'k1': Vault refused to decrypt"):
        _settings(
            transit, vault_token=SecretStr("nope"), webhook_keys=SecretStr(f"k1={wrapped}")
        ).webhook_keyring()


def test_parse_hands_wrapped_entries_to_unwrap() -> None:
    seen: list[tuple[str, str]] = []

    def unwrap(kid: str, value: str) -> bytes:
        seen.append((kid, value))
        return b"9" * 32

    keyring = Keyring.parse(f"a=kms:x:y, b={K1}", unwrap)
    assert seen == [("a", "kms:x:y")]
    assert keyring.wrapped == (("a", "kms:x:y"),)
    with pytest.raises(KeyringError, match="names a key that isn't in the keyring"):
        Keyring(keyring.keys, (("zz", "kms:x:y"),))


def test_the_api_starts_with_a_wrapped_keyring_and_refuses_without_vault(transit: Any) -> None:
    from script_sentinel.app import create_app

    wrapped = transit.encrypt("sentinel", os.urandom(32))
    create_app(_settings(transit, webhook_keys=SecretStr(f"k1={wrapped}"), auth_mode="off"))
    assert transit.calls == [("decrypt", "sentinel")]
    with pytest.raises(KeyringError, match="Vault refused to decrypt"):
        create_app(
            _settings(
                transit,
                vault_token=SecretStr("revoked"),
                webhook_keys=SecretStr(f"k1={wrapped}"),
                auth_mode="off",
            )
        )


# --- the CLI -------------------------------------------------------------------------------


def _env(engine: Any, keys: str | None = None, **extra: str) -> dict[str, str]:
    env = {
        "SENTINEL_VAULT_ADDR": engine.url,
        "SENTINEL_VAULT_TRANSIT_KEY": "sentinel",
        "SENTINEL_VAULT_TOKEN": TOKEN,
        "SENTINEL_WEBHOOK_KEYS": keys or "",
    }
    env.update(extra)
    return env


def _invoke(*args: str, env: dict[str, str]) -> tuple[int, str, str]:
    result = CliRunner().invoke(app, list(args), env=env)
    return result.exit_code, result.stdout, result.stderr


def test_cli_keygen_wrap(transit: Any) -> None:
    code, out, _ = _invoke("webhooks", "keygen", "--key-id", "k9", "--wrap", env=_env(transit))
    assert code == 0
    kid, _, value = out.strip().partition("=")
    assert kid == "k9"
    assert wrapped_version(value) == 1
    assert transit.calls == [("datakey/wrapped", "sentinel")]
    # Without Vault, --wrap is a clean error.
    code, _, err = _invoke(
        "webhooks", "keygen", "--wrap", env={"SENTINEL_VAULT_ADDR": "", "SENTINEL_VAULT_TOKEN": ""}
    )
    assert code == 2
    assert "this needs a key service" in err


def test_cli_wrap_keys_and_keyring_through_a_rotation(transit: Any) -> None:
    wrapped = transit.encrypt("sentinel", os.urandom(32))
    keys = f"new={wrapped}\n# the old key, until reseal is done\nold={K1}"
    code, out, err = _invoke("webhooks", "keyring", env=_env(transit, keys))
    assert code == 0, err
    assert "latest version v1" in out
    assert "new                  seals  vault v1\n" in out
    assert "old                  opens  plaintext  (wrap it" in out
    assert K1 not in out
    assert _invoke("webhooks", "keyring", "--check", env=_env(transit, keys))[0] == EXIT_NOT_SEALED

    code, out, err = _invoke("webhooks", "wrap-keys", env=_env(transit, keys))
    assert code == 0, err
    assert "old                  plaintext -> vault v1  wrapped" in err
    assert "1 of 2 keys changed" in err
    lines = out.strip().splitlines()
    assert lines[0] == f"new={wrapped}"
    assert lines[1].startswith("old=vault:v1:")
    keys = out
    assert _invoke("webhooks", "keyring", "--check", env=_env(transit, keys))[0] == 0
    assert _invoke("webhooks", "wrap-keys", "--check", env=_env(transit, keys))[0] == 0

    # Vault's key is rotated: both entries are behind, and re-wrapping catches them up.
    transit.rotate("sentinel")
    code, out, _ = _invoke("webhooks", "keyring", "--check", "--json", env=_env(transit, keys))
    assert code == EXIT_NOT_SEALED
    report = json.loads(out)
    assert report["latest_version"] == 2
    assert [k["wrapped_version"] for k in report["keys"]] == [1, 1]
    assert not any(k["current"] for k in report["keys"])
    code, out, _ = _invoke("webhooks", "wrap-keys", "--check", env=_env(transit, keys))
    assert code == EXIT_NOT_SEALED
    assert "new                  vault v1  -> vault v2  rewrapped" in out
    assert "=vault:" not in out  # --check prints the report, never the keyring
    code, out, _ = _invoke("webhooks", "wrap-keys", "--json", env=_env(transit, keys))
    assert code == 0
    report = json.loads(out)
    assert report["changed"] == 2
    assert {k["action"] for k in report["keys"]} == {"rewrapped"}
    rewrapped = report["keyring"]
    old = _settings(transit, webhook_keys=SecretStr(keys)).webhook_keyring()
    new = _settings(transit, webhook_keys=SecretStr(rewrapped)).webhook_keyring()
    assert old is not None
    assert new is not None
    assert old.keys == new.keys  # the same keys, wrapped by v2
    assert all(wrapped_version(v) == 2 for _, v in new.wrapped)
    assert _invoke("webhooks", "keyring", "--check", env=_env(transit, rewrapped))[0] == 0


def test_cli_wrap_keys_refuses_what_doesnt_open(transit: Any) -> None:
    with toy.start(token=TOKEN, key="sentinel") as other:
        foreign = other.encrypt("sentinel", os.urandom(32))
    code, _, err = _invoke("webhooks", "wrap-keys", env=_env(transit, f"k1={foreign}"))
    assert code == 2
    assert "key 'k1'" in err
    assert "invalid ciphertext" in err
    code, _, err = _invoke("webhooks", "wrap-keys", env=_env(transit))
    assert code == 2
    assert "no keyring to wrap" in err
    code, _, err = _invoke("webhooks", "keyring", env=_env(transit))
    assert code == 2
    assert "no keyring is configured" in err


def test_cli_keyring_without_vault() -> None:
    env = {"SENTINEL_WEBHOOK_KEYS": f"k1={K1}"}
    code, out, _ = _invoke("webhooks", "keyring", "--json", env=env)
    assert code == 0
    assert json.loads(out) == {
        "key_service": None,
        "key": None,
        "transit_key": None,
        "latest_version": None,
        "keys": [
            {
                "id": "k1",
                "role": "seals",
                "stored": "plaintext",
                "wrapped_version": None,
                "current": False,
            }
        ],
    }
    code, out, _ = _invoke("webhooks", "keyring", env=env)
    assert out == "k1                   seals  plaintext\n"
    assert _invoke("webhooks", "keyring", "--check", env=env)[0] == EXIT_NOT_SEALED


# --- real Vault (CI) -----------------------------------------------------------------------

VAULT_ADDR = os.environ.get("SENTINEL_TEST_VAULT_ADDR")
VAULT_TOKEN = os.environ.get("SENTINEL_TEST_VAULT_TOKEN")
needs_vault = pytest.mark.skipif(
    not (VAULT_ADDR and VAULT_TOKEN),
    reason="set SENTINEL_TEST_VAULT_ADDR and SENTINEL_TEST_VAULT_TOKEN to run against Vault",
)


@pytest.fixture
def vault() -> Iterator[tuple[str, httpx.Client]]:
    """A fresh Transit mount with a key named ``sentinel``, removed afterwards."""
    assert VAULT_ADDR
    assert VAULT_TOKEN
    mount = f"transit-{uuid.uuid4().hex[:8]}"
    with httpx.Client(
        base_url=f"{VAULT_ADDR}/v1/", headers={"x-vault-token": VAULT_TOKEN}, trust_env=False
    ) as admin:
        admin.post(f"sys/mounts/{mount}", json={"type": "transit"}).raise_for_status()
        admin.post(f"{mount}/keys/sentinel", json={}).raise_for_status()
        try:
            yield mount, admin
        finally:
            admin.delete(f"sys/mounts/{mount}")


@needs_vault
def test_real_vault_wraps_unwraps_and_rewraps(vault: tuple[str, httpx.Client]) -> None:
    mount, admin = vault
    assert VAULT_ADDR
    assert VAULT_TOKEN
    config = TransitConfig(addr=VAULT_ADDR, key="sentinel", token=VAULT_TOKEN, mount=mount)
    key = os.urandom(32)
    with VaultTransit(config) as client:
        assert client.latest_version() == 1
        wrapped = client.wrap(key)
        assert wrapped_version(wrapped) == 1
        assert client.unwrap("k1", wrapped) == key
        data_key = client.new_data_key()
        assert len(client.unwrap("k2", data_key)) == 32
        admin.post(f"{mount}/keys/sentinel/rotate", json={}).raise_for_status()
        assert client.latest_version() == 2
        rewrapped = client.rewrap(wrapped)
        assert wrapped_version(rewrapped) == 2
        assert client.unwrap("k1", rewrapped) == key
        with pytest.raises(KmsError, match="Vault refused to decrypt"):
            client.unwrap("k1", "vault:v1:" + base64.b64encode(os.urandom(48)).decode())
    bad = TransitConfig(addr=VAULT_ADDR, key="sentinel", token="not-a-token", mount=mount)
    with VaultTransit(bad) as client, pytest.raises(KmsError, match="HTTP 403: permission denied"):
        client.latest_version()


@needs_vault
def test_real_vault_through_the_cli(vault: tuple[str, httpx.Client]) -> None:
    mount, admin = vault
    assert VAULT_ADDR
    assert VAULT_TOKEN
    env = {
        "SENTINEL_VAULT_ADDR": VAULT_ADDR,
        "SENTINEL_VAULT_TOKEN": VAULT_TOKEN,
        "SENTINEL_VAULT_TRANSIT_KEY": "sentinel",
        "SENTINEL_VAULT_TRANSIT_MOUNT": mount,
        "SENTINEL_WEBHOOK_KEYS": "",
    }
    code, new, _ = _invoke("webhooks", "keygen", "--wrap", "--key-id", "new", env=env)
    assert code == 0
    keys = f"{new.strip()},old={K1}"
    code, wrapped, err = _invoke(
        "webhooks", "wrap-keys", env={**env, "SENTINEL_WEBHOOK_KEYS": keys}
    )
    assert code == 0, err
    admin.post(f"{mount}/keys/sentinel/rotate", json={}).raise_for_status()
    code, rewrapped, err = _invoke(
        "webhooks", "wrap-keys", env={**env, "SENTINEL_WEBHOOK_KEYS": wrapped}
    )
    assert code == 0, err
    assert "2 of 2 keys changed" in err
    code, out, _ = _invoke(
        "webhooks", "keyring", "--check", "--json", env={**env, "SENTINEL_WEBHOOK_KEYS": rewrapped}
    )
    assert code == 0
    assert [k["stored"] for k in json.loads(out)["keys"]] == ["vault v2", "vault v2"]
    # What the plain key sealed opens with the unwrapped one.
    sealed = Keyring.parse(f"old={K1}").seal("whsec_abc", "webhook/1/secret")
    keyring = Settings(
        vault_addr=VAULT_ADDR,
        vault_token=SecretStr(VAULT_TOKEN),
        vault_transit_key="sentinel",
        vault_transit_mount=mount,
        webhook_keys=SecretStr(rewrapped),
    ).webhook_keyring()
    assert keyring is not None
    assert keyring.open(sealed, "webhook/1/secret") == "whsec_abc"
