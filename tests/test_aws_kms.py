"""The webhook keyring wrapped by AWS KMS: the client, the settings and the CLI.

Every test talks to a real KMS API on loopback: moto's server, which implements the KMS
calls used here (including encryption contexts and pinned key ids) over HTTP, so requests
go through botocore's signing, retries and error parsing as they would against AWS.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from pydantic import SecretStr
from typer.testing import CliRunner

from script_sentinel.aws_kms import (
    AwsKms,
    AwsKmsConfig,
    encryption_context,
    is_aws_ciphertext,
    region_of,
)
from script_sentinel.cli import EXIT_NOT_SEALED, app
from script_sentinel.config import Settings
from script_sentinel.kms import KmsError
from script_sentinel.sealing import KeyringError

REGION = "eu-west-1"
K1 = base64.b64encode(b"1" * 32).decode()
SECRET = "test-secret-access-key-do-not-echo"
# Credentials for moto, and nothing from the machine's own AWS configuration.
AWS_ENV = {
    "AWS_ACCESS_KEY_ID": "AKIATESTTESTTESTTEST",
    "AWS_SECRET_ACCESS_KEY": SECRET,
    "AWS_SESSION_TOKEN": "",
    "AWS_REGION": "",
    "AWS_DEFAULT_REGION": "",
    "AWS_PROFILE": "",
    "AWS_CONFIG_FILE": os.devnull,
    "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
    "AWS_EC2_METADATA_DISABLED": "true",
    "AWS_WEB_IDENTITY_TOKEN_FILE": "",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI": "",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "",
}


@pytest.fixture(scope="module")
def kms_endpoint() -> Iterator[str]:
    from moto.server import ThreadedMotoServer

    server = ThreadedMotoServer(ip_address="127.0.0.1", port=0, verbose=False)
    server.start()
    host, port = server.get_host_and_port()
    try:
        yield f"http://{host}:{port}"
    finally:
        server.stop()


@pytest.fixture(autouse=True)
def aws_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in AWS_ENV.items():
        if value:
            monkeypatch.setenv(name, value)
        else:
            monkeypatch.delenv(name, raising=False)


def _admin(endpoint: str) -> Any:
    import botocore.session

    return botocore.session.get_session().create_client(
        "kms", region_name=REGION, endpoint_url=endpoint
    )


@pytest.fixture
def kms(kms_endpoint: str) -> Iterator[Any]:
    """An admin client, with a fresh key behind a fresh alias (``kms.alias``)."""
    admin = _admin(kms_endpoint)
    admin.alias = _new_key(admin)
    admin.endpoint = kms_endpoint
    try:
        yield admin
    finally:
        admin.close()


def _new_key(admin: Any) -> str:
    key = admin.create_key(Description="script-sentinel test")["KeyMetadata"]
    alias = f"alias/sentinel-{uuid.uuid4().hex[:8]}"
    admin.create_alias(AliasName=alias, TargetKeyId=key["KeyId"])
    return alias


def _wrap(admin: Any, kid: str, key: bytes, key_id: str | None = None) -> str:
    """What `wrap-keys` would make of ``key``, made directly with KMS."""
    blob = admin.encrypt(
        KeyId=key_id or admin.alias, Plaintext=key, EncryptionContext=encryption_context(kid)
    )["CiphertextBlob"]
    return "aws-kms:" + base64.b64encode(blob).decode()


def _client(kms: Any, key_id: str | None = None) -> AwsKms:
    return AwsKms(AwsKmsConfig(key_id=key_id or kms.alias, region=REGION, endpoint=kms.endpoint))


def _settings(kms: Any | None = None, **overrides: Any) -> Settings:
    fields: dict[str, Any] = {}
    if kms is not None:
        fields = {
            "aws_kms_key_id": kms.alias,
            "aws_region": REGION,
            "aws_kms_endpoint": kms.endpoint,
        }
    fields.update(overrides)
    return Settings(**fields)


# --- the ciphertext and the configuration --------------------------------------------------


def test_aws_ciphertext_is_recognised() -> None:
    assert is_aws_ciphertext("aws-kms:AQIDBA==")
    assert is_aws_ciphertext(" aws-kms:abc+/9\n")
    for text in ("aws-kms:", "aws-kms:a b", "vault:v1:abcd", "aws:abcd", K1, "aws-kms:a:b"):
        assert not is_aws_ciphertext(text)


def test_the_region_comes_from_an_arn() -> None:
    arn = "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    assert region_of(arn) == "eu-central-1"
    assert region_of("arn:aws-us-gov:kms:us-gov-west-1:111122223333:alias/x") == "us-gov-west-1"
    assert region_of("alias/sentinel") is None
    assert AwsKmsConfig(key_id=arn).region == "eu-central-1"
    assert AwsKmsConfig(key_id=arn, region="eu-central-1").region == "eu-central-1"
    with pytest.raises(KeyringError, match="is a key in eu-central-1, but SENTINEL_AWS_REGION"):
        AwsKmsConfig(key_id=arn, region="us-east-1")


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"key_id": "alias/has space"}, "is not a KMS key id"),
        ({"key_id": ""}, "is not a KMS key id"),
        ({"key_id": "alias/x", "region": "Europe"}, "is not an AWS region"),
        ({"key_id": "alias/x", "endpoint": "http://kms.internal"}, "must use https"),
        ({"key_id": "alias/x", "endpoint": "kms.example.com"}, "not an http"),
        ({"key_id": "alias/x", "endpoint": "https://a:b@kms.example.com"}, "credentials"),
    ],
)
def test_config_that_cant_work(fields: dict[str, Any], message: str) -> None:
    with pytest.raises(KeyringError, match=message):
        AwsKmsConfig(**fields)


def test_config_label_and_endpoint() -> None:
    config = AwsKmsConfig(
        key_id=" alias/sentinel ", region="eu-west-1", endpoint="https://kms.vpce.example/"
    )
    assert config.key_id == "alias/sentinel"
    assert config.endpoint == "https://kms.vpce.example"
    assert config.label == "alias/sentinel in eu-west-1 at https://kms.vpce.example"
    assert AwsKmsConfig(key_id="alias/x", region="us-east-1").label == "alias/x in us-east-1"
    with pytest.raises(KeyringError, match=r"SENTINEL_AWS_KMS_ENDPOINT 'http://kms\.internal'"):
        AwsKmsConfig(key_id="alias/x", endpoint="http://kms.internal")


def test_no_aws_settings_means_no_kms() -> None:
    assert Settings().aws_kms() is None
    assert Settings(aws_kms_key_id="  ").aws_kms() is None
    assert Settings().key_service() is None


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"aws_region": "eu-west-1"}, "need SENTINEL_AWS_KMS_KEY_ID"),
        ({"aws_kms_endpoint": "http://127.0.0.1:1"}, "need SENTINEL_AWS_KMS_KEY_ID"),
        ({"aws_kms_key_id": "alias/sentinel"}, "needs a region"),
        (
            {
                "aws_kms_key_id": "alias/sentinel",
                "aws_region": "eu-west-1",
                "vault_addr": "https://vault.example.com",
                "vault_transit_key": "sentinel",
                "vault_token": SecretStr("t"),
            },
            "both Vault Transit .* and AWS KMS",
        ),
        (
            {"aws_kms_key_id": "alias/sentinel", "aws_region": "eu-west-1", "vault_addr": "x"},
            "needs SENTINEL_VAULT_TRANSIT_KEY",
        ),
    ],
)
def test_half_configured_or_doubly_configured(fields: dict[str, Any], message: str) -> None:
    with pytest.raises(KeyringError, match=message):
        Settings(**fields).key_service()


@pytest.mark.parametrize("variable", ["AWS_REGION", "AWS_DEFAULT_REGION"])
def test_the_region_can_come_from_the_aws_environment(
    monkeypatch: pytest.MonkeyPatch, variable: str
) -> None:
    monkeypatch.setenv(variable, "ap-southeast-2")
    service = Settings(aws_kms_key_id="alias/sentinel").key_service()
    assert isinstance(service, AwsKms)
    assert service._client.meta.region_name == "ap-southeast-2"
    service.close()
    pinned = Settings(aws_kms_key_id="alias/sentinel", aws_region="eu-west-1").aws_kms()
    assert pinned is not None
    assert pinned._client.meta.region_name == "eu-west-1"
    pinned.close()


# --- wrapping and unwrapping ---------------------------------------------------------------


def test_wrap_and_unwrap(kms: Any) -> None:
    key = os.urandom(32)
    with _client(kms) as client:
        wrapped = client.wrap_entry("k1", key)
        assert wrapped.startswith("aws-kms:")
        assert is_aws_ciphertext(wrapped)
        assert client.owns(wrapped)
        assert not client.owns("vault:v1:abcd")
        assert client.unwrap("k1", wrapped) == key
        assert client.stored_as(wrapped) == "aws kms"
        status = client.status()
        assert status.service == "aws-kms"
        assert status.latest_version is None
        assert status.current("k1", wrapped)
        assert not status.current("k2", wrapped)  # never opened
        assert status.summary == f"aws kms key {kms.alias} in {REGION} at {kms.endpoint}"
    # What it made is what KMS itself opens, under the entry's own context.
    blob = base64.b64decode(wrapped.removeprefix("aws-kms:"))
    opened = kms.decrypt(CiphertextBlob=blob, EncryptionContext=encryption_context("k1"))
    assert opened["Plaintext"] == key


def test_a_new_data_key_comes_back_wrapped_only(kms: Any) -> None:
    with _client(kms) as client:
        wrapped = client.new_entry("k9")
        assert is_aws_ciphertext(wrapped)
        key = client.unwrap("k9", wrapped)
        assert len(key) == 32
        assert client.new_entry("k9") != wrapped


def test_an_entry_opens_only_under_its_own_id(kms: Any) -> None:
    wrapped = _wrap(kms, "k1", os.urandom(32))
    with _client(kms) as client, pytest.raises(KmsError) as caught:
        client.unwrap("k2", wrapped)
    message = str(caught.value)
    assert message.startswith("key 'k2': KMS refused to decrypt with alias/")
    assert "InvalidCiphertextException" in message
    assert "wrapped for another entry id, under another KMS key, or corrupt" in message
    assert "--from-key" in message


def test_an_entry_opens_only_under_the_configured_key(kms: Any) -> None:
    other = _new_key(kms)
    key = os.urandom(32)
    wrapped = _wrap(kms, "k1", key, key_id=other)
    with _client(kms) as client:
        with pytest.raises(KmsError, match="key 'k1': KMS refused to decrypt with alias/"):
            client.unwrap("k1", wrapped)
        # Named as a previous key, it opens, but isn't current; re-encrypting moves it.
        client.accept_previous((other,))
        assert client.unwrap("k1", wrapped) == key
        assert not client.status().current("k1", wrapped)
        moved = client.rewrap_entry("k1", wrapped)
        assert moved != wrapped
    with _client(kms) as fresh:
        assert fresh.unwrap("k1", moved) == key
        assert fresh.status().current("k1", moved)
        with pytest.raises(KmsError, match="must be unwrapped before"):
            fresh.rewrap_entry("k2", moved)
        with pytest.raises(KeyringError, match="--from-key 'a b' is not a KMS key id"):
            fresh.accept_previous(("a b",))


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("vault:v1:abcd", "is not AWS KMS ciphertext"),
        ("aws-kms:abc", "the KMS ciphertext is not base64"),
        ("aws-kms:" + base64.b64encode(b"x" * 7000).decode(), "is not a KMS ciphertext"),
        ("aws-kms:" + base64.b64encode(b"not a blob").decode(), "KMS refused to decrypt"),
    ],
)
def test_values_that_arent_wrapped_keys(kms: Any, value: str, message: str) -> None:
    with _client(kms) as client, pytest.raises(KmsError, match=message):
        client.unwrap("k1", value)


def test_what_unwraps_must_be_a_keyring_key(kms: Any) -> None:
    wrapped = _wrap(kms, "k1", b"short key")
    with _client(kms) as client:
        with pytest.raises(KmsError, match="unwraps to 9 bytes, not 32"):
            client.unwrap("k1", wrapped)
        with pytest.raises(KmsError, match="a keyring key is 32 bytes, not 3"):
            client.wrap_entry("k1", b"abc")


def test_an_unreachable_kms() -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    config = AwsKmsConfig(
        key_id="alias/sentinel", region=REGION, endpoint=f"http://127.0.0.1:{port}", timeout=0.5
    )
    wrapped = "aws-kms:" + base64.b64encode(b"x" * 64).decode()
    with AwsKms(config) as client, pytest.raises(KmsError) as caught:
        client.unwrap("k1", wrapped)
    assert str(caught.value).startswith(
        "key 'k1': cannot decrypt with alias/sentinel: EndpointConnectionError"
    )


def test_missing_credentials_are_named_not_guessed(
    kms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AWS_ACCESS_KEY_ID")
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY")
    with _client(kms) as client, pytest.raises(KmsError, match="no AWS credentials found"):
        client.new_entry("k1")


class _Refusing:
    """A client whose every call is refused the way botocore reports it."""

    def __init__(self, code: str, message: str):
        self.code, self.message = code, message
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def __getattr__(self, operation: str) -> Any:
        from botocore.exceptions import ClientError

        def call(**params: Any) -> Any:
            self.calls.append((operation, params))
            raise ClientError({"Error": {"Code": self.code, "Message": self.message}}, operation)

        return call


def test_refusals_read_on_one_line_and_name_the_key() -> None:
    refusing = _Refusing("AccessDeniedException", "User: arn:aws:iam::1:role/x is not\n authorized")
    client = AwsKms(AwsKmsConfig(key_id="alias/sentinel", region=REGION), refusing)
    with pytest.raises(KmsError) as caught:
        client.new_entry("k1")
    assert str(caught.value) == (
        "key 'k1': KMS refused to generate a data key with alias/sentinel: "
        "AccessDeniedException: User: arn:aws:iam::1:role/x is not authorized"
    )
    assert refusing.calls[0][0] == "generate_data_key_without_plaintext"
    assert refusing.calls[0][1]["EncryptionContext"] == encryption_context("k1")
    assert refusing.calls[0][1]["NumberOfBytes"] == 32
    # Every previous key is tried before the first refusal is reported.
    client.accept_previous(("alias/old", "alias/older"))
    with pytest.raises(KmsError, match="decrypt with alias/sentinel: AccessDenied"):
        client.unwrap("k1", "aws-kms:" + base64.b64encode(b"x" * 64).decode())
    assert [params["KeyId"] for _, params in refusing.calls[1:]] == [
        "alias/sentinel",
        "alias/old",
        "alias/older",
    ]


def test_answers_that_cant_be_used() -> None:
    class Odd:
        def decrypt(self, **_: Any) -> dict[str, Any]:
            return {"KeyId": "arn"}

        def encrypt(self, **_: Any) -> dict[str, Any]:
            return {"CiphertextBlob": b""}

    client = AwsKms(AwsKmsConfig(key_id="alias/sentinel", region=REGION), Odd())
    with pytest.raises(KmsError, match="answer to decrypt has no plaintext"):
        client.unwrap("k1", "aws-kms:" + base64.b64encode(b"x" * 64).decode())
    with pytest.raises(KmsError, match="answer has no ciphertext"):
        client.wrap_entry("k1", b"1" * 32)
    client.close()  # a client without close() is fine


# --- the keyring ---------------------------------------------------------------------------


def test_a_wrapped_keyring_opens_with_the_same_keys(kms: Any) -> None:
    new, old = os.urandom(32), base64.b64decode(K1)
    keys = f"new={_wrap(kms, 'new', new)}\nold={K1}"
    keyring = _settings(kms, webhook_keys=SecretStr(keys)).webhook_keyring()
    assert keyring is not None
    assert keyring.keys == (("new", new), ("old", old))
    assert keyring.primary == "new"
    assert keyring.wrapped_value("old") is None
    assert (keyring.wrapped_value("new") or "").startswith("aws-kms:")


def test_keyring_errors_with_aws_kms(kms: Any) -> None:
    wrapped = _wrap(kms, "k1", os.urandom(32))
    with pytest.raises(KeyringError, match="no key service is configured"):
        Settings(webhook_keys=SecretStr(f"k1={wrapped}")).webhook_keyring()
    with pytest.raises(KmsError, match=r"key 'k2' is wrapped as vault:…, but .* is AWS KMS"):
        _settings(kms, webhook_keys=SecretStr(f"k1={wrapped}\nk2=vault:v1:abcd")).webhook_keyring()
    # Swapped ids are caught at startup.
    swapped = f"k2={wrapped}"
    with pytest.raises(KmsError, match="key 'k2': KMS refused to decrypt"):
        _settings(kms, webhook_keys=SecretStr(swapped)).webhook_keyring()


def test_the_api_starts_with_a_kms_wrapped_keyring(kms: Any) -> None:
    from script_sentinel.app import create_app

    wrapped = _wrap(kms, "k1", os.urandom(32))
    create_app(_settings(kms, webhook_keys=SecretStr(f"k1={wrapped}"), auth_mode="off"))
    other = _new_key(kms)
    with pytest.raises(KmsError, match="key 'k1': KMS refused to decrypt"):
        create_app(
            _settings(
                kms, aws_kms_key_id=other, webhook_keys=SecretStr(f"k1={wrapped}"), auth_mode="off"
            )
        )


def test_a_vault_entry_is_not_handed_to_aws_and_vice_versa(kms: Any) -> None:
    from script_sentinel.kms import TransitConfig, VaultTransit

    vault = VaultTransit(TransitConfig(addr="https://vault.example.com", key="k", token="t"))
    settings = Settings(webhook_keys=SecretStr("k1=aws-kms:AAAA"))
    with pytest.raises(KmsError, match=r"wrapped as aws-kms:…, but .* is Vault Transit"):
        settings.webhook_keyring(key_service=vault)
    vault.close()


# --- the CLI -------------------------------------------------------------------------------


def _env(kms: Any, keys: str | None = None, **extra: str) -> dict[str, str]:
    env = {
        "SENTINEL_AWS_KMS_KEY_ID": kms.alias,
        "SENTINEL_AWS_REGION": REGION,
        "SENTINEL_AWS_KMS_ENDPOINT": kms.endpoint,
        "SENTINEL_WEBHOOK_KEYS": keys or "",
    }
    env.update(extra)
    return env


def _invoke(*args: str, env: dict[str, str]) -> tuple[int, str, str]:
    result = CliRunner().invoke(app, list(args), env=env)
    return result.exit_code, result.stdout, result.stderr


def test_cli_keygen_wrap(kms: Any) -> None:
    code, out, err = _invoke("webhooks", "keygen", "--key-id", "k9", "--wrap", env=_env(kms))
    assert code == 0, err
    kid, _, value = out.strip().partition("=")
    assert kid == "k9"
    assert is_aws_ciphertext(value)
    with _client(kms) as client:
        assert len(client.unwrap("k9", value)) == 32


def test_cli_wrap_keys_and_keyring(kms: Any) -> None:
    wrapped = _wrap(kms, "new", os.urandom(32))
    keys = f"new={wrapped}\n# the old key, until reseal is done\nold={K1}"
    code, out, err = _invoke("webhooks", "keyring", env=_env(kms, keys))
    assert code == 0, err
    assert out.splitlines()[0] == f"aws kms key {kms.alias} in {REGION} at {kms.endpoint}"
    assert "new                  seals  aws kms\n" in out
    assert "old                  opens  plaintext  (wrap it" in out
    assert K1 not in out
    assert _invoke("webhooks", "keyring", "--check", env=_env(kms, keys))[0] == EXIT_NOT_SEALED

    code, out, err = _invoke("webhooks", "wrap-keys", env=_env(kms, keys))
    assert code == 0, err
    assert "old                  plaintext -> aws kms   wrapped" in err
    assert "new                  aws kms   -> aws kms   current" in err
    assert f"1 of 2 keys changed ({kms.alias} in {REGION}" in err
    lines = out.strip().splitlines()
    assert lines[0] == f"new={wrapped}"
    assert lines[1].startswith("old=aws-kms:")
    keys = out
    assert _invoke("webhooks", "keyring", "--check", env=_env(kms, keys))[0] == 0
    assert _invoke("webhooks", "wrap-keys", "--check", env=_env(kms, keys))[0] == 0
    code, out, _ = _invoke("webhooks", "keyring", "--json", env=_env(kms, keys))
    report = json.loads(out)
    assert report["key_service"] == "aws-kms"
    assert report["transit_key"] is None
    assert report["latest_version"] is None
    assert [(k["id"], k["stored"], k["current"]) for k in report["keys"]] == [
        ("new", "aws kms", True),
        ("old", "aws kms", True),
    ]
    opened = _settings(kms, webhook_keys=SecretStr(keys)).webhook_keyring()
    assert opened is not None
    assert dict(opened.keys)["old"] == base64.b64decode(K1)


def test_cli_moving_to_a_new_kms_key(kms: Any) -> None:
    old_key = kms.alias
    keys = "\n".join(f"{kid}={_wrap(kms, kid, os.urandom(32))}" for kid in ("a", "b"))
    new_key = _new_key(kms)
    env = _env(kms, keys, SENTINEL_AWS_KMS_KEY_ID=new_key)
    # Under the new key, the old entries don't open, and the error says what to do.
    code, _, err = _invoke("webhooks", "keyring", env=env)
    assert code == 2
    assert "key 'a': KMS refused to decrypt" in err
    assert "wrap-keys --from-key" in err

    code, out, _ = _invoke("webhooks", "wrap-keys", "--check", "--from-key", old_key, env=env)
    assert code == EXIT_NOT_SEALED
    assert "a                    aws kms   -> aws kms   rewrapped" in out
    assert "=aws-kms:" not in out  # --check prints the report, never the keyring
    code, out, err = _invoke("webhooks", "wrap-keys", "--json", "--from-key", old_key, env=env)
    assert code == 0, err
    report = json.loads(out)
    assert report["changed"] == 2
    assert {k["action"] for k in report["keys"]} == {"rewrapped"}
    moved = report["keyring"]
    before = _settings(kms, webhook_keys=SecretStr(keys)).webhook_keyring()
    after = _settings(kms, aws_kms_key_id=new_key, webhook_keys=SecretStr(moved)).webhook_keyring()
    assert before is not None
    assert after is not None
    assert before.keys == after.keys  # the same keys, now under the new KMS key
    moved_env = _env(kms, moved, SENTINEL_AWS_KMS_KEY_ID=new_key)
    assert _invoke("webhooks", "keyring", "--check", env=moved_env)[0] == 0
    # And the old key no longer opens them.
    code, _, err = _invoke("webhooks", "keyring", env=_env(kms, moved))
    assert code == 2


def test_cli_from_key_is_for_aws_only(kms: Any) -> None:
    env = {
        "SENTINEL_VAULT_ADDR": "https://vault.example.com",
        "SENTINEL_VAULT_TRANSIT_KEY": "sentinel",
        "SENTINEL_VAULT_TOKEN": "t",
        "SENTINEL_WEBHOOK_KEYS": f"k1={K1}",
    }
    code, _, err = _invoke("webhooks", "wrap-keys", "--from-key", "alias/old", env=env)
    assert code == 2
    assert "--from-key is for AWS KMS" in err
    code, _, err = _invoke(
        "webhooks",
        "keyring",
        env={**env, "SENTINEL_AWS_KMS_KEY_ID": kms.alias, "SENTINEL_AWS_REGION": REGION},
    )
    assert code == 2
    assert "both Vault Transit" in err


def test_cli_errors_never_echo_the_secret_key(kms: Any) -> None:
    keys = f"k1={_wrap(kms, 'k1', os.urandom(32))}"
    for args in (("webhooks", "keyring"), ("webhooks", "wrap-keys")):
        code, out, err = _invoke(*args, env=_env(kms, keys, SENTINEL_AWS_KMS_KEY_ID="alias/gone"))
        assert code == 2
        assert SECRET not in out + err
        assert "key 'k1'" in err
