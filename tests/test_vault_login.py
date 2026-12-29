"""Logging in to Vault for the keyring: AppRole and Kubernetes auth, and revoking the token.

Most tests run the example engine (``examples/vault_transit.py``) on loopback, which hands
out tokens through both logins. With ``SENTINEL_TEST_VAULT_ADDR`` and
``SENTINEL_TEST_VAULT_TOKEN`` set (CI runs a Vault dev server), the last tests log in with
a real AppRole.
"""

from __future__ import annotations

import base64
import json
import os
import uuid
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncEngine

from script_sentinel.config import Settings
from script_sentinel.db import make_engine
from script_sentinel.kms import KmsError, TransitConfig, VaultLogin, VaultTransit
from script_sentinel.sealing import KeyringError
from tests.test_examples import _load
from tests.test_kms import K1, _invoke

toy = _load("vault_transit")

ROLE_ID = "sentinel-api"
SECRET_ID = "s3cret-id-0123"
K8S_ROLE = "sentinel"
JWT = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6c2VudGluZWwifQ.c2ln"


@pytest.fixture
def transit() -> Iterator[Any]:
    with toy.start(
        token="root-only", approles={ROLE_ID: SECRET_ID}, kubernetes={K8S_ROLE: JWT}
    ) as engine:
        yield engine


def _approle(engine: Any, **overrides: Any) -> TransitConfig:
    fields: dict[str, Any] = {
        "addr": engine.url,
        "key": "sentinel",
        "login": VaultLogin("approle", ROLE_ID, SECRET_ID),
    }
    fields.update(overrides)
    return TransitConfig(**fields)


def _settings(engine: Any, **overrides: Any) -> Settings:
    fields: dict[str, Any] = {
        "vault_addr": engine.url,
        "vault_transit_key": "sentinel",
        "vault_auth_method": "approle",
        "vault_role_id": ROLE_ID,
        "vault_secret_id": SecretStr(SECRET_ID),
    }
    fields.update(overrides)
    return Settings(**fields)


# --- the login ------------------------------------------------------------------------------


def test_a_login_names_its_mount_and_hides_its_secret() -> None:
    approle = VaultLogin("approle", " sentinel-api ", "s3cret\n")
    assert approle.mount == "approle"
    assert approle.path == "auth/approle/login"
    assert approle.label == "AppRole login at auth/approle"
    assert approle.body() == {"role_id": "sentinel-api", "secret_id": "s3cret"}
    assert "s3cret" not in repr(approle)
    k8s = VaultLogin("kubernetes", "sentinel", JWT, mount="/clusters/prod/")
    assert k8s.path == "auth/clusters/prod/login"
    assert k8s.label == "Kubernetes login at auth/clusters/prod"
    assert k8s.body() == {"role": "sentinel", "jwt": JWT}


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (("ldap", "r", "s"), "not a Vault login method"),
        (("approle", "r", "s", "../sys"), "SENTINEL_VAULT_AUTH_MOUNT '../sys' is not a mount"),
        (("approle", " ", "s"), "AppRole role ID is empty"),
        (("kubernetes", "", "s"), "Kubernetes role is empty"),
        (("approle", "r", ""), "secret ID for the Vault AppRole login is empty"),
        (("kubernetes", "r", "\n"), "service account token for the Vault Kubernetes login"),
    ],
)
def test_logins_that_cant_work(args: tuple[Any, ...], message: str) -> None:
    with pytest.raises(KeyringError, match=message):
        VaultLogin(*args)


def test_a_config_has_a_token_or_a_login() -> None:
    login = VaultLogin("approle", "r", "s")
    base: dict[str, Any] = {"addr": "https://vault.example.com", "key": "sentinel"}
    assert TransitConfig(**base, login=login).token is None
    with pytest.raises(KeyringError, match="don't go together"):
        TransitConfig(**base, token="t", login=login)
    with pytest.raises(KeyringError, match="token is empty"):
        TransitConfig(**base)


def test_approle_logs_in_once_and_revokes_the_token_on_close(transit: Any) -> None:
    key = os.urandom(32)
    client = VaultTransit(_approle(transit))
    assert transit.logins == []  # nothing happens until a request needs the token
    with client:
        wrapped = client.wrap(key)
        assert client.unwrap("k1", wrapped) == key
        assert client.latest_version() == 1
        assert transit.logins == [("approle", ROLE_ID)]
        (token,) = transit.issued
    assert client.revoked is True
    assert transit.revoked == [token]
    assert transit.issued == set()
    # The revoked token no longer opens anything.
    with pytest.raises(toy.RefusedError, match="permission denied"):
        transit.handle("GET", "/v1/transit/keys/sentinel", token, {})


def test_kubernetes_logs_in_with_the_service_account_token(transit: Any) -> None:
    config = _approle(transit, login=VaultLogin("kubernetes", K8S_ROLE, JWT))
    with VaultTransit(config) as client:
        assert len(client.unwrap("k1", client.new_data_key())) == 32
    assert transit.logins == [("kubernetes", K8S_ROLE)]
    assert client.revoked is True
    assert len(transit.revoked) == 1


def test_a_given_token_is_not_revoked(transit: Any) -> None:
    config = TransitConfig(addr=transit.url, key="sentinel", token="root-only")
    with VaultTransit(config) as client:
        client.latest_version()
    assert client.revoked is None
    assert transit.revoked == []
    assert transit.logins == []


def test_a_client_that_never_logged_in_has_nothing_to_revoke(transit: Any) -> None:
    with VaultTransit(_approle(transit)) as client:
        pass
    assert client.revoked is None
    assert transit.logins == []


@pytest.mark.parametrize(
    ("login", "message"),
    [
        (
            VaultLogin("approle", ROLE_ID, "wrong-secret"),
            "Vault refused the AppRole login at auth/approle: HTTP 400: invalid role or secret ID",
        ),
        (
            VaultLogin("kubernetes", K8S_ROLE, "forged.jwt.value"),
            "Vault refused the Kubernetes login at auth/kubernetes: HTTP 403: permission denied",
        ),
        (
            VaultLogin("kubernetes", "other", JWT),
            'Kubernetes login at auth/kubernetes: HTTP 400: invalid role name "other"',
        ),
    ],
)
def test_refused_logins_name_the_method_not_the_secret(
    transit: Any, login: VaultLogin, message: str
) -> None:
    client = VaultTransit(_approle(transit, login=login))
    with client, pytest.raises(KmsError) as caught:
        client.unwrap("k1", "vault:v1:AAAA")
    assert message in str(caught.value)
    assert "key 'k1'" in str(caught.value)
    assert login.secret not in str(caught.value)
    assert transit.issued == set()


def _mock_client(handler: Any, *, mount: str = "") -> VaultTransit:
    config = TransitConfig(
        addr="https://vault.example.com",
        key="sentinel",
        namespace="team-a",
        login=VaultLogin("kubernetes", "sentinel", JWT, mount=mount),
    )
    return VaultTransit(config, httpx.MockTransport(handler))


def test_login_requests_and_the_token_they_return() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path.endswith("/login"):
            return httpx.Response(200, json={"auth": {"client_token": " hvs.issued "}})
        if request.url.path.endswith("/revoke-self"):
            return httpx.Response(204)
        return httpx.Response(200, json={"data": {"latest_version": 3}})

    with _mock_client(handler, mount="k8s-prod") as client:
        assert client.latest_version() == 3
        assert client.latest_version() == 3
    login, first, second, revoke = seen
    assert str(login.url) == "https://vault.example.com/v1/auth/k8s-prod/login"
    assert "x-vault-token" not in login.headers
    assert login.headers["x-vault-namespace"] == "team-a"
    assert json.loads(login.content) == {"role": "sentinel", "jwt": JWT}
    for request in (first, second, revoke):
        assert request.headers["x-vault-token"] == "hvs.issued"
        assert request.headers["x-vault-namespace"] == "team-a"
    assert str(revoke.url) == "https://vault.example.com/v1/auth/token/revoke-self"
    assert client.revoked is True


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(200, text="not json"),
        httpx.Response(200, json={"auth": None}),
        httpx.Response(200, json={"auth": {"client_token": ""}}),
        httpx.Response(200, json={"data": {"client_token": "t"}}),
    ],
)
def test_a_login_answer_without_a_token(answer: httpx.Response) -> None:
    client = _mock_client(lambda _: answer)
    with client, pytest.raises(KmsError, match=r"answer to the Kubernetes login .* has no token"):
        client.latest_version()
    assert client.revoked is None


def test_an_unreachable_login() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    client = _mock_client(handler)
    with client, pytest.raises(KmsError, match=r"cannot reach the Kubernetes login .*ConnectError"):
        client.latest_version()


@pytest.mark.parametrize("failure", ["refused", "unreachable"])
def test_a_failed_revoke_doesnt_stop_the_process(failure: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/login"):
            return httpx.Response(200, json={"auth": {"client_token": "hvs.issued"}})
        if request.url.path.endswith("/revoke-self"):
            if failure == "unreachable":
                raise httpx.ConnectError("gone", request=request)
            return httpx.Response(403, json={"errors": ["permission denied"]})
        return httpx.Response(200, json={"data": {"latest_version": 1}})

    with _mock_client(handler) as client:
        client.latest_version()
    assert client.revoked is False


# --- the settings ---------------------------------------------------------------------------


def test_approle_from_the_settings(transit: Any, tmp_path: Path) -> None:
    secret_file = tmp_path / "secret-id"
    secret_file.write_text(f"{SECRET_ID}\n")
    transit_client = _settings(
        transit,
        vault_auth_method=" AppRole ",
        vault_secret_id=None,
        vault_secret_id_file=str(secret_file),
        vault_auth_mount="",
    ).vault_transit()
    assert transit_client is not None
    assert transit_client.config.login == VaultLogin("approle", ROLE_ID, SECRET_ID)
    assert transit_client.config.token is None
    with transit_client:
        transit_client.latest_version()
    assert transit.logins == [("approle", ROLE_ID)]


def test_kubernetes_from_the_settings(transit: Any, tmp_path: Path) -> None:
    jwt_file = tmp_path / "token"
    jwt_file.write_text(JWT)
    client = Settings(
        vault_addr=transit.url,
        vault_transit_key="sentinel",
        vault_auth_method="kubernetes",
        vault_kubernetes_role=K8S_ROLE,
        vault_kubernetes_token_file=str(jwt_file),
        vault_auth_mount="clusters/prod",
    ).vault_transit()
    assert client is not None
    assert client.config.login == VaultLogin("kubernetes", K8S_ROLE, JWT, "clusters/prod")
    client.close()


def test_explicit_token_method_is_the_default(transit: Any) -> None:
    client = Settings(
        vault_addr=transit.url,
        vault_transit_key="sentinel",
        vault_auth_method="token",
        vault_token=SecretStr("root-only"),
    ).vault_transit()
    assert client is not None
    assert client.config.token == "root-only"
    assert client.config.login is None
    client.close()


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"vault_auth_method": "ldap"}, "'ldap' is not token, approle or kubernetes"),
        (
            {"vault_auth_method": None, "vault_token": SecretStr("t")},
            "SENTINEL_VAULT_ROLE_ID is for logging in: set SENTINEL_VAULT_AUTH_METHOD",
        ),
        ({"vault_token": SecretStr("t")}, "logs in for a token: don't set SENTINEL_VAULT_TOKEN"),
        ({"vault_token_file": "/x"}, "logs in for a token: don't set SENTINEL_VAULT_TOKEN"),
        ({"vault_role_id": " "}, "approle needs SENTINEL_VAULT_ROLE_ID"),
        ({"vault_secret_id": None}, "approle needs a secret ID"),
        ({"vault_secret_id_file": "/x"}, "SECRET_ID or SENTINEL_VAULT_SECRET_ID_FILE, not both"),
        (
            {"vault_secret_id": None, "vault_secret_id_file": "/nonexistent/secret-id"},
            "cannot read the Vault secret ID file /nonexistent/secret-id",
        ),
        ({"vault_kubernetes_role": "r"}, "KUBERNETES_ROLE is for SENTINEL_VAULT_AUTH_METHOD=kub"),
        (
            {"vault_auth_method": "kubernetes", "vault_kubernetes_role": "r"},
            "SENTINEL_VAULT_ROLE_ID is for SENTINEL_VAULT_AUTH_METHOD=approle",
        ),
        (
            {
                "vault_auth_method": "kubernetes",
                "vault_role_id": None,
                "vault_secret_id": None,
            },
            "kubernetes needs SENTINEL_VAULT_KUBERNETES_ROLE",
        ),
        (
            {
                "vault_auth_method": "kubernetes",
                "vault_role_id": None,
                "vault_secret_id": None,
                "vault_kubernetes_role": "r",
                "vault_kubernetes_token_file": "/nonexistent/token",
            },
            "cannot read the Kubernetes service account token /nonexistent/token",
        ),
        (
            {"vault_addr": None},
            "SENTINEL_VAULT_TRANSIT_KEY or a Vault credential is set without SENTINEL_VAULT_ADDR",
        ),
    ],
)
def test_half_configured_logins(transit: Any, fields: dict[str, Any], message: str) -> None:
    with pytest.raises(KeyringError, match=message):
        _settings(transit, **fields).vault_transit()


def test_an_empty_service_account_token(tmp_path: Path) -> None:
    empty = tmp_path / "token"
    empty.write_text("\n")
    settings = Settings(
        vault_addr="https://vault.example.com",
        vault_transit_key="sentinel",
        vault_auth_method="kubernetes",
        vault_kubernetes_role="r",
        vault_kubernetes_token_file=str(empty),
    )
    with pytest.raises(KeyringError, match=f"token {empty} is empty"):
        settings.vault_transit()


def test_a_login_setting_alone_still_needs_the_address() -> None:
    with pytest.raises(KeyringError, match="without SENTINEL_VAULT_ADDR"):
        Settings(vault_role_id="r").vault_transit()


# --- the keyring, the API, the worker and the CLI ------------------------------------------


def test_a_wrapped_keyring_opens_with_a_login_and_the_token_dies(transit: Any) -> None:
    key = os.urandom(32)
    wrapped = transit.encrypt("sentinel", key)
    keyring = _settings(transit, webhook_keys=SecretStr(f"k1={wrapped}")).webhook_keyring()
    assert keyring is not None
    assert dict(keyring.keys)["k1"] == key
    assert transit.logins == [("approle", ROLE_ID)]
    assert len(transit.revoked) == 1
    assert transit.issued == set()


def test_a_plain_keyring_doesnt_log_in(transit: Any) -> None:
    assert _settings(transit, webhook_keys=SecretStr(f"k1={K1}")).webhook_keyring() is not None
    assert transit.logins == []


def test_a_keyring_with_a_refused_login_stops_startup(transit: Any) -> None:
    from script_sentinel.app import create_app

    wrapped = transit.encrypt("sentinel", os.urandom(32))
    settings = _settings(
        transit,
        vault_secret_id=SecretStr("stale"),
        webhook_keys=SecretStr(f"k1={wrapped}"),
        auth_mode="off",
    )
    with pytest.raises(KeyringError, match="Vault refused the AppRole login"):
        create_app(settings)


def test_the_api_takes_the_keyring_serve_opened(transit: Any) -> None:
    from script_sentinel.app import create_app

    wrapped = transit.encrypt("sentinel", os.urandom(32))
    settings = _settings(transit, webhook_keys=SecretStr(f"k1={wrapped}"), auth_mode="off")
    keyring = settings.webhook_keyring()
    assert len(transit.logins) == 1
    app = create_app(settings, webhook_keyring=keyring)
    assert app.state.webhook_keyring is keyring
    assert len(transit.logins) == 1  # not asked again
    assert create_app(settings, webhook_keyring=None).state.webhook_keyring is None
    create_app(settings)  # by default it opens the keyring itself
    assert len(transit.logins) == 2


@pytest.fixture
async def engine(database_url: str) -> AsyncIterator[AsyncEngine]:
    engine = make_engine(database_url)
    try:
        yield engine
    finally:
        await engine.dispose()


async def test_the_worker_takes_the_keyring_it_is_given(transit: Any, engine: AsyncEngine) -> None:
    from script_sentinel.worker import build_worker

    wrapped = transit.encrypt("sentinel", os.urandom(32))
    settings = _settings(transit, webhook_keys=SecretStr(f"k1={wrapped}"))
    keyring = settings.webhook_keyring()
    worker = build_worker(settings, engine, keyring=keyring)
    assert worker.dispatcher.keyring is keyring
    assert len(transit.logins) == 1
    await worker.aclose()
    worker = build_worker(settings, engine)
    assert worker.dispatcher.keyring is not None
    assert len(transit.logins) == 2
    await worker.aclose()


def _login_env(engine: Any, keys: str = "", **extra: str) -> dict[str, str]:
    env = {
        "SENTINEL_VAULT_ADDR": engine.url,
        "SENTINEL_VAULT_TRANSIT_KEY": "sentinel",
        "SENTINEL_VAULT_TOKEN": "",
        "SENTINEL_VAULT_AUTH_METHOD": "approle",
        "SENTINEL_VAULT_ROLE_ID": ROLE_ID,
        "SENTINEL_VAULT_SECRET_ID": SECRET_ID,
        "SENTINEL_WEBHOOK_KEYS": keys,
    }
    env.update(extra)
    return env


def test_cli_keyring_logs_in_once(transit: Any) -> None:
    wrapped = transit.encrypt("sentinel", os.urandom(32))
    code, out, err = _invoke(
        "webhooks", "keyring", "--check", "--json", env=_login_env(transit, f"k1={wrapped}")
    )
    assert code == 0, err
    assert json.loads(out)["latest_version"] == 1
    # Unwrapping the keyring and reading the latest version share one login.
    assert transit.logins == [("approle", ROLE_ID)]
    assert len(transit.revoked) == 1


def test_cli_wrap_keys_and_keygen_with_a_login(transit: Any) -> None:
    code, new, err = _invoke(
        "webhooks", "keygen", "--wrap", "--key-id", "k2", env=_login_env(transit)
    )
    assert code == 0, err
    code, wrapped, err = _invoke(
        "webhooks", "wrap-keys", env=_login_env(transit, f"{new.strip()},k1={K1}")
    )
    assert code == 0, err
    assert "1 of 2 keys changed" in err
    assert len(transit.logins) == 2
    assert len(transit.revoked) == 2
    code, _, err = _invoke(
        "webhooks",
        "keyring",
        env=_login_env(transit, wrapped.strip(), SENTINEL_VAULT_SECRET_ID="stale"),
    )
    assert code == 2
    assert "Vault refused the AppRole login at auth/approle" in err
    assert "stale" not in err


def test_the_example_engine_parses_its_logins(tmp_path: Path) -> None:
    jwt_file = tmp_path / "token"
    jwt_file.write_text(f"{JWT}\n")
    assert toy._pair("a=b=c", "--approle") == ("a", "b=c")
    assert toy._read(str(jwt_file)) == JWT
    with pytest.raises(SystemExit, match="--approle takes NAME=VALUE"):
        toy._pair("no-secret", "--approle")


# --- real Vault (CI) ------------------------------------------------------------------------

VAULT_ADDR = os.environ.get("SENTINEL_TEST_VAULT_ADDR")
VAULT_TOKEN = os.environ.get("SENTINEL_TEST_VAULT_TOKEN")
needs_vault = pytest.mark.skipif(
    not (VAULT_ADDR and VAULT_TOKEN),
    reason="set SENTINEL_TEST_VAULT_ADDR and SENTINEL_TEST_VAULT_TOKEN to run against Vault",
)


@pytest.fixture
def approle_vault() -> Iterator[tuple[str, str, str, str, httpx.Client]]:
    """A Transit mount with a key, a policy allowing only ``decrypt`` on it, and an AppRole
    with that policy: (transit mount, approle mount, role ID, secret ID, admin client)."""
    assert VAULT_ADDR
    assert VAULT_TOKEN
    suffix = uuid.uuid4().hex[:8]
    mount, auth, policy = f"transit-{suffix}", f"approle-{suffix}", f"sentinel-{suffix}"
    with httpx.Client(
        base_url=f"{VAULT_ADDR}/v1/", headers={"x-vault-token": VAULT_TOKEN}, trust_env=False
    ) as admin:
        admin.post(f"sys/mounts/{mount}", json={"type": "transit"}).raise_for_status()
        admin.post(f"{mount}/keys/sentinel", json={}).raise_for_status()
        rules = f'path "{mount}/decrypt/sentinel" {{ capabilities = ["update"] }}'
        admin.put(f"sys/policies/acl/{policy}", json={"policy": rules}).raise_for_status()
        admin.post(f"sys/auth/{auth}", json={"type": "approle"}).raise_for_status()
        admin.post(
            f"auth/{auth}/role/sentinel-api",
            json={"token_policies": [policy], "token_ttl": "10m", "secret_id_num_uses": 0},
        ).raise_for_status()
        role_id = admin.get(f"auth/{auth}/role/sentinel-api/role-id").json()["data"]["role_id"]
        secret = admin.post(f"auth/{auth}/role/sentinel-api/secret-id", json={})
        secret.raise_for_status()
        try:
            yield mount, auth, role_id, secret.json()["data"]["secret_id"], admin
        finally:
            admin.delete(f"sys/auth/{auth}")
            admin.delete(f"sys/policies/acl/{policy}")
            admin.delete(f"sys/mounts/{mount}")


@needs_vault
def test_real_vault_approle_unwraps_and_revokes(
    approle_vault: tuple[str, str, str, str, httpx.Client],
) -> None:
    mount, auth, role_id, secret_id, admin = approle_vault
    assert VAULT_ADDR
    key = os.urandom(32)
    encrypted = admin.post(
        f"{mount}/encrypt/sentinel", json={"plaintext": base64.b64encode(key).decode()}
    )
    wrapped = encrypted.json()["data"]["ciphertext"]
    fields: dict[str, Any] = {
        "vault_addr": VAULT_ADDR,
        "vault_transit_key": "sentinel",
        "vault_transit_mount": mount,
        "vault_auth_method": "approle",
        "vault_auth_mount": auth,
        "vault_role_id": role_id,
        "vault_secret_id": SecretStr(secret_id),
    }
    client = Settings(**fields).vault_transit()
    assert client is not None
    with client:
        assert client.unwrap("k1", wrapped) == key
        token = client._client.headers["x-vault-token"]
        assert admin.post("auth/token/lookup", json={"token": token}).status_code == 200
        # The policy allows decrypt only.
        with pytest.raises(KmsError, match="HTTP 403: permission denied"):
            client.latest_version()
    assert client.revoked is True
    lookup = admin.post("auth/token/lookup", json={"token": token})
    assert lookup.status_code != 200  # revoked: "bad token"
    keyring = Settings(**fields, webhook_keys=SecretStr(f"k1={wrapped}")).webhook_keyring()
    assert keyring is not None
    assert dict(keyring.keys)["k1"] == key
    client = Settings(**{**fields, "vault_secret_id": SecretStr("not-the-secret")}).vault_transit()
    assert client is not None
    with client, pytest.raises(KmsError, match=r"Vault refused the AppRole login .*HTTP 4\d\d"):
        client.unwrap("k1", wrapped)


def test_the_example_engine_can_announce_logins(transit: Any, capsys: Any) -> None:
    transit.announce = True
    with VaultTransit(_approle(transit)) as client:
        client.latest_version()
    lines = capsys.readouterr().err.splitlines()
    assert lines[0].startswith("toy vault: approle login for 'sentinel-api': token hvs.toy-")
    assert lines[1].endswith("revoked by its holder")
