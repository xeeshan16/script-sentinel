"""Keeping the webhook keyring wrapped by AWS KMS, for deployments on AWS without Vault.

The same envelope as Vault Transit (:mod:`script_sentinel.kms`): a keyring entry is
``ID=aws-kms:<base64>``, the 32-byte data key encrypted under a KMS key that never leaves
KMS. The API, the worker and the CLI unwrap each entry once, at startup, and keep the plain
key in memory only.

Two things differ from Transit, both on purpose:

* **Every entry is bound to its id.** Each wrap carries the encryption context
  ``{"service": "script-sentinel", "keyring_entry": <id>}``, so KMS opens a wrapped value
  only under the id it was made for. Swapping two entries' values, or pasting one under
  another id, fails at startup instead of quietly sealing with the wrong key. The context
  also shows in CloudTrail, which then says which entry each ``Decrypt`` was for.
* **Every unwrap is pinned to the configured key.** ``Decrypt`` names
  ``SENTINEL_AWS_KMS_KEY_ID``, so an entry wrapped under any other key, even one this
  process's role could use, is refused. Moving to a new key is an explicit step:
  ``sentinel webhooks wrap-keys --from-key <old key>`` re-encrypts the old key's entries
  (``ReEncrypt``, which never returns the plaintext).

KMS's own key rotation needs nothing from here: a rotated key keeps its id and still
decrypts what its older material wrapped.

Credentials are botocore's usual chain (the ``AWS_*`` environment variables, a shared
profile, web identity for EKS service accounts, the ECS / EKS Pod Identity container
endpoint, the EC2 instance role), so this module reads no secret of its own. botocore is
the optional ``aws`` extra: ``pip install 'script-sentinel[aws]'`` (the image has it).
"""

from __future__ import annotations

import base64
import binascii
import os
import re
from dataclasses import dataclass
from typing import Any

from script_sentinel.kms import KmsError, ServiceStatus, check_address
from script_sentinel.sealing import KEY_BYTES, KeyringError

PREFIX = "aws-kms:"
SERVICE = "aws-kms"
_WRAPPED = re.compile(r"aws-kms:[A-Za-z0-9+/]+={0,2}")
# A key id, a key ARN, an alias name or an alias ARN (KMS's own limits, loosely).
_KEY_ID = re.compile(r"[A-Za-z0-9:/_+=,.@-]{1,2048}")
_ARN_REGION = re.compile(r"arn:aws[a-z-]*:kms:([a-z0-9-]+):")
_REGION = re.compile(r"[a-z]{2}(-[a-z0-9]+)+-[0-9]+")
# KMS's ciphertext blobs are at most 6 KiB.
_MAX_BLOB = 6144
_MAX_ERROR = 200
# Codes that mean "this isn't the key (or the context) the value was wrapped for".
_WRONG_KEY = frozenset({"IncorrectKeyException", "InvalidCiphertextException"})


def is_aws_ciphertext(text: str) -> bool:
    return _WRAPPED.fullmatch(text.strip()) is not None


def encryption_context(kid: str) -> dict[str, str]:
    """What every wrap of keyring entry ``kid`` is bound to."""
    return {"service": "script-sentinel", "keyring_entry": kid}


def region_of(key_id: str) -> str | None:
    """The region an ARN names, or None for a bare key id or alias."""
    match = _ARN_REGION.match(key_id)
    return match.group(1) if match else None


@dataclass(frozen=True, slots=True)
class AwsKmsConfig:
    """Which KMS key wraps the keyring, where, and how long a request may take."""

    key_id: str
    region: str | None = None
    endpoint: str | None = None
    timeout: float = 5.0

    def __post_init__(self) -> None:
        key_id = self.key_id.strip()
        if not _KEY_ID.fullmatch(key_id):
            raise KeyringError(f"SENTINEL_AWS_KMS_KEY_ID {self.key_id!r} is not a KMS key id")
        object.__setattr__(self, "key_id", key_id)
        from_arn = region_of(key_id)
        region = (self.region or "").strip() or from_arn
        if region is not None and not _REGION.fullmatch(region):
            raise KeyringError(f"SENTINEL_AWS_REGION {self.region!r} is not an AWS region")
        if from_arn is not None and region != from_arn:
            raise KeyringError(
                f"SENTINEL_AWS_KMS_KEY_ID is a key in {from_arn}, but SENTINEL_AWS_REGION "
                f"says {region}"
            )
        object.__setattr__(self, "region", region)
        if self.endpoint:
            endpoint = check_address(self.endpoint, setting="SENTINEL_AWS_KMS_ENDPOINT")
            object.__setattr__(self, "endpoint", endpoint)
        else:
            object.__setattr__(self, "endpoint", None)

    @property
    def label(self) -> str:
        """How messages name the key: ``alias/sentinel in eu-west-1``."""
        where = f" in {self.region}" if self.region else ""
        at = f" at {self.endpoint}" if self.endpoint else ""
        return f"{self.key_id}{where}{at}"


class AwsKms:
    """Wraps and unwraps 32-byte data keys with one KMS key."""

    service = SERVICE
    name = "AWS KMS"

    def __init__(self, config: AwsKmsConfig, client: Any = None):
        self.config = config
        #: Keys besides the configured one whose entries may be opened, to re-encrypt them
        #: (``wrap-keys --from-key``); never set for the API or the worker.
        self.previous_keys: tuple[str, ...] = ()
        # The key each entry opened under (as KMS names it, an ARN), and which opened
        # under the configured key.
        self._opened_under: dict[str, str] = {}
        self._current: set[str] = set()
        self._client = client if client is not None else _make_client(config)

    def close(self) -> None:
        close = getattr(self._client, "close", None)
        if callable(close):
            close()

    def __enter__(self) -> AwsKms:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @property
    def label(self) -> str:
        return self.config.label

    def owns(self, value: str) -> bool:
        return is_aws_ciphertext(value)

    def accept_previous(self, key_ids: tuple[str, ...]) -> None:
        for key_id in key_ids:
            if not _KEY_ID.fullmatch(key_id.strip()):
                raise KeyringError(f"--from-key {key_id!r} is not a KMS key id")
        self.previous_keys = tuple(key_id.strip() for key_id in key_ids)

    def _call(self, operation: str, what: str, **params: Any) -> dict[str, Any]:
        from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

        try:
            response: dict[str, Any] = getattr(self._client, operation)(**params)
        except ClientError as exc:
            error = exc.response.get("Error", {})
            code = str(error.get("Code") or "error")
            message = " ".join(str(error.get("Message") or "").split())[:_MAX_ERROR]
            detail = f": {message}" if message else ""
            raise _RefusedError(code, f"KMS refused to {what}: {code}{detail}") from None
        except NoCredentialsError:
            raise KmsError(
                f"cannot {what}: no AWS credentials found (environment, profile, web "
                "identity, container or instance role)"
            ) from None
        except BotoCoreError as exc:
            raise KmsError(f"cannot {what}: {type(exc).__name__}: {exc}") from None
        return response

    def _blob(self, kid: str, wrapped: str) -> bytes:
        if not is_aws_ciphertext(wrapped):
            raise KmsError(f"key {kid!r} is not AWS KMS ciphertext ({PREFIX}…)")
        try:
            blob = base64.b64decode(wrapped.strip()[len(PREFIX) :], validate=True)
        except (binascii.Error, ValueError):
            raise KmsError(f"key {kid!r}: the KMS ciphertext is not base64") from None
        if not blob or len(blob) > _MAX_BLOB:
            raise KmsError(f"key {kid!r}: {len(blob)} bytes is not a KMS ciphertext")
        return blob

    def unwrap(self, kid: str, wrapped: str) -> bytes:
        """The data key behind keyring entry ``kid``: KMS opens it only under the configured
        key (or a previous key given to ``accept_previous``) and only for this id."""
        blob = self._blob(kid, wrapped)
        first: _RefusedError | None = None
        for key_id in (self.config.key_id, *self.previous_keys):
            try:
                response = self._call(
                    "decrypt",
                    f"decrypt with {key_id}",
                    CiphertextBlob=blob,
                    KeyId=key_id,
                    EncryptionContext=encryption_context(kid),
                )
            except _RefusedError as exc:
                first = first or exc
                continue
            except KmsError as exc:
                raise KmsError(f"key {kid!r}: {exc}") from None
            key = _plaintext(kid, response)
            self._opened_under[kid] = str(response.get("KeyId") or key_id)
            if key_id == self.config.key_id:
                self._current.add(kid)
            return key
        assert first is not None
        hint = ""
        if first.code in _WRONG_KEY or first.code == "AccessDeniedException":
            hint = (
                " (wrapped for another entry id, under another KMS key, or corrupt; to move "
                "entries from an old key run `sentinel webhooks wrap-keys --from-key <old key>`)"
            )
        raise KmsError(f"key {kid!r}: {first}{hint}") from None

    def wrap_entry(self, kid: str, key: bytes) -> str:
        """``key`` encrypted under the configured key, bound to ``kid``."""
        if len(key) != KEY_BYTES:
            raise KmsError(f"a keyring key is {KEY_BYTES} bytes, not {len(key)}")
        response = self._checked(
            kid,
            "encrypt",
            f"encrypt with {self.config.key_id}",
            KeyId=self.config.key_id,
            Plaintext=key,
            EncryptionContext=encryption_context(kid),
        )
        return _ciphertext(response)

    def new_entry(self, kid: str) -> str:
        """A new 256-bit data key for ``kid``, generated by KMS and returned only wrapped:
        the plain key is never in this process."""
        response = self._checked(
            kid,
            "generate_data_key_without_plaintext",
            f"generate a data key with {self.config.key_id}",
            KeyId=self.config.key_id,
            NumberOfBytes=KEY_BYTES,
            EncryptionContext=encryption_context(kid),
        )
        return _ciphertext(response)

    def rewrap_entry(self, kid: str, wrapped: str) -> str:
        """``wrapped`` (opened earlier under a previous key) re-encrypted under the
        configured key; KMS does it without returning the plaintext."""
        source = self._opened_under.get(kid)
        if source is None:
            raise KmsError(f"key {kid!r} must be unwrapped before it is re-encrypted")
        context = encryption_context(kid)
        response = self._checked(
            kid,
            "re_encrypt",
            f"re-encrypt from {source} to {self.config.key_id}",
            CiphertextBlob=self._blob(kid, wrapped),
            SourceKeyId=source,
            SourceEncryptionContext=context,
            DestinationKeyId=self.config.key_id,
            DestinationEncryptionContext=context,
        )
        return _ciphertext(response)

    def _checked(self, kid: str, operation: str, what: str, **params: Any) -> dict[str, Any]:
        try:
            return self._call(operation, what, **params)
        except _RefusedError as exc:
            raise KmsError(f"key {kid!r}: {exc}") from None

    def stored_as(self, wrapped: str) -> str:
        return "aws kms"

    def status(self) -> ServiceStatus:
        """Which entries are current: those that opened under the configured key. (KMS's
        own rotation keeps the key id, so it never makes an entry stale.)"""
        current = frozenset(self._current)
        return ServiceStatus(
            service=SERVICE,
            key=self.label,
            summary=f"aws kms key {self.label}",
            latest_version=None,
            current=lambda kid, _wrapped: kid in current,
        )


class _RefusedError(KmsError):
    """KMS answered with an error (as opposed to not being reachable)."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _make_client(config: AwsKmsConfig) -> Any:
    try:
        import botocore.session
        from botocore.config import Config
        from botocore.exceptions import BotoCoreError
    except ImportError:  # pragma: no cover - the extra is in every test environment
        raise KeyringError(
            "AWS KMS needs botocore: install script-sentinel[aws] (the image has it)"
        ) from None
    session = botocore.session.get_session()
    # botocore reads AWS_DEFAULT_REGION and the profile; the SDKs' AWS_REGION comes first.
    region = (
        config.region
        or os.environ.get("AWS_REGION", "").strip()
        or session.get_config_variable("region")
    )
    if not region:
        raise KeyringError(
            "SENTINEL_AWS_KMS_KEY_ID needs a region: SENTINEL_AWS_REGION, AWS_REGION, a "
            "profile's region, or a key ARN"
        )
    try:
        return session.create_client(
            "kms",
            region_name=region,
            endpoint_url=config.endpoint,
            config=Config(
                connect_timeout=config.timeout,
                read_timeout=config.timeout,
                retries={"mode": "standard", "max_attempts": 3},
                user_agent_extra="script-sentinel",
            ),
        )
    except BotoCoreError as exc:
        raise KeyringError(f"cannot set up the AWS KMS client: {exc}") from None


def _plaintext(kid: str, response: dict[str, Any]) -> bytes:
    key = response.get("Plaintext")
    if not isinstance(key, bytes):
        raise KmsError(f"key {kid!r}: KMS's answer to decrypt has no plaintext")
    if len(key) != KEY_BYTES:
        raise KmsError(
            f"key {kid!r} unwraps to {len(key)} bytes, not {KEY_BYTES}: it wraps something "
            "other than a keyring key"
        )
    return key


def _ciphertext(response: dict[str, Any]) -> str:
    blob = response.get("CiphertextBlob")
    if not isinstance(blob, bytes) or not blob:
        raise KmsError("KMS's answer has no ciphertext")
    return PREFIX + base64.b64encode(blob).decode()
