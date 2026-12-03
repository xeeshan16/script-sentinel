"""API keys: issuing, listing, revoking and checking them.

A token looks like ``sst_<prefix>_<secret>``. The prefix (12 hex characters) is public and
finds the row; the secret is 256 random bits. Only the SHA-256 of the whole token is
stored: the token is random, so a slow password hash would add nothing but latency, and
the comparison is constant-time. The token is shown once, when the key is created.

Each key has a role (:class:`~script_sentinel.db.models.ApiKeyRole`); a role includes the
ones below it. The key's name is the actor the audit trail records for changes made with
it, so a client can't write someone else's name into the trail.

Keys are managed with the CLI (``sentinel keys``), which talks to the database directly:
whoever can do that already controls the service, so no key can mint other keys.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from collections.abc import Callable
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from script_sentinel.db.models import ApiKey, ApiKeyRole, utcnow
from script_sentinel.sites import ConflictError, NotFoundError, ValidationError

TOKEN_PREFIX = "sst_"
_TOKEN = re.compile(r"^sst_([0-9a-f]{12})_([A-Za-z0-9_-]{43})$")
_NAME = re.compile(r"^[a-z0-9][a-z0-9._@-]{0,63}$")

# Writing last_used_at on every request would turn every read into a write; once a minute
# is enough to tell a key that is in use from one that isn't.
LAST_USED_RESOLUTION = timedelta(minutes=1)

_RANK = {ApiKeyRole.READER: 0, ApiKeyRole.OPERATOR: 1, ApiKeyRole.ADMIN: 2}


class AuthError(Exception):
    """A request's credentials were missing or not accepted. ``reason`` is a metric label."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def allows(role: ApiKeyRole, needed: ApiKeyRole) -> bool:
    """Whether a key with ``role`` may do what needs ``needed``."""
    return _RANK[role] >= _RANK[needed]


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_token() -> tuple[str, str]:
    """A fresh ``(prefix, token)``."""
    prefix = secrets.token_hex(6)
    return prefix, f"{TOKEN_PREFIX}{prefix}_{secrets.token_urlsafe(32)}"


def validate_name(name: str) -> str:
    if not _NAME.fullmatch(name):
        raise ValidationError(
            f"invalid key name {name!r}: use 1-64 lowercase letters, digits, '.', '_', '@' "
            "or '-', starting with a letter or digit"
        )
    return name


def is_active(key: ApiKey, now: datetime) -> bool:
    return key.revoked_at is None and (key.expires_at is None or key.expires_at > now)


async def create_key(
    session: AsyncSession,
    name: str,
    role: ApiKeyRole,
    *,
    expires_in: timedelta | None = None,
    clock: Callable[[], datetime] = utcnow,
) -> tuple[ApiKey, str]:
    """Issue a key. Returns the row and the token, which is not stored anywhere."""
    validate_name(name)
    if expires_in is not None and expires_in <= timedelta(0):
        raise ValidationError("a key's lifetime must be positive")
    if await session.scalar(select(ApiKey.id).where(ApiKey.name == name)) is not None:
        raise ConflictError(f"an API key named {name!r} already exists")
    prefix, token = new_token()
    now = clock()
    key = ApiKey(
        name=name,
        role=role,
        prefix=prefix,
        token_sha256=hash_token(token),
        created_at=now,
        expires_at=now + expires_in if expires_in is not None else None,
    )
    session.add(key)
    await session.flush()
    return key, token


async def list_keys(session: AsyncSession) -> list[ApiKey]:
    return list(await session.scalars(select(ApiKey).order_by(ApiKey.name)))


async def get_key(session: AsyncSession, name: str) -> ApiKey:
    key = await session.scalar(select(ApiKey).where(ApiKey.name == name))
    if key is None:
        raise NotFoundError(f"no API key named {name!r}")
    return key


async def revoke_key(
    session: AsyncSession, name: str, *, clock: Callable[[], datetime] = utcnow
) -> ApiKey:
    """Revoke a key for good. Revoking a revoked key keeps the first revocation time."""
    key = await get_key(session, name)
    if key.revoked_at is None:
        key.revoked_at = clock()
        await session.flush()
    return key


async def authenticate(
    session: AsyncSession, token: str, *, clock: Callable[[], datetime] = utcnow
) -> ApiKey:
    """The active key ``token`` belongs to; raises :class:`AuthError` otherwise.

    Notes when the key was used (at most once per :data:`LAST_USED_RESOLUTION`) in the
    caller's transaction.
    """
    match = _TOKEN.fullmatch(token)
    if match is None:
        raise AuthError("malformed", "the API key is malformed")
    key = await session.scalar(select(ApiKey).where(ApiKey.prefix == match.group(1)))
    # Compare even when no row matched, so an unknown prefix costs the same as a bad secret.
    expected = key.token_sha256 if key is not None else "0" * 64
    if not hmac.compare_digest(expected, hash_token(token)) or key is None:
        raise AuthError("unknown", "the API key is not valid")
    now = clock()
    if key.revoked_at is not None:
        raise AuthError("revoked", "the API key was revoked")
    if key.expires_at is not None and key.expires_at <= now:
        raise AuthError("expired", "the API key has expired")
    if key.last_used_at is None or now - key.last_used_at >= LAST_USED_RESOLUTION:
        key.last_used_at = now
        await session.flush()
    return key
