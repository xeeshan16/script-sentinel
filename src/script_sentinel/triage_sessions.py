"""Keeping people signed in on the triage page past their token.

A sign-in through the identity provider gives the page one token, good for as long as the
provider says (often an hour). With ``SENTINEL_TRIAGE_SESSION_HOURS`` the provider's
refresh token is kept instead of dropped, and the page trades a cookie for a fresh token
before the current one runs out, up to the session's end.

**Where things live.** The refresh token never reaches the browser. It is stored here,
sealed with the keyring (AES-256-GCM, bound to its row and field, see
:mod:`script_sentinel.sealing`), so a copy of the database alone renews nothing. The
browser holds a random 256-bit handle in a cookie that scripts can't read (``HttpOnly``),
that is only sent to the session endpoints (``Path``), only over HTTPS (``Secure``) and
never on a request another site starts (``SameSite=Strict``). Only the handle's SHA-256
is stored. The bearer the page uses is as before: a token from the provider, checked by
the API like any other.

**What a renewal checks.** The session has not reached its end (``expires_at``) and some
page renewed it within the idle time. The provider still honours the refresh token (a
revoked grant or a disabled account ends the session), the token it gives back is accepted
the way the API accepts tokens and still gives a role, it names the same person (``sub``),
and a renewed ID token that carries a nonce repeats the sign-in's (OIDC Core 12.2). A
provider that rotates refresh tokens sends a new one each time; the new one is kept.

**Several tabs.** Each tab renews on its own, and some providers treat a refresh token
used twice as stolen and revoke the whole grant. So renewals of a session are serialised
(a row lock on PostgreSQL, a lock in the process too) and the last token handed out is
kept, sealed: a tab that renews while that token still has time left gets it instead of a
second refresh.

**What it doesn't protect against.** Script running in the page (which the content
security policy is there to prevent) can't read the cookie, but can ask for a token while
the page is open, as it could read the token the page holds anyway. Ending a session
(signing out) deletes it here and asks the provider to revoke the refresh token when the
provider names a revocation endpoint (RFC 7009); a bearer already handed out stays valid
until it expires, as with any token.

Sessions live in ``triage_sessions``; ended and expired rows are deleted as new sessions
start, so the table holds only live ones. A keyring key that is dropped ends the sessions
it sealed: their people sign in again.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import secrets
import uuid
import weakref
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from script_sentinel.auth import AuthError
from script_sentinel.db.models import TriageSession
from script_sentinel.metrics import TRIAGE_SESSIONS
from script_sentinel.oidc_login import LoginClient, LoginError, SignedIn
from script_sentinel.sealing import Keyring, UnsealError

SESSION_COOKIE = "sentinel_triage_session"
HANDLE_BYTES = 32
# secrets.token_urlsafe(32): 43 characters of the URL-safe alphabet, no padding.
HANDLE = re.compile(r"^[A-Za-z0-9_-]{43}$")
# The page renews this long before its token expires (or the session goes idle).
RENEW_MARGIN = timedelta(seconds=60)
# A kept token with more than this left is handed to another tab instead of refreshing.
REUSE_MARGIN = timedelta(seconds=90)
# The soonest the page is told to come back, so a short-lived token can't make it spin.
MIN_RENEW_WAIT = timedelta(seconds=10)


@dataclass(frozen=True, slots=True)
class SessionConfig:
    max_age: timedelta
    idle: timedelta


@dataclass(frozen=True, slots=True)
class Kept:
    """What the page gets from a sign-in or a renewal: the bearer, when the session ends,
    and when to renew (before the token expires or the session goes idle)."""

    signed_in: SignedIn
    expires_at: datetime
    renew_at: datetime


class SessionEndedError(Exception):
    """A session that can't be renewed. It is deleted; the person signs in again.
    ``outcome`` is the metric label, and ``counted`` whether it counts against the client
    address as a failed attempt (an unknown handle does, as a bad API key does)."""

    def __init__(self, outcome: str, message: str, *, counted: bool = False) -> None:
        super().__init__(message)
        self.outcome = outcome
        self.counted = counted

    @property
    def status(self) -> int:
        return 403 if self.outcome == "no_role" else 401


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _context(row_id: uuid.UUID, field: str) -> str:
    # What the sealed value is bound to: a value copied into another row or field fails.
    return f"triage-session/{row_id}/{field}"


def _utcnow() -> datetime:
    return datetime.now(UTC)


class SessionStore:
    """Starting, renewing and ending triage sessions."""

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        keyring: Keyring,
        login: LoginClient,
        config: SessionConfig,
        clock: Callable[[], datetime] = _utcnow,
    ) -> None:
        self._sessionmaker = sessionmaker
        self._keyring = keyring
        self._login = login
        self.config = config
        self._clock = clock
        self._locks: weakref.WeakValueDictionary[str, asyncio.Lock] = weakref.WeakValueDictionary()

    def _kept(
        self, signed_in: SignedIn, now: datetime, last_used: datetime, ends: datetime
    ) -> Kept:
        token_expires = datetime.fromtimestamp(signed_in.identity.expires_at, UTC)
        due = min(token_expires, last_used + self.config.idle) - RENEW_MARGIN
        return Kept(signed_in, ends, max(due, now + MIN_RENEW_WAIT))

    async def start(self, signed_in: SignedIn) -> tuple[str, Kept] | None:
        """Keep a fresh sign-in: the handle for the browser's cookie, and what to tell the
        page. None when the provider gave no refresh token (then there is nothing to keep,
        and the sign-in lasts as long as its token)."""
        refresh_token = signed_in.refresh_token
        if refresh_token is None:
            TRIAGE_SESSIONS.labels("no_refresh_token").inc()
            return None
        handle = secrets.token_urlsafe(HANDLE_BYTES)
        now = self._clock()
        row_id = uuid.uuid4()
        ends = now + self.config.max_age
        identity = signed_in.identity
        async with self._sessionmaker() as db, db.begin():
            await db.execute(
                delete(TriageSession).where(
                    or_(
                        TriageSession.expires_at <= now,
                        TriageSession.last_used_at <= now - self.config.idle,
                    )
                )
            )
            db.add(
                TriageSession(
                    id=row_id,
                    handle_sha256=digest(handle),
                    actor=identity.actor,
                    subject_sha256=digest(identity.subject),
                    refresh_token=self._keyring.seal(refresh_token, _context(row_id, "refresh")),
                    token=self._keyring.seal(signed_in.token, _context(row_id, "token")),
                    token_expires_at=datetime.fromtimestamp(identity.expires_at, UTC),
                    nonce_sha256=digest(signed_in.nonce) if signed_in.nonce else None,
                    created_at=now,
                    last_used_at=now,
                    expires_at=ends,
                )
            )
        TRIAGE_SESSIONS.labels("started").inc()
        return handle, self._kept(signed_in, now, now, ends)

    async def renew(self, handle: str) -> Kept:
        """A current token for the session ``handle`` names. Raises :class:`SessionEndedError`
        (the session is gone; sign in again), or
        :class:`~script_sentinel.oidc.ProviderUnavailableError` (try again later; the
        session is kept)."""
        if not HANDLE.fullmatch(handle):
            TRIAGE_SESSIONS.labels("unknown").inc()
            raise SessionEndedError("unknown", "this browser's session is not known", counted=True)
        key = digest(handle)
        lock = self._locks.get(key)
        if lock is None:
            lock = self._locks[key] = asyncio.Lock()
        async with lock:
            try:
                kept, outcome = await self._renew(key)
            except SessionEndedError as exc:
                TRIAGE_SESSIONS.labels(exc.outcome).inc()
                raise
        TRIAGE_SESSIONS.labels(outcome).inc()
        return kept

    async def _renew(self, key: str) -> tuple[Kept, str]:
        now = self._clock()
        async with self._sessionmaker() as db, db.begin():
            row = (
                await db.execute(
                    select(TriageSession)
                    .where(TriageSession.handle_sha256 == key)
                    .with_for_update()
                )
            ).scalar_one_or_none()
            if row is None:
                raise SessionEndedError(
                    "unknown",
                    "this browser's session is not known (it ended, or was started elsewhere)",
                    counted=True,
                )
            if row.expires_at <= now:
                ended = SessionEndedError("expired", "the session reached its end; sign in again")
            elif row.last_used_at + self.config.idle <= now:
                ended = SessionEndedError(
                    "idle", "the session went unused for too long; sign in again"
                )
            else:
                try:
                    kept, outcome = await self._renewed(row, now)
                except SessionEndedError as exc:
                    ended = exc
                else:
                    row.last_used_at = now
                    return kept, outcome
            # Deleted in this transaction, before the error reaches the page.
            await db.delete(row)
        raise ended

    async def _renewed(self, row: TriageSession, now: datetime) -> tuple[Kept, str]:
        """The token to hand out, updating ``row``; raises SessionEndedError."""
        if row.token_expires_at - now > REUSE_MARGIN:
            reused = await self._reusable(row)
            if reused is not None:
                return self._kept(reused, now, now, row.expires_at), "reused"
        try:
            refresh_token = self._keyring.open(row.refresh_token, _context(row.id, "refresh"))
        except UnsealError:
            raise SessionEndedError(
                "unreadable",
                "the session was sealed with a key that is no longer in the keyring; sign in again",
            ) from None
        try:
            fresh = await self._login.refresh(refresh_token)
        except LoginError as exc:
            raise SessionEndedError(exc.outcome, f"{exc}; sign in again") from None
        if digest(fresh.identity.subject) != row.subject_sha256:
            raise SessionEndedError(
                "changed", "the identity provider renewed the session for someone else"
            )
        if (
            row.nonce_sha256 is not None
            and fresh.nonce is not None
            and digest(fresh.nonce) != row.nonce_sha256
        ):
            raise SessionEndedError("nonce", "the renewed ID token is for another sign-in (nonce)")
        row.actor = fresh.identity.actor
        row.refresh_token = self._keyring.seal(
            fresh.refresh_token or refresh_token, _context(row.id, "refresh")
        )
        row.token = self._keyring.seal(fresh.token, _context(row.id, "token"))
        row.token_expires_at = datetime.fromtimestamp(fresh.identity.expires_at, UTC)
        return self._kept(fresh, now, now, row.expires_at), "renewed"

    async def _reusable(self, row: TriageSession) -> SignedIn | None:
        """The token last handed out, if it is still accepted as is (checked again: the
        role map or the provider's keys may have changed since)."""
        try:
            token = self._keyring.open(row.token, _context(row.id, "token"))
            identity = await self._login.verifier.verify(token)
        except (UnsealError, AuthError):
            return None
        if not identity.grants or digest(identity.subject) != row.subject_sha256:
            return None
        return SignedIn(token, identity)

    async def end(self, handle: str) -> bool:
        """Sign out: delete the session, then ask the provider to revoke its refresh token.
        False if there was no such session."""
        if not HANDLE.fullmatch(handle):
            return False
        refresh_token: str | None = None
        async with self._sessionmaker() as db, db.begin():
            row = (
                await db.execute(
                    select(TriageSession).where(TriageSession.handle_sha256 == digest(handle))
                )
            ).scalar_one_or_none()
            if row is None:
                return False
            try:
                refresh_token = self._keyring.open(row.refresh_token, _context(row.id, "refresh"))
            except UnsealError:
                refresh_token = None
            await db.delete(row)
        TRIAGE_SESSIONS.labels("signed_out").inc()
        if refresh_token is not None:
            await self._login.revoke(refresh_token)
        return True


__all__ = [
    "HANDLE",
    "SESSION_COOKIE",
    "Kept",
    "SessionConfig",
    "SessionEndedError",
    "SessionStore",
]
