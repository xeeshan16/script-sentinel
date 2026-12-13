from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from script_sentinel import auth, sites
from script_sentinel.db.models import ApiKey, ApiKeyRole
from script_sentinel.sites import ConflictError, NotFoundError, ValidationError

T0 = datetime(2026, 12, 3, 9, 0, tzinfo=UTC)


class Clock:
    def __init__(self, now: datetime = T0) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


async def test_a_created_key_stores_only_a_hash_of_its_token(session: AsyncSession) -> None:
    key, token = await auth.create_key(session, "ci", ApiKeyRole.OPERATOR, clock=Clock())
    await session.commit()

    assert token.startswith(f"sst_{key.prefix}_")
    assert len(key.prefix) == 12
    assert len(token) == len("sst_") + 12 + 1 + 43
    row = await session.scalar(select(ApiKey).where(ApiKey.name == "ci"))
    assert row is not None
    assert row.token_sha256 == auth.hash_token(token)
    assert token not in {row.token_sha256, row.prefix, row.name}
    assert (row.role, row.created_at, row.expires_at) == (ApiKeyRole.OPERATOR, T0, None)
    assert row.last_used_at is None
    assert row.revoked_at is None


async def test_tokens_are_unique(session: AsyncSession) -> None:
    _, one = await auth.create_key(session, "one", ApiKeyRole.READER)
    _, two = await auth.create_key(session, "two", ApiKeyRole.READER)
    assert one != two
    assert one.split("_")[1] != two.split("_")[1]


async def test_names_are_unique_and_validated(session: AsyncSession) -> None:
    await auth.create_key(session, "alice@example.com", ApiKeyRole.ADMIN)
    with pytest.raises(ConflictError, match="already exists"):
        await auth.create_key(session, "alice@example.com", ApiKeyRole.READER)
    for bad in ("", "Alice", "-x", "has space", "x" * 65, "tab\t"):
        with pytest.raises(ValidationError, match="invalid key name"):
            await auth.create_key(session, bad, ApiKeyRole.READER)
    with pytest.raises(ValidationError, match="lifetime must be positive"):
        await auth.create_key(session, "zero", ApiKeyRole.READER, expires_in=timedelta(0))


async def test_list_get_and_revoke(session: AsyncSession) -> None:
    clock = Clock()
    await auth.create_key(session, "zed", ApiKeyRole.READER, clock=clock)
    await auth.create_key(
        session, "amy", ApiKeyRole.ADMIN, expires_in=timedelta(days=30), clock=clock
    )
    keys = await auth.list_keys(session)
    assert [k.name for k in keys] == ["amy", "zed"]
    assert keys[0].expires_at == T0 + timedelta(days=30)

    clock.now = T0 + timedelta(hours=1)
    revoked = await auth.revoke_key(session, "zed", clock=clock)
    assert revoked.revoked_at == T0 + timedelta(hours=1)
    # Revoking again keeps the first time.
    clock.now = T0 + timedelta(hours=2)
    assert (await auth.revoke_key(session, "zed", clock=clock)).revoked_at == T0 + timedelta(
        hours=1
    )
    assert not auth.is_active(revoked, clock.now)
    assert auth.is_active(keys[0], clock.now)
    assert not auth.is_active(keys[0], T0 + timedelta(days=30))
    with pytest.raises(NotFoundError, match="no API key named 'nobody'"):
        await auth.revoke_key(session, "nobody")


async def test_authenticate_accepts_an_active_key_and_notes_its_use(
    session: AsyncSession,
) -> None:
    clock = Clock()
    _, token = await auth.create_key(session, "ci", ApiKeyRole.OPERATOR, clock=clock)
    key = await auth.authenticate(session, token, clock=clock)
    assert (key.name, key.last_used_at) == ("ci", T0)

    # Within a minute the timestamp isn't rewritten; after it, it is.
    clock.now = T0 + timedelta(seconds=59)
    assert (await auth.authenticate(session, token, clock=clock)).last_used_at == T0
    clock.now = T0 + timedelta(minutes=1)
    assert (await auth.authenticate(session, token, clock=clock)).last_used_at == clock.now


@pytest.mark.parametrize(
    "token",
    [
        "",
        "Bearer sst_x",
        "sst_",
        "sst_0123456789ab_short",
        "sst_0123456789AB_" + "a" * 43,  # the prefix is lowercase hex
        "xyz_0123456789ab_" + "a" * 43,
        "sst_0123456789ab_" + "a" * 43 + "\n",
    ],
)
async def test_malformed_tokens_are_refused_before_any_lookup(
    session: AsyncSession, token: str
) -> None:
    with pytest.raises(auth.AuthError) as info:
        await auth.authenticate(session, token)
    assert info.value.reason == "malformed"


async def test_unknown_wrong_revoked_and_expired_tokens_are_refused(
    session: AsyncSession,
) -> None:
    clock = Clock()
    key, token = await auth.create_key(
        session, "ci", ApiKeyRole.READER, expires_in=timedelta(days=1), clock=clock
    )
    secret = token[len(f"sst_{key.prefix}_") :]

    async def reason(candidate: str) -> str:
        with pytest.raises(auth.AuthError) as info:
            await auth.authenticate(session, candidate, clock=clock)
        return info.value.reason

    # A prefix nobody has, and the right prefix with another secret.
    assert await reason(f"sst_{'f' * 12}_{secret}") == "unknown"
    other = ("A" if secret[0] != "A" else "B") + secret[1:]
    assert await reason(f"sst_{key.prefix}_{other}") == "unknown"

    clock.now = T0 + timedelta(days=1)
    assert await reason(token) == "expired"
    clock.now = T0
    await auth.revoke_key(session, "ci", clock=clock)
    assert await reason(token) == "revoked"
    # Nothing was noted as used.
    assert key.last_used_at is None


def test_roles_include_the_ones_below_them() -> None:
    reader, operator, admin = ApiKeyRole.READER, ApiKeyRole.OPERATOR, ApiKeyRole.ADMIN
    assert auth.allows(admin, admin)
    assert auth.allows(admin, operator)
    assert auth.allows(admin, reader)
    assert auth.allows(operator, operator)
    assert auth.allows(operator, reader)
    assert not auth.allows(operator, admin)
    assert auth.allows(reader, reader)
    assert not auth.allows(reader, operator)
    assert not auth.allows(reader, admin)


async def _sites(session: AsyncSession, *names: str) -> None:
    for name in names:
        await sites.create_site(
            session,
            name=name,
            allowed_origins=[f"https://{name}.example.com"],
            scan_interval_hours=24,
        )


async def test_a_key_can_be_limited_to_sites(session: AsyncSession) -> None:
    await _sites(session, "shop", "blog", "docs")
    everywhere, _ = await auth.create_key(session, "ops", ApiKeyRole.ADMIN)
    team, _ = await auth.create_key(
        session, "shop-team", ApiKeyRole.OPERATOR, sites=["shop", "docs", "shop"]
    )
    await session.commit()

    assert (everywhere.site_scoped, team.site_scoped) == (False, True)
    assert await auth.key_sites(session, everywhere) is None
    assert await auth.key_sites(session, team) == frozenset({"shop", "docs"})
    assert await auth.sites_of_keys(session) == {"shop-team": ["docs", "shop"]}


async def test_scopes_name_existing_sites(session: AsyncSession) -> None:
    await _sites(session, "shop")
    with pytest.raises(NotFoundError, match=r"^site 'blog' not found$"):
        await auth.create_key(session, "a", ApiKeyRole.READER, sites=["shop", "blog"])
    with pytest.raises(NotFoundError, match=r"^sites 'blog', 'docs' not found$"):
        await auth.create_key(session, "a", ApiKeyRole.READER, sites=["docs", "blog"])
    with pytest.raises(ValidationError, match="at least one site"):
        await auth.create_key(session, "a", ApiKeyRole.READER, sites=[])
    assert await auth.list_keys(session) == []


async def test_a_key_scope_can_be_changed_or_lifted(session: AsyncSession) -> None:
    await _sites(session, "shop", "blog")
    key, _ = await auth.create_key(session, "team", ApiKeyRole.READER, sites=["shop"])
    await session.commit()

    await auth.set_key_sites(session, "team", ["blog"])
    assert await auth.key_sites(session, key) == frozenset({"blog"})
    await auth.set_key_sites(session, "team", None)
    assert await auth.key_sites(session, key) is None
    assert await auth.sites_of_keys(session) == {}
    await auth.set_key_sites(session, "team", ["shop", "blog"])
    assert await auth.key_sites(session, key) == frozenset({"shop", "blog"})
    with pytest.raises(NotFoundError, match="site 'nope' not found"):
        await auth.set_key_sites(session, "team", ["nope"])
    with pytest.raises(NotFoundError, match="no API key named 'ghost'"):
        await auth.set_key_sites(session, "ghost", ["shop"])


async def test_deleting_its_sites_leaves_a_key_reaching_nothing(session: AsyncSession) -> None:
    await _sites(session, "shop", "blog")
    key, _ = await auth.create_key(session, "team", ApiKeyRole.ADMIN, sites=["shop"])
    await session.commit()

    await sites.delete_site(session, "shop")
    await session.commit()
    await session.refresh(key)
    # Not None ("every site"): the scope stays, with nothing left in it.
    assert await auth.key_sites(session, key) == frozenset()
