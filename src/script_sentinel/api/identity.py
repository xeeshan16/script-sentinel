"""``GET /v1/whoami``: who the API takes the caller to be.

A client (the triage page, a script) can't otherwise tell what its key or token may do
until a change is refused. This answers with the actor changes are recorded under and every
role the caller holds, per site, so a client can offer only what will be allowed. It is
advice to the client, not access: every endpoint still checks the role it needs.
"""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter

from script_sentinel.api.auth import Reader
from script_sentinel.api.schemas import GrantOut, WhoAmIOut

router = APIRouter(tags=["auth"])

Kind = Literal["api_key", "person", "anonymous"]


@router.get("/v1/whoami")
async def whoami(who: Reader) -> WhoAmIOut:
    """The caller's actor name, kind, roles and expiry. Any role may ask; a site-scoped
    key or a person with roles on some sites sees only their own grants."""
    kind: Kind = "anonymous" if who.name is None else "person" if who.person else "api_key"
    return WhoAmIOut(
        actor=who.name,
        kind=kind,
        roles=[GrantOut(role=role, site=site) for role, site in who.grants],
        expires_at=who.expires_at,
    )
