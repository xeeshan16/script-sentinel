"""Evidence exports and plain-language explanations of findings."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from script_sentinel import evidence, explain, findings
from script_sentinel.api.auth import Operator, Reader
from script_sentinel.api.schemas import ErrorOut, ExplanationOut
from script_sentinel.api.sites import Session

router = APIRouter(tags=["evidence"])

_ERRORS: dict[int | str, dict[str, object]] = {404: {"model": ErrorOut}, 422: {"model": ErrorOut}}


@router.get(
    "/v1/sites/{name}/evidence",
    responses={
        **_ERRORS,
        200: {
            "description": "The evidence document (JSON), or its Markdown report.",
            "content": {"application/json": {}, "text/markdown": {}},
        },
    },
    response_class=Response,
)
async def export_evidence(
    who: Reader,
    request: Request,
    name: str,
    session: Session,
    since: datetime | None = None,
    until: datetime | None = None,
    days: Annotated[int, Query(ge=1, le=evidence.MAX_DAYS)] = evidence.DEFAULT_DAYS,
    format: evidence.Format = evidence.Format.JSON,
) -> Response:
    """PCI DSS 6.4.3 / 11.6.1-style evidence for a period (default: the last 90 days).

    Pages with their check coverage and security headers, the inventory with
    justifications and hashes, scans, findings and how they were handled, alerts, the
    audit trail's verified head, and pass/warn/fail checks. Times without a timezone are
    UTC. Signed with Ed25519 when ``SENTINEL_EVIDENCE_SIGNING_KEY_FILE`` is set. Read-only.
    """
    doc = await evidence.build(
        session,
        name,
        since=since,
        until=until,
        days=days,
        signer=request.app.state.evidence_signer,
    )
    stamp = doc["period"]["until"][:10]
    if format is evidence.Format.MARKDOWN:
        return PlainTextResponse(
            evidence.render_markdown(doc),
            media_type="text/markdown; charset=utf-8",
            headers={"content-disposition": f'inline; filename="evidence-{name}-{stamp}.md"'},
        )
    return JSONResponse(
        doc, headers={"content-disposition": f'inline; filename="evidence-{name}-{stamp}.json"'}
    )


@router.post("/v1/findings/{finding_id}/explain", responses=_ERRORS)
async def explain_finding(
    who: Operator, finding_id: uuid.UUID, request: Request, session: Session, refresh: bool = False
) -> ExplanationOut:
    """The finding in plain language, from the configured explainer.

    Stored per finding and explainer and reused unless ``refresh``. If an LLM explainer
    fails, the built-in explanation comes back with ``fallback`` saying why. Advisory: it
    never changes the finding.
    """
    _, site_name = await findings.get_finding(session, finding_id)
    who.check(site_name, f"finding {finding_id} not found")
    explainer: explain.Explainer = request.app.state.explainer
    result = await explain.explain_finding(session, finding_id, explainer, refresh=refresh)
    return ExplanationOut(
        finding_id=result.finding.id,
        site=result.site_name,
        cached=result.cached,
        **{k: v for k, v in result.explanation.to_dict().items() if k != "advisory"},
    )
