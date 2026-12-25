"""Request and response bodies for the REST API."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from script_sentinel.config import MAX_SCAN_INTERVAL_HOURS
from script_sentinel.db.models import (
    ApiKeyRole,
    ApprovalScope,
    AuthorizationEvent,
    AuthorizationStatus,
    ChangePolicy,
    CspBlockedKind,
    CspDisposition,
    CspReportFormat,
    CspViolation,
    Decision,
    DeliveryStatus,
    EventKind,
    Finding,
    FindingStatus,
    OutboxEvent,
    Policy,
    PolicyKind,
    RenderCheck,
    RenderStatus,
    ScanStatus,
    ScanTrigger,
    ScriptDiscovery,
    ScriptFetchOutcome,
    ScriptKind,
    ScriptType,
    ScriptVersion,
    Severity,
    SnapshotOutcome,
    SriStatus,
    WebhookDelivery,
    WebhookFormat,
)


class SiteCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=64, examples=["shop"])
    allowed_origins: list[str] = Field(
        min_length=1, max_length=50, examples=[["https://shop.example.com"]]
    )
    scan_interval_hours: int | None = Field(
        default=None,
        ge=1,
        le=MAX_SCAN_INTERVAL_HOURS,
        description="Defaults to SENTINEL_DEFAULT_SCAN_INTERVAL_HOURS.",
    )
    respect_robots: bool = Field(
        default=True,
        description="Ask each origin's robots.txt before fetching. Turn off for your own "
        "pages that robots.txt disallows for crawlers (checkout pages often are).",
    )
    render_pages: bool = Field(
        default=False,
        description="Also load each page in a headless browser to inventory scripts that "
        "other scripts add at runtime (needs SENTINEL_RENDERER).",
    )


class SiteUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allowed_origins: list[str] | None = Field(default=None, min_length=1, max_length=50)
    scan_interval_hours: int | None = Field(default=None, ge=1, le=MAX_SCAN_INTERVAL_HOURS)
    respect_robots: bool | None = None
    render_pages: bool | None = None


class SiteOut(BaseModel):
    id: uuid.UUID
    name: str
    allowed_origins: list[str]
    scan_interval_hours: int
    respect_robots: bool
    render_pages: bool
    page_count: int
    payment_page_count: int
    created_at: datetime
    updated_at: datetime


class SiteList(BaseModel):
    sites: list[SiteOut]


class PageCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=1, max_length=2048, examples=["https://shop.example.com/checkout"])
    label: str | None = Field(default=None, max_length=128, examples=["checkout"])
    payment_page: bool = Field(default=False, description="In scope for PCI DSS 6.4.3 and 11.6.1.")


class PageOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    url: str
    label: str | None
    payment_page: bool
    created_at: datetime


class PageList(BaseModel):
    site: str
    pages: list[PageOut]


class ErrorOut(BaseModel):
    detail: str


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    status: ScanStatus
    trigger: ScanTrigger
    started_at: datetime
    finished_at: datetime | None
    pages_total: int
    pages_ok: int
    pages_skipped: int
    pages_failed: int
    scripts_seen: int
    scripts_new: int
    scripts_fetched: int
    scripts_fetch_failed: int
    versions_new: int
    scripts_changed: int
    scripts_approved: int
    scripts_pending: int
    scripts_rejected: int
    findings_new: int


class ScanList(BaseModel):
    site: str
    scans: list[ScanOut]


class ObservationOut(BaseModel):
    position: int
    script_id: uuid.UUID
    kind: ScriptKind
    locator: str
    script_type: ScriptType
    type_attribute: str | None
    integrity: str | None
    crossorigin: str | None
    referrerpolicy: str | None
    has_nonce: bool
    is_async: bool
    is_defer: bool
    nomodule: bool
    inline_sha384: str | None
    inline_size_bytes: int | None
    version_id: uuid.UUID | None = Field(description="The body this page got, if known.")
    sha384: str | None = Field(description="Hex SHA-384 of that body.")
    sri: str | None = Field(
        description="sha384-<base64> of that body: an integrity value for external scripts, "
        "a CSP hash source for inline ones."
    )
    sri_status: SriStatus | None = Field(
        description="For scripts with an integrity attribute: what a browser would do."
    )
    authorization_status: AuthorizationStatus | None = Field(
        description="The script's authorization status when this scan finished."
    )
    discovery: ScriptDiscovery = Field(
        description="static: in the HTML as served. injected: a <script> element another "
        "script added at runtime. imported: loaded by a module, with no element."
    )
    loaded_by: str | None = Field(
        description="Rendered scripts: the script that loaded it, when the browser said."
    )
    detached: bool = Field(
        description="Rendered scripts: its element was removed from the document again."
    )


class RenderOut(BaseModel):
    status: RenderStatus
    error: str | None
    elapsed_ms: int | None
    scripts_added: int = Field(description="Scripts only the running page had.")


class SnapshotOut(BaseModel):
    url: str
    payment_page: bool
    outcome: SnapshotOutcome
    final_url: str | None
    http_status: int | None
    content_type: str | None
    size_bytes: int | None
    body_sha384: str | None
    elapsed_ms: int
    error: str | None
    warnings: list[str]
    data_block_count: int
    security_headers: dict[str, list[str]]
    meta_csp: list[str]
    render: RenderOut | None = Field(description="Set when the site renders its pages.")
    fetched_at: datetime
    scripts: list[ObservationOut]


class ScriptFetchOut(BaseModel):
    script_id: uuid.UUID
    url: str
    outcome: ScriptFetchOutcome
    final_url: str | None
    http_status: int | None
    content_type: str | None
    size_bytes: int | None
    elapsed_ms: int
    error: str | None
    version_id: uuid.UUID | None
    sha384: str | None
    sri: str | None
    new_version: bool
    fetched_at: datetime
    render_check: RenderCheck | None = Field(
        default=None,
        description="Sites that render pages: how the body the browser received for this URL "
        "compares with the fetcher's (match, differs, volatile, unchecked).",
    )
    rendered_sha384: str | None = None
    rendered_version_id: uuid.UUID | None = Field(
        default=None, description="The browser's body, recorded as a version when it differs."
    )


class ScanDetail(ScanOut):
    site: str
    pages: list[SnapshotOut]
    script_fetches: list[ScriptFetchOut]
    findings: list[FindingOut] = Field(description="Raised by this scan, most severe first.")


class VersionOut(BaseModel):
    id: uuid.UUID
    sha384: str
    normalized_sha384: str | None
    sri: str
    size_bytes: int
    first_seen_at: datetime
    last_seen_at: datetime
    approved_at: datetime | None = Field(description="When this exact body was approved.")
    approved_by: str | None = Field(description="Who approved it (policy:<id> for a policy).")

    @classmethod
    def of(cls, version: ScriptVersion) -> VersionOut:
        return cls(
            id=version.id,
            sha384=version.sha384,
            normalized_sha384=version.normalized_sha384,
            sri=version.sri,
            size_bytes=version.size_bytes,
            first_seen_at=version.first_seen_at,
            last_seen_at=version.last_seen_at,
            approved_at=version.approved_at,
            approved_by=version.approved_by,
        )


class ScriptOut(BaseModel):
    id: uuid.UUID
    kind: ScriptKind
    locator: str
    status: AuthorizationStatus
    status_reason: str | None = Field(description="Why the status is what it is.")
    status_changed_at: datetime | None
    policy_id: uuid.UUID | None = Field(description="The policy that authorized it, if any.")
    decision: Decision | None = Field(description="A person's decision, if any.")
    approval_scope: ApprovalScope | None
    justification: str | None
    decided_by: str | None
    decided_at: datetime | None
    first_seen_at: datetime
    last_seen_at: datetime
    version_count: int
    current_version: VersionOut | None = Field(description="The body seen most recently.")


class ScriptDetail(ScriptOut):
    versions: list[VersionOut] = Field(description="Every body seen, most recent first.")


class ScriptList(BaseModel):
    site: str
    scripts: list[ScriptOut]


_ACTOR = Field(
    default=None,
    min_length=1,
    max_length=128,
    description="Who is making the change, recorded in the audit trail. With an API key "
    "the actor is the key's name, with a person's token who they are, and this may only "
    "repeat it; with SENTINEL_AUTH_MODE=off "
    "it is required.",
    examples=["alice@example.com"],
)


class ApproveIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor: str | None = _ACTOR
    justification: str = Field(
        min_length=1,
        max_length=2000,
        description="Why the script is necessary (PCI DSS 6.4.3).",
        examples=["Payment form provided by our PSP; required for card entry."],
    )
    scope: ApprovalScope = Field(
        default=ApprovalScope.PINNED,
        description="pinned: the bodies served now; any_version: the vendor is expected to "
        "change the script.",
    )


class RejectIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor: str | None = _ACTOR
    reason: str = Field(min_length=1, max_length=2000)


class PolicyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: PolicyKind
    match: str = Field(
        min_length=1,
        max_length=2048,
        description="An origin, a URL prefix, or a SHA-384 (hex or sha384-<base64>).",
        examples=["https://js.payments.example"],
    )
    change: ChangePolicy = Field(
        default=ChangePolicy.PINNED,
        description="pinned approves the first body seen and flags any other; "
        "expected_to_change accepts every body. Hash policies are always pinned.",
    )
    ignore_query: list[str] = Field(
        default_factory=list,
        max_length=20,
        description="Query parameters dropped from matching URLs before they become "
        "inventory locators (cache busters). ['*'] drops the whole query.",
        examples=[["v"]],
    )
    justification: str = Field(min_length=1, max_length=2000)
    actor: str | None = _ACTOR


class PolicyOut(BaseModel):
    id: uuid.UUID
    kind: PolicyKind
    match: str
    change: ChangePolicy
    ignore_query: list[str]
    justification: str
    created_by: str
    created_at: datetime

    @classmethod
    def of(cls, policy: Policy) -> PolicyOut:
        return cls(
            id=policy.id,
            kind=policy.kind,
            match=policy.match,
            change=policy.change,
            ignore_query=list(policy.ignore_query),
            justification=policy.justification,
            created_by=policy.created_by,
            created_at=policy.created_at,
        )


class PolicyList(BaseModel):
    site: str
    policies: list[PolicyOut]


class StatusChangeOut(BaseModel):
    script_id: uuid.UUID
    locator: str
    from_status: AuthorizationStatus | None
    to_status: AuthorizationStatus


class PolicyChangeOut(BaseModel):
    policy: PolicyOut | None = Field(description="The new policy (absent after a removal).")
    scripts_changed: list[StatusChangeOut]


class AuditEventOut(BaseModel):
    seq: int
    action: str
    actor: str
    script_id: uuid.UUID | None
    policy_id: uuid.UUID | None
    locator: str | None
    from_status: str | None
    to_status: str | None
    reason: str | None
    detail: dict[str, object]
    created_at: datetime
    prev_hash: str
    hash: str

    @classmethod
    def of(cls, event: AuthorizationEvent) -> AuditEventOut:
        return cls(
            seq=event.seq,
            action=event.action,
            actor=event.actor,
            script_id=event.script_id,
            policy_id=event.policy_id,
            locator=event.locator,
            from_status=event.from_status,
            to_status=event.to_status,
            reason=event.reason,
            detail=event.detail,
            created_at=event.created_at,
            prev_hash=event.prev_hash,
            hash=event.hash,
        )


class AuditList(BaseModel):
    site: str
    events: list[AuditEventOut]


class ChainOut(BaseModel):
    site: str
    ok: bool
    events: int = Field(description="Events verified (up to the first break, if any).")
    head_hash: str = Field(description="Hash of the last verified event; keep it elsewhere.")
    first_bad_seq: int | None
    problem: str | None


class FindingOut(BaseModel):
    id: uuid.UUID
    kind: str = Field(
        examples=[
            "script.changed",
            "script.added",
            "script.reformatted",
            "script.suspicious",
            "script.cloaked",
        ]
    )
    severity: Severity
    status: FindingStatus
    title: str
    script_id: uuid.UUID | None
    locator: str | None
    version_id: uuid.UUID | None = Field(description="The body that raised it.")
    previous_version_id: uuid.UUID | None = Field(description="The body served before.")
    scan_id: uuid.UUID | None
    created_at: datetime
    resolved_at: datetime | None
    status_changed_at: datetime | None
    status_changed_by: str | None
    status_note: str | None

    @classmethod
    def of(cls, finding: Finding) -> FindingOut:
        return cls(
            id=finding.id,
            kind=finding.kind,
            severity=finding.severity,
            status=finding.status,
            title=finding.title,
            script_id=finding.script_id,
            locator=finding.locator,
            version_id=finding.version_id,
            previous_version_id=finding.previous_version_id,
            scan_id=finding.scan_id,
            created_at=finding.created_at,
            resolved_at=finding.resolved_at,
            status_changed_at=finding.status_changed_at,
            status_changed_by=finding.status_changed_by,
            status_note=finding.status_note,
        )


class FindingDetail(FindingOut):
    site: str
    detail: dict[str, Any] = Field(
        description="The evidence: reasons for the severity, pages, the skimmer heuristics' "
        "signals and verdicts, and for a change the token diff, size and entropy deltas and "
        "newly referenced hosts and URLs."
    )


class FindingList(BaseModel):
    site: str
    findings: list[FindingOut]


class FindingStatusIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor: str | None = _ACTOR
    note: str | None = Field(
        default=None,
        max_length=2000,
        description="What was done or decided. Required to resolve a finding.",
    )


class HunkOut(BaseModel):
    old_line: int
    new_line: int
    removed: str
    added: str
    removed_tokens: int
    added_tokens: int
    before: str
    after: str
    truncated: bool


class DeltaOut(BaseModel):
    old: float
    new: float
    delta: float


class TokenStatsOut(BaseModel):
    old: int
    new: int
    removed: int
    added: int
    similarity: float


class SignalOut(BaseModel):
    rule: str = Field(examples=["exfil.beacon", "collect.card_field", "wallet.address"])
    category: str = Field(examples=["exfiltration", "collection", "obfuscation"])
    key: str = Field(description="What tells two signals of a rule apart: a host, a field...")
    count: int
    evidence: str = Field(description="The code where it first occurs, whitespace collapsed.")
    offset: int = Field(description="Character offset of that place in the body.")
    host: str | None = None
    destination: str | None = Field(
        default=None, description="For sinks and injections: literal, hidden, relative, unknown."
    )


class VerdictOut(BaseModel):
    rule: str = Field(examples=["skimmer.card_data", "wallet.swap", "inject.hidden_source"])
    severity: Severity
    reason: str
    signals: list[dict[str, str]] = Field(description="The (rule, key) signals behind it.")


class InspectionContextOut(BaseModel):
    script_host: str | None = Field(description="The host an external script is served from.")
    site_hosts: list[str] = Field(description="The hosts of the site's origins.")


class InspectionOut(BaseModel):
    script_id: uuid.UUID
    locator: str
    version: VersionOut
    context: InspectionContextOut
    signals: list[SignalOut]
    hidden_hosts: list[str]
    truncated: bool
    verdicts: list[VerdictOut]
    worst: Severity | None


class DiffOut(BaseModel):
    script_id: uuid.UUID
    locator: str
    from_version: VersionOut
    to_version: VersionOut
    size: DeltaOut
    entropy: DeltaOut
    tokens: TokenStatsOut
    hosts_added: list[str]
    hosts_removed: list[str]
    urls_added: list[str]
    urls_removed: list[str]
    signals_added: list[SignalOut] = Field(
        description="What the new body does that the old didn't."
    )
    verdicts: list[VerdictOut]
    coarse: bool = Field(description="Parts were compared statement by statement.")
    hunk_count: int
    hunks: list[HunkOut]


class CspIngestOut(BaseModel):
    site: str
    format: CspReportFormat
    mode: Literal["direct", "buffered", "kafka"] = Field(
        description="direct: written before answering. buffered or kafka: queued, and "
        "written by a background flusher or the Kafka consumer."
    )
    received: int = Field(description="Reports in the payload.")
    accepted: int = Field(
        description="Reports counted towards a violation group (direct) or queued to be."
    )
    groups_new: int | None = Field(description="null when queued; known once written.")
    groups_updated: int | None = Field(description="null when queued; known once written.")
    dropped: dict[str, int] = Field(
        description="Reports not counted, by reason: invalid, not_csp, foreign_document, "
        "extension, batch_limit, group_limit.",
        examples=[{"extension": 1, "not_csp": 2}],
    )


class CspRollupRowOut(BaseModel):
    directive: str | None = Field(description="null when grouped by blocked only.")
    blocked: str | None = Field(
        description="The blocked host, or the keyword or scheme (inline, eval, data:); "
        "null when grouped by directive only."
    )
    count: int = Field(description="Accepted reports in the window.")
    previous: int = Field(description="Accepted reports in the window before it.")
    new: bool = Field(description="Nothing like it in the previous window.")


class CspRollupBucketOut(BaseModel):
    hour: datetime
    count: int


class CspRollupOut(BaseModel):
    site: str
    by: Literal["directive", "blocked", "both"]
    hours: int
    window_start: datetime
    window_end: datetime
    total: int
    previous_total: int
    rows: list[CspRollupRowOut]
    buckets: list[CspRollupBucketOut]


class CspViolationOut(BaseModel):
    id: uuid.UUID
    fingerprint: str
    document_url: str = Field(description="Origin and path; the query is never stored.")
    effective_directive: str = Field(examples=["script-src-elem", "connect-src"])
    blocked: str = Field(examples=["https://collect.evil.test/c", "inline", "data:"])
    blocked_kind: CspBlockedKind
    blocked_host: str | None
    disposition: CspDisposition
    source_file: str | None
    line: int | None
    column: int | None
    status_code: int | None
    sample: str | None = Field(description="Up to 40 characters of the offending code.")
    policy_sha256: str | None
    report_format: CspReportFormat
    count: int = Field(description="Reports counted towards this group.")
    first_seen_at: datetime
    last_seen_at: datetime

    @classmethod
    def of(cls, group: CspViolation) -> CspViolationOut:
        return cls(
            id=group.id,
            fingerprint=group.fingerprint,
            document_url=group.document_url,
            effective_directive=group.effective_directive,
            blocked=group.blocked,
            blocked_kind=group.blocked_kind,
            blocked_host=group.blocked_host,
            disposition=group.disposition,
            source_file=group.source_file,
            line=group.line,
            column=group.column,
            status_code=group.status_code,
            sample=group.sample,
            policy_sha256=group.policy_sha256,
            report_format=group.report_format,
            count=group.count,
            first_seen_at=group.first_seen_at,
            last_seen_at=group.last_seen_at,
        )


class CspViolationDetail(CspViolationOut):
    original_policy: str | None = Field(
        description="The policy as first reported (truncated to 4096 characters)."
    )


class CspViolationList(BaseModel):
    site: str
    total_groups: int = Field(description="Groups matching the filters, before the limit.")
    total_reports: int = Field(description="Reports counted towards those groups.")
    violations: list[CspViolationOut]


# --- The CSP builder --------------------------------------------------------------------------


class CspSourceOut(BaseModel):
    source: str = Field(examples=["https://cdn.vendor.test", "'sha384-…'", "'self'"])
    origin: Literal["baseline", "inventory", "nonce", "reports", "reporting"] = Field(
        description="Where the source came from: the fixed baseline, an approved script, a "
        "nonce placeholder, CSP reports, or the reporting endpoint."
    )
    detail: list[str] = Field(description="The scripts or reports behind it.")
    reports: int = Field(description="Reports in the window that asked for it.")


class CspDirectiveOut(BaseModel):
    name: str
    sources: list[CspSourceOut]


class CspExcludedOut(BaseModel):
    locator: str
    status: AuthorizationStatus
    pages: list[str]
    payment_page: bool
    effect: str


class CspCandidateOut(BaseModel):
    directive: str
    source: str
    reports: int = Field(description="Reports in the window that asked for it.")
    reason: str = Field(description="Why it was left out.")


class CspSriOut(BaseModel):
    locator: str
    integrity: str = Field(description="The value for the script tag's integrity attribute.")
    pages: list[str]


class CspSuggestionOut(BaseModel):
    site: str
    page: str | None
    granularity: Literal["origin", "directory", "url"]
    nonce: bool
    from_reports: Literal["none", "passive", "all"]
    min_reports: int
    hours: int
    window_start: datetime
    policy: str = Field(description="The suggested policy, serialized.")
    headers: dict[str, str] = Field(
        description="Reporting-Endpoints plus the policy as report-only and enforced headers."
    )
    directives: list[CspDirectiveOut]
    excluded: list[CspExcludedOut] = Field(description="Scripts left out: pending or rejected.")
    candidates: list[CspCandidateOut] = Field(
        description="Sources reports asked for that the policy doesn't include."
    )
    sri: list[CspSriOut] = Field(
        description="Pinned third-party scripts served without an integrity attribute."
    )
    warnings: list[str]


class CspCheckOut(BaseModel):
    outcome: Literal["allowed", "blocked", "unknown"]
    directive: str | None = Field(description="The directive that decided.")
    reason: str


class CspScriptVerdictOut(BaseModel):
    locator: str
    kind: ScriptKind
    status: AuthorizationStatus
    outcomes: dict[str, CspCheckOut] = Field(
        description="By policy set: enforced, report_only, suggested, candidate (when the "
        "page serves one or a candidate was given)."
    )


class CspDirectiveDiffOut(BaseModel):
    directive: str
    only_in_a: list[str] = Field(description="Sources only the report-only policy has.")
    only_in_b: list[str] = Field(description="Sources only the enforced policy has.")
    missing_in: Literal["a", "b"] | None


class CspPageComparisonOut(BaseModel):
    url: str
    payment_page: bool
    scanned_at: datetime | None
    enforced: list[str] = Field(description="Content-Security-Policy values and <meta> policies.")
    report_only: list[str]
    weaknesses: dict[str, list[str]]
    diff: list[CspDirectiveDiffOut] = Field(description="Report-only (a) against enforced (b).")
    scripts: list[CspScriptVerdictOut]


class CspTallyOut(BaseModel):
    scripts: int
    approved_blocked: list[str] = Field(description="Approved scripts the policy blocks.")
    unapproved_allowed: list[str] = Field(
        description="Pending or rejected scripts the policy lets run."
    )
    unknown: list[str]


class CspReportImpactOut(BaseModel):
    allowed: int
    blocked: int
    unknown: int
    top_blocked: list[dict[str, Any]]


class CspComparisonOut(BaseModel):
    site: str
    suggested: str
    candidate: str | None
    candidate_warnings: list[str]
    pages: list[CspPageComparisonOut]
    summary: dict[str, CspTallyOut]
    reports: dict[str, CspReportImpactOut] = Field(
        description="Reports in the window, evaluated against the suggested and candidate policies."
    )


class CspStepOut(BaseModel):
    id: str
    title: str
    status: Literal["pass", "warn", "fail", "todo"]
    detail: str
    items: list[str]


class CspChecklistOut(BaseModel):
    site: str
    ready_to_enforce: bool = Field(description="No step fails.")
    counts: dict[str, int]
    steps: list[CspStepOut]


# --- Schedules, webhooks and alerts ---------------------------------------------------------


class ScheduleOut(BaseModel):
    site: str
    interval_hours: int
    next_run_at: datetime | None = Field(description="null: never scanned, due now.")
    paused: bool
    last_attempt_at: datetime | None
    last_success_at: datetime | None
    last_scan_id: uuid.UUID | None
    consecutive_failures: int
    last_error: str | None
    has_pages: bool
    overdue: bool = Field(
        description="No successful scan in the last 7 days (PCI DSS 11.6.1), counted from "
        "the site's creation before its first scan."
    )


class ScheduleList(BaseModel):
    schedules: list[ScheduleOut]


class WebhookCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=64, examples=["ops-slack"])
    url: str = Field(min_length=1, max_length=2048, examples=["https://hooks.example.com/x"])
    site: str | None = Field(default=None, description="Only this site's alerts.")
    events: list[str] | None = Field(
        default=None,
        description="findings.raised, scan.failed and/or scan.recovered (default: all).",
    )
    min_severity: Severity | None = Field(default=None, description="Default: medium.")
    format: WebhookFormat | None = Field(default=None, description="json (default) or slack.")


class WebhookUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str | None = Field(default=None, min_length=1, max_length=2048)
    events: list[str] | None = None
    min_severity: Severity | None = None
    format: WebhookFormat | None = None
    enabled: bool | None = None


class WebhookOut(BaseModel):
    id: uuid.UUID
    name: str
    site: str | None
    url: str | None = Field(
        description="Null when the stored URL can't be opened (see credentials_error)."
    )
    events: list[str]
    min_severity: Severity
    format: WebhookFormat
    enabled: bool
    secret_hint: str | None
    encrypted: bool = Field(
        description="Whether the URL and secret are stored encrypted (SENTINEL_WEBHOOK_KEYS)."
    )
    key_ids: list[str] = Field(description="The keys they are encrypted with.")
    credentials_error: str | None = Field(
        default=None,
        description="Why the stored URL and secret can't be opened, e.g. a missing key; "
        "deliveries to this webhook fail with the same reason until it is fixed.",
    )
    created_at: datetime
    updated_at: datetime


class WebhookCreated(WebhookOut):
    secret: str = Field(description="The HMAC signing secret. Store it; it is not shown again.")


class WebhookList(BaseModel):
    webhooks: list[WebhookOut]


class WebhookTestOut(BaseModel):
    event_id: uuid.UUID
    webhook: str


class DeliveryOut(BaseModel):
    id: uuid.UUID
    webhook: str
    event_id: uuid.UUID
    event: EventKind
    summary: str
    status: DeliveryStatus
    attempts: int
    next_attempt_at: datetime | None
    last_attempt_at: datetime | None
    last_status_code: int | None
    last_error: str | None
    delivered_at: datetime | None
    created_at: datetime

    @classmethod
    def of(cls, delivery: WebhookDelivery) -> DeliveryOut:
        return cls(
            id=delivery.id,
            webhook=delivery.webhook.name,
            event_id=delivery.event_id,
            event=delivery.event.kind,
            summary=delivery.event.summary,
            status=delivery.status,
            attempts=delivery.attempts,
            next_attempt_at=delivery.next_attempt_at
            if delivery.status is DeliveryStatus.PENDING
            else None,
            last_attempt_at=delivery.last_attempt_at,
            last_status_code=delivery.last_status_code,
            last_error=delivery.last_error,
            delivered_at=delivery.delivered_at,
            created_at=delivery.created_at,
        )


class DeliveryList(BaseModel):
    deliveries: list[DeliveryOut]


class AlertOut(BaseModel):
    id: uuid.UUID
    kind: EventKind
    site: str | None
    severity: Severity
    summary: str
    data: dict[str, Any]
    deliveries: int = Field(description="Webhooks the alert was queued for.")
    created_at: datetime

    @classmethod
    def of(cls, event: OutboxEvent, deliveries: int) -> AlertOut:
        return cls(
            id=event.id,
            kind=event.kind,
            site=event.data.get("site"),
            severity=event.severity,
            summary=event.summary,
            data=event.data,
            deliveries=deliveries,
            created_at=event.created_at,
        )


class AlertList(BaseModel):
    alerts: list[AlertOut]


class ExplanationOut(BaseModel):
    finding_id: uuid.UUID
    site: str
    explainer: str = Field(examples=["builtin", "llm:qwen2.5-coder:7b"])
    model: str | None
    summary: str
    details: list[str]
    recommendation: str
    input_sha256: str = Field(description="SHA-256 of exactly what the explainer was given.")
    created_at: datetime | None = Field(description="When it was stored; null if not stored.")
    cached: bool = Field(description="Read back from the database rather than written now.")
    fallback: str | None = Field(
        description="Why the configured explainer failed, when this is the built-in "
        "explanation instead (it isn't stored, so the next request tries again)."
    )
    advisory: Literal[True] = Field(
        default=True, description="Explanations never change a finding's severity."
    )


class GrantOut(BaseModel):
    role: ApiKeyRole
    site: str | None = Field(description="The site the role holds on; null for every site.")


class WhoAmIOut(BaseModel):
    """Who the API takes the caller to be, and what they may do where."""

    actor: str | None = Field(
        description="The name changes are recorded under; null with authentication off, "
        "when each request names one."
    )
    kind: Literal["api_key", "person", "anonymous"]
    roles: list[GrantOut] = Field(
        description="Every role held. A role includes the ones below it (admin > operator > "
        "reader); on a site, the highest role that names it or every site applies."
    )
    expires_at: datetime | None = Field(
        description="When the key or token stops working (null: no expiry)."
    )
