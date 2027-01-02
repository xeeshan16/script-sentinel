# Progress log

One entry per day. The plan is in [PLAN.md](PLAN.md).

## Day 1 — 2026-11-21: scaffold

**Done**

- Project layout: `src/script_sentinel`, Python 3.12+, `uv` with a lock file, hatchling build,
  `sentinel` console script.
- Settings from `SENTINEL_*` environment variables (`config.py`). The scan interval is capped
  at 168 hours, because PCI DSS 11.6.1 asks for tamper detection at least every 7 days.
- Domain model (`db/models.py`) for sites, pages, scripts, script versions and findings, with
  one hand-written Alembic migration (`0001`). Design choices:
  - enums are `VARCHAR` plus a `CHECK` constraint, not native Postgres enums, so later
    values are a constraint change rather than `ALTER TYPE`;
  - JSON columns are `JSONB` on PostgreSQL and `JSON` on SQLite;
  - timestamps are timezone-aware UTC on both backends (a `TypeDecorator` refuses naive
    datetimes and re-attaches UTC on SQLite);
  - a script is identified within its site by a `locator` (its absolute `src`, or page URL
    plus position for inline blocks), so a changed body becomes a new version of the same
    script, unique per `(script, sha384)`;
  - deleting a site cascades to everything; deleting a script keeps its findings
    (`SET NULL`), because findings are audit evidence.
- Origin allowlist (`origins.py`): parses and normalizes origins the way browsers compare
  them (lowercase, IDNA, default port dropped, IPv6 literals), rejects URLs with embedded
  credentials without echoing them, rejects anything that isn't a bare origin, and matches
  exactly (a subdomain is a different origin).
- Site and page service (`sites.py`) with two invariants: every page is on an allowed origin
  of its site, and an origin can't be removed while pages still use it.
- REST API: `/healthz`, `/readyz` (pings the database, never echoes the URL),
  `/v1/sites` CRUD and `/v1/sites/{name}/pages`. Domain errors map to 404/409/422; request
  bodies reject unknown fields.
- CLI: `sentinel db upgrade|downgrade|current`, `sentinel sites add|list|remove`,
  `sentinel pages add|list|remove`, `sentinel serve`, `sentinel version`. Validation errors
  exit 2, other domain errors exit 1.
- CI (GitHub Actions): ruff lint and format check, mypy strict, pytest with coverage gate
  (95%) on SQLite and PostgreSQL 16, `uv build`, then a smoke test of the CLI and the API
  against PostgreSQL. Python 3.12 and 3.13.

**Tests**

- 129 tests locally on Python 3.13 against SQLite and PostgreSQL 16, 100% line and branch
  coverage. The suite also passes on Python 3.12 (SQLite only locally).
- `test_migrations.py` checks that the ORM models and the hand-written migration describe the
  same schema (Alembic `compare_metadata` returns no differences) on both backends, and that
  upgrade → downgrade → upgrade round-trips.
- The CI smoke script was run locally against PostgreSQL 16 before pushing.

**Next (day 2):** scanner v1. Fetch allowlisted pages with timeouts, size caps and
`robots.txt` handling, parse `<script>` tags (src, inline, integrity, nonce, type) and store
inventory snapshots, tested against a local fixture site.

## Day 2 — 2026-11-22: scanner v1

**Done**

- `fetch.py`: the page fetcher.
  - Redirects are followed by hand and every hop must stay on one of the site's allowed
    origins; a redirect elsewhere is recorded as `redirect_blocked` and never followed.
  - Connect/read timeouts plus an overall deadline per page, at most `max_redirects` hops.
  - Bodies are streamed and abandoned past `SENTINEL_MAX_PAGE_BYTES` (a declared
    `Content-Length` over the cap is refused before reading). An oversized page is recorded
    as `too_large` rather than parsed up to the cut, because a truncated page would hide the
    scripts after it.
  - Non-HTML responses are `not_html`; a missing content type is parsed as HTML. Decoding
    follows the browser order: BOM, then the `Content-Type` charset, then `<meta charset>`.
- `robots.py`: RFC 9309 parsing and matching, written from the RFC because
  `urllib.robotparser` has no `*`/`$` wildcards and applies the first matching rule instead
  of the longest. Groups for our product token are combined, and the `*` groups are used only
  when none match. Allow wins ties, `/robots.txt` is always allowed, and only the first
  500 KiB are parsed. The fetcher maps HTTP status per the RFC: 2xx parsed, 4xx means no
  rules, 5xx or unreachable means disallow everything. robots.txt is fetched once per origin
  per scan.
- `sites.respect_robots` (default on), with `sentinel sites add --ignore-robots`,
  `sentinel sites update --respect-robots/--ignore-robots` and `respect_robots` in the API.
  Checkout pages are often disallowed for crawlers, and the site owner may still want them
  monitored. A robots refusal counts as *skipped*, not *failed*, and the CLI warns when one
  kept a payment page out of a scan.
- `inventory.py`: finds the scripts a browser would run, following the HTML standard where it
  changes the answer:
  - `type` decides whether a block is code. Missing, empty or a JavaScript MIME type is
    classic, `module` is a module, and `importmap` is kept because it controls where modules
    load from. Other types (`application/ld+json`, templates, `speculationrules`) are data
    blocks, counted but not inventoried. The legacy `language` attribute applies when `type`
    is absent.
  - The first `<base href>` changes resolution. Scripts in `<template>` and `<noscript>` are
    skipped. SVG scripts are read from `href`/`xlink:href`. `data:` URLs are decoded and
    treated as inline code. An unterminated `<script>` at the end of a document is kept.
  - Unfetchable sources (`javascript:`, `blob:`, empty `src`, invalid `data:` URLs,
    external import maps, overlong URLs) become warnings on the snapshot instead of
    disappearing.
- Migration `0002`: `scans`, `page_snapshots` and `script_observations`, plus
  `sites.respect_robots`. Snapshots keep the URL and payment flag and survive page removal
  (`page_id` is set to NULL), because they are the evidence that a check ran. Observations
  record the position, type, `integrity`, `crossorigin`, `referrerpolicy`, `async`/`defer`/
  `nomodule`, and the inline body's SHA-384. Nonces are stored only as a 16-hex-character
  SHA-256 digest: enough to notice a nonce that never changes, without keeping the value.
  `ALTER TABLE` is used directly instead of Alembic batch mode, so SQLite never rebuilds
  `sites` (a rebuild would cascade deletes into every table that references it).
- `scanner.py`: fetches all pages concurrently (`SENTINEL_SCAN_CONCURRENCY`) with no
  transaction open, then writes the scan, snapshots and observations and upserts the
  inventory by locator in one go. New scripts start as `pending`. The scan status is
  `completed`, `partial` or `failed` depending on how many pages failed.
- API: `POST`/`GET /v1/sites/{name}/scans`, `GET /v1/scans/{id}`,
  `GET /v1/sites/{name}/scripts`. CLI: `sentinel scan run|list|show`, `sentinel scripts
  list`. `scan run` exits 3 when any page could not be inventoried.
- `examples/fixture-site`: a synthetic shop for the quick start and the CI smoke test. Its
  robots.txt disallows `/checkout`, which exercises the opt-out path.
- CI: a new step serves the fixture site and checks a full scan, the robots skip, the opt-out
  and the exit code for a failing page, against PostgreSQL.

**Tests**

- 235 tests locally on Python 3.13 against SQLite and PostgreSQL 16 (106 new), 100% line and
  branch coverage. Ruff and mypy (strict) are clean.
- The scanner and CLI tests run against a real HTTP server on `127.0.0.1` whose routes the
  tests change mid-run (a page's inline config changes, a vendor script disappears, a page
  starts returning 500). `httpx.MockTransport` covers timeouts, the overall deadline,
  oversized streamed bodies, redirect loops and robots.txt status handling.
- `test_examples.py` runs the README quick start against `examples/fixture-site`.
- The README output comes from a real run against PostgreSQL 16, and the new CI smoke step
  was run locally before pushing.

**Known limitations (deliberate for now)**

- Inline scripts are identified by their position among a page's inline blocks. Inserting a
  block in front of others shifts the ones after it, so they will look changed. Day 5's diff
  should match inline blocks by content similarity before falling back to position.
- An external script with a cache-busting query (`app.js?v=123`) gets a new locator whenever
  the query changes. Day 4's policies (pinned vs. "expected to change") are the place to
  normalize this per vendor.
- Only scripts present in the HTML are seen. Scripts injected at runtime are day 11.
- `<script src="..." />` outside SVG is treated as a complete element. Browsers ignore the
  slash and keep the element open, so the following markup becomes script text.
- A scan through the API runs inside the request. Background scans come with the worker on
  day 10.

**Next (day 3):** hashing and versions. Fetch each external script (same limits, never as a
page), hash it with SHA-384 raw and normalized, keep a version history per script, generate
SRI values, and snapshot the security headers (CSP, HSTS and others) for 11.6.1.

## Day 3 — 2026-11-23: hashing and versions

**Done**

- `fetch.py`: `PageFetcher.fetch_script`. Every external script the scanned pages reference
  is downloaded once per scan, concurrently. Redirects are followed to any http(s) URL (a
  browser would), a redirect to another scheme is `bad_redirect`, robots.txt is not consulted
  (loading a subresource isn't crawling), and bodies over `SENTINEL_MAX_SCRIPT_BYTES`
  (default 5 MiB, measured after content decoding) are `too_large` instead of hashed.
- Fixed a crash found while testing redirects: httpx parses a redirect's `Location` eagerly
  and raises `InvalidURL` (not an `HTTPError`) for some values, which escaped the page and
  robots.txt fetchers too. It is now a failed fetch.
- `jstokens.py`: a forgiving JavaScript tokenizer (strings, template literals with nested
  `${}`, regex-versus-division from the previous token, numeric separators and BigInt,
  private names, hashbang, Unicode line terminators). It never raises; unterminated input
  marks the result incomplete. `normalize` drops comments and collapses whitespace but keeps
  line breaks, because automatic semicolon insertion makes them meaningful.
- `versions.py`: each body gets `sha384` over the exact bytes and `normalized_sha384` over
  the normalized tokens, so a rebuild that only changed a banner comment is visibly not a
  code change. Bodies are decoded like browsers do (BOM, then the header charset, then
  UTF-8); NUL characters become U+FFFD in the stored text only (PostgreSQL text can't hold
  them; the hashes use the raw bytes). Hashing runs in a worker thread so a large script
  doesn't stall the API's event loop. `VersionRecorder` upserts versions per
  `(script, sha384)` for a scan: a body seen again moves `last_seen_at`, a new body is a new
  version, and a new body for a script that already had one counts as a change.
- `sri.py`: integrity values, and checks that follow the SRI spec: unknown algorithms and
  malformed tokens are ignored, only the strongest algorithm present counts, nothing usable
  means the browser runs the script unchecked (`no_supported_hash`), and digests are compared
  exactly. Each observation of an external script with `integrity` gets `match`, `mismatch`,
  `no_supported_hash` or `unverified` (body not fetched); the same script can match on one
  page and not on another. Integrity on inline scripts is ignored, as browsers do.
- `inventory.py`: records `<meta http-equiv="Content-Security-Policy">` policies, and warns
  about `integrity` on a cross-origin script without `crossorigin` (the request is no-cors,
  the response opaque, and browsers refuse to run it).
- `headers.py`: each page snapshot keeps the security headers as served (every value, since
  CSP can be sent more than once): CSP and CSP-Report-Only, Integrity-Policy (and
  report-only), HSTS, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
  `Permissions-Policy`, COOP/COEP/CORP, `Reporting-Endpoints` and `Report-To`, capped in
  count and length.
- Migration `0003`: `script_fetches` (one row per external script per scan: outcome,
  status, final URL, content type, size, error, version, whether the body was new), plus
  `script_observations.version_id`/`sri_status`, `page_snapshots.security_headers`/
  `meta_csp` and four scan counters (`scripts_fetched`, `scripts_fetch_failed`,
  `versions_new`, `scripts_changed`). Only `script_observations` is rebuilt on SQLite (nothing
  references it); `page_snapshots` gets plain `ADD COLUMN`s so no cascade fires.
- API: scan responses carry the new counters, each page's headers, each script's version,
  SRI value and status, and the script fetches. New: `GET /v1/sites/{name}/scripts/{id}`
  (version history) and `.../versions/{version_id}/content`, served as `text/plain` with
  `nosniff`, a sandboxing CSP and `no-store`, so stored third-party code never runs on the
  sentinel's origin. The inventory listing includes the version count and current SRI.
- CLI: `scan run` shows each page's security headers and each script's SRI value and
  integrity status, marks changed scripts with `~` and unfetchable ones with `!`, and warns
  about integrity mismatches and failed fetches. New `sentinel scripts show SITE LOCATOR`
  prints the version history and a ready-to-paste `<script integrity=…>` tag (or the CSP hash
  source for inline code). `scripts list` shows version counts and the current SRI.
- Examples: `examples/serve.py` serves the fixture shop and a "third-party" CDN on two local
  origins (`examples/fixture-cdn`), adds security headers to the shop's pages, and the
  checkout page pins the payments library with its real SRI hash. The `.test` vendor URLs
  are gone from the quick start, so every script in it is really fetched.
- CI: the fixture smoke test now also checks fetch counts, the SRI match on the checkout
  page and the captured CSP-Report-Only header, then appends a line to the fixture vendor
  script and checks that the next scan records one new version of the same script.

**Tests**

- 304 tests locally on Python 3.13 against SQLite and PostgreSQL 16 (69 new), 100% line
  and branch coverage; the suite also passes on Python 3.12 (SQLite). Ruff and mypy (strict)
  are clean, and `examples/` is now type-checked too.
- Scanner tests use a second local server as the vendor CDN (a different origin), change
  its script mid-test, and check versions, changes, comment-only rebuilds (same normalized
  hash), reverting to an earlier body (its version is reused), per-page integrity status
  and cascade deletes.
- Both CI smoke scripts were run locally against PostgreSQL 16 before pushing, and the
  README output comes from a real run.

**Known limitations (deliberate for now)**

- "Changed" means a body this script has never served before. Going back to an earlier body
  reuses that version and isn't counted; day 5 compares each scan with the previous one.
- The regex-or-division guess treats `/` after `)` as division, so `if (x) /re/.test(y)`
  tokenizes the regex as operators. It still hashes deterministically; it only matters for
  the token diff, where the effect is a coarser diff.
- External scripts are fetched without cookies or a page referrer, so a CDN that serves
  different bodies per user or per referring page is only seen from one point of view.
  The dynamic renderer (day 11) will see what a browser sees.
- A page's `<script>` may point anywhere, including private addresses, and the scanner
  fetches it. Pages are the operator's own, so this is an accepted risk for now; it goes in
  the threat model on day 14 with an option to refuse private ranges.

**Next (day 4):** the authorization workflow for 6.4.3. Approve, reject or justify each
script with an audit trail, and policies: allowlisted origins, pinned hashes, and vendors
that are expected to change (with cache-busting query normalization).

## Day 4 — 2026-11-24: authorization workflow (6.4.3)

**Done**

- `authorization.py`: each script's `status` is now derived, never set by hand, from three
  inputs, in this order:
  - a person's **decision**: approve with a written justification, either `pinned` to the
    bodies served now or for `any_version`, or reject;
  - the site's **policies**: `origin`, `prefix` (a vendor's SDK path) and `hash` (one exact
    body, inline code included). Origin and prefix policies are `expected_to_change` or
    `pinned`; a pinning policy approves the first body it sees (trust on first use) and
    records which one;
  - the **bodies the script serves now** (`scripts.current_version_ids`) and which of them
    were approved (`script_versions.approved_at`/`approved_by`).

  A rejection always wins. A pinned approval holds while every current body was approved or
  matches a hash policy; otherwise the script is `pending` again. A per-script pin is
  deliberate, so a broad "expected to change" origin policy doesn't override it. Without a
  decision, hash policies come first, then the most specific origin or prefix policy (the
  longest prefix, then the origin). `evaluate()` is a pure function, unit-tested on its own.
- Statuses are recomputed after every scan, decision and policy change. A failed fetch
  never flips a status: the script keeps the bodies it last served successfully. Going back
  to an approved body makes a pinned script `approved` again.
- **Cache busters:** origin and prefix policies can drop query parameters
  (`ignore_query: ["v"]` or `["*"]`) before a URL becomes a locator, so `tag.js?v=1` and
  `tag.js?v=2` are versions of one script. The other parameters keep their order and
  encoding. Several URLs can now map to one script within a scan, so `script_fetches` is
  unique per `(scan, url)` instead of `(scan, script)`. Prefixes always end in a path, so
  `https://cdn.vendor.com/` can't match `https://cdn.vendor.com.evil.test/`.
- `audit.py`: an append-only audit trail per site. Every decision, policy change and status
  change (including a script's first evaluation, so the trail shows when each script entered
  the inventory) is an `authorization_events` row numbered per site, carrying the SHA-256 of
  the previous event and of its own canonical JSON. Appends lock the site row
  (`SELECT … FOR UPDATE`) so concurrent writers can't fork the chain. Event ids for scripts
  and policies are plain columns, not foreign keys: the hash covers them, so a cascading
  `SET NULL` would break the chain, and events have to outlive what they mention.
  `verify_chain` walks the trail in keyset pages and reports the first missing, edited or
  relinked event.
- Scans record each observation's authorization status as of the end of the scan, plus
  `scripts_approved`/`pending`/`rejected` counters, so old scans stay accurate evidence.
- Migration `0004`: `policies`, `authorization_events`, decision and status columns on
  `scripts`, approval columns on `script_versions`, the scan counters, the observation
  status, and the new `script_fetches` constraint. The downgrade keeps one fetch per script
  per scan where a query rule had mapped several URLs to one script.
- **SQLite migrations now run with foreign keys off** and finish with
  `PRAGMA foreign_key_check`. Adding a foreign key to `scripts` needs a table rebuild on
  SQLite, and with foreign keys on, dropping the old table would have cascade-deleted every
  observation, version and fetch. A new test scans, downgrades to 0003 and upgrades again,
  and checks the rows survive; it fails if the pragma is switched back on.
- API: `POST /v1/sites/{name}/scripts/{id}/approve|reject|reset`,
  `GET|POST /v1/sites/{name}/policies`, `DELETE /v1/sites/{name}/policies/{id}`,
  `GET /v1/sites/{name}/audit` and `/audit/verify`. Script responses carry the decision,
  scope, justification, status reason and authorizing policy; versions carry who approved
  them. Policy changes return the scripts whose status changed.
- CLI: `sentinel scripts approve|reject|reset`, `sentinel policies add|list|remove`,
  `sentinel audit list|verify` (exits 1 on a broken chain). The actor comes from `--actor`,
  `SENTINEL_ACTOR` or the login name. `scan run` shows each script's status, prints an
  authorization summary, warns when a payment page runs unapproved scripts, and with
  `--fail-on-unauthorized` exits 4 in that case (it wins over exit 3).
- CI: the fixture smoke test authorizes the demo inventory with two policies and four
  approvals, checks the gate passes, changes the analytics tag, and checks the script goes
  back to `pending`, the gate fails with exit 4, and the audit trail verifies with 17
  events.

**Tests**

- 358 tests locally on Python 3.13 against SQLite and PostgreSQL 16 (54 new): pure rule
  tests (`test_policy_rules.py`), real scans against the two local servers
  (`test_authorization.py`: pinned approvals lapsing and coming back, rejection over
  policies, reset, trust on first use, hash policies on inline code, policy removal, query
  folding with two URLs in one scan, a failed fetch, tampering by edit, delete and
  re-hashing), API and CLI tests, and the migration data test. Line and branch coverage is
  100% with PostgreSQL configured; the suite also passes on Python 3.12 (SQLite). Ruff and
  mypy (strict) are clean.
- Both CI smoke scripts were run locally against PostgreSQL 16 before pushing, and the
  README output comes from real runs.

**Plan changes**

- Day 13 now also adds API keys. Until then the API records the `actor` given in the
  request body, which is only trustworthy on a trusted network; the README says so.
- Day 12's evidence export will include the audit trail's verified head hash, which is what
  makes the chain useful against someone who can rewrite the whole table.

**Known limitations (deliberate for now)**

- A new `ignore_query` rule applies from the next scan on. Scripts already recorded under a
  URL with the cache buster stay in the inventory under their old locators (and stop being
  seen).
- Deciding about many scripts at once (for example, approving every inline block of a page)
  is one call per script. A bulk endpoint can come with the evidence work if it's needed.
- Changes still don't raise findings or alerts; that's days 5, 6 and 10.

**Next (day 5):** change detection and diff. A JS-aware token diff between a script's
versions, size and entropy deltas, newly referenced domains and URLs, and findings with a
severity. Also match inline blocks by content before position, so inserting one doesn't
make the ones after it look changed.

## Day 5 — 2026-11-25: change detection and diff

**Done**

- `diff.py`: a token diff between two script bodies, on the tokens from `jstokens`, so
  comments and whitespace never count and an edit inside a minified one-line bundle comes
  out as the few tokens that changed, with context and line numbers.
  - The common prefix and suffix are trimmed first; small middles go to
    `difflib.SequenceMatcher` (autojunk off: in JavaScript the most frequent tokens are the
    ones it would ignore).
  - Large middles get a patience diff: tokens that occur once on each side anchor the
    alignment (longest increasing run), recursively, and ranges without unique tokens use
    `SequenceMatcher` while a total work budget lasts. Past the budget a range is reported
    whole and the diff is marked `coarse` (only if the two sides share tokens; a
    replacement with nothing in common is exact).
  - Found while measuring: the first version compared statement-sized chunks instead, and
    a shuffled 1.4 MB synthetic bundle (90,000 chunks, "}" in a third of them) didn't
    finish within 100 s. With the patience diff the same input takes about 2.4 s here, and
    a realistic two-edit change to that bundle about 2 s for the whole analysis. Each body
    is tokenized once for both the diff and the URL extraction.
- `changes.py`: what a change means.
  - Size and Shannon entropy (bits per character) before and after; the entropy rule only
    counts for bodies of at least 1 KiB, because a few hundred characters swing with any
    edit.
  - URLs and hosts referenced in string and template literals, with `\/`, `\xNN` and
    `\uNNNN`/`\u{…}` escapes undone, protocol-relative `//host` included, and template
    substitutions cut out. Hosts are kept in full, URLs capped at 200 per body.
  - Severity rules as pure functions: reformatting only is `info`; a code change is
    `low`; sharp growth (> 50% and ≥ 1 KiB) or an entropy jump (> 0.3 bits) is `medium`;
    a newly referenced host is `high`; a payment page raises one level. Going back to an
    earlier body is `low`. A new script is `low` inline, `medium` external, `high` from a
    host no other script of the site uses, one level up on a payment page.
  - Inline block matching: exact body, then normalized body, then token similarity
    (≥ 0.6, best pairs first), then position, then a fresh index. Similarity is skipped
    past 50 × 50 candidate pairs.
- `findings.py` and the scanner:
  - After each scan, every script is compared with the bodies it served on its last
    successful fetch (`current_version_ids` before the scan). Any body outside that set
    raises `script.changed` (or `script.reformatted`), diffed against the closest previous
    body; this also fixes day 3's gap where going back to an earlier body wasn't counted.
    A failed fetch raises nothing and keeps the old bodies as the reference.
  - A script new to the inventory raises `script.added` only if it shows up on a page an
    earlier scan already inventoried. First version: "after the site's first scan". The
    CI smoke test showed why that's wrong: the checkout page had been skipped by robots.txt
    until then, so all of its scripts became findings the first time it was scanned. Now
    each page's first successful scan is its baseline.
  - Inline locators come from the matching above instead of the raw position, fixing day
    2's known limitation: a snippet inserted in front makes one new script, not N changes.
    Inventories from before day 4 have inline scripts without current bodies; those fall
    back to positions (tested).
  - Findings can be acknowledged, resolved (a note is required) and reopened; each step
    records who, when and why on the finding and appends `finding.*` events to the site's
    hash-chained audit trail.
- Migration `0005`: `findings.scan_id`, `previous_version_id`, `locator` (so a finding stays
  readable after its script is deleted), `status_changed_at/by`, `status_note`, an index on
  `scan_id`, and `scans.findings_new`. `findings` is rebuilt on SQLite (nothing references
  it); `scans` only gets an `ADD COLUMN`.
- API: scan responses carry `findings_new` and the findings; `GET /v1/sites/{name}/findings`
  (filters: status, minimum severity, scan, script), `GET /v1/findings/{id}`,
  `POST /v1/findings/{id}/acknowledge|resolve|reopen`, and
  `GET /v1/sites/{name}/scripts/{id}/diff?from=&to=` (version id, hex SHA-384 prefix or the
  SRI prefix that `scripts show` prints).
- CLI: `scan run` and `scan show` list the findings (and `~` now marks the scripts a change
  finding is about); `scan run --fail-on SEVERITY` exits 5 (it wins over 4 and 3);
  `sentinel findings list|show|ack|resolve|reopen`; `sentinel scripts diff SITE LOCATOR
  [--from] [--to]`.
- CI: the fixture smoke test now also checks the analytics change is a `medium` finding,
  plants a synthetic skimmer (a `sendBeacon` to a new host) and checks for a `critical`
  finding with the host and the added tokens, exit 5 from `--fail-on high`, the scripts
  diff, the audited ack/resolve flow (resolve without a note exits 2), and that inserting
  an inline block in front raises exactly one `script.added` for `#inline-3`.

**Tests**

- 430 tests locally on Python 3.13 against SQLite and PostgreSQL 16 (72 new), 100% line
  and branch coverage; the suite also passes on Python 3.12 (SQLite). Ruff and mypy (strict)
  are clean.
- New: `test_diff.py` (hunks, lines across every line terminator, truncation, the patience
  path against the exact result, the budget and `coarse`), `test_changes.py` (references,
  entropy, every severity rule, inline matching cases), `test_findings.py` (real scans
  against the two local servers: vendor change with a new host, reformatting, reverting,
  failed fetches, added scripts and hosts, per-page baselines, inline insertion and
  in-place edits, a script serving two bodies, the handling workflow and its audit events,
  findings outliving their script, version diffs), API and CLI tests, and a migration test
  that `0005` keeps findings in both directions.
- Both CI smoke scripts were run locally against PostgreSQL 16 before pushing, and the
  README output comes from a real run.

**Known limitations (deliberate for now)**

- Line breaks don't count in the token diff (they do in the normalized hash), so a change
  that only matters through automatic semicolon insertion shows up as a hash change with
  an empty diff.
- URLs assembled at runtime (`"https://" + host`, `atob(...)`) aren't extracted; that is
  day 6's skimmer heuristics.
- A finding's diff keeps the first 50 hunks; `scripts diff` recomputes the full diff on
  demand.

**Next (day 6):** skimmer heuristics. New exfiltration sinks (fetch, XHR, sendBeacon, image
or WebSocket to a new host), listeners on card or form fields, wallet-address regexes and
swaps, eval/atob/obfuscation and scripts that inject other scripts, against a corpus of
synthetic malicious fixtures, feeding the finding's severity.

## Day 6 — 2026-11-26: skimmer heuristics

**Done**

- `heuristics.py`: reads what a body *does*, in two steps.
  - `inspect()` partly evaluates the token stream first, the way a reviewer reads
    obfuscated code: `atob("…")`, `String.fromCharCode(…)` and
    `"…".split("").reverse().join("")` on literals are replaced by their result (three
    layers deep), adjacent literals joined with `+` are folded, `obj["name"]` becomes
    `obj.name`, escaped identifiers (`e\u0076al`) are read as what they spell, and
    `name = <URL>` assignments are remembered so `fetch(name)` knows its destination.
  - The rules then emit counted signals with evidence (the code where each first occurs):
    exfiltration sinks (`sendBeacon`, `fetch`, XHR via `.open`, image pixels via `.src` or
    `setAttribute`, WebSockets, `$.ajax`/`$.post`/`$.get`) with their destination
    (literal, hidden, relative or computed at runtime); card fields in strings, selectors
    and property names; form listeners (`addEventListener`, jQuery `.on`, `onX =`) and
    serialization; cookies and storage; wallet addresses (ETH, bech32, base58, TRON),
    address-matching regexes and `RegExp` strings, clipboard access; `eval`/`Function`
    (separately on decoded text), string timers, the packer, `_0x` names, sensitive text
    hidden by encoding or joining, sensitive APIs reached by hidden names; scripts injected
    with `createElement("script")`, `<script>` markup or `import()`, with their source.
  - `assess()` combines signals into verdicts with a severity: card fields plus a send to a
    host that is neither the script's nor the site's (or a hidden one) is `high`, `medium`
    when the destination is computed at runtime; form input plus such a send is `high`; a
    send to a hidden host is `high`; wallet addresses with the clipboard, or an address with
    a matcher, is `high`; `eval` on decoded text is `high`; dynamic code, packing, hidden
    URLs and injected scripts from other hosts are `medium`; a send to another host with
    nothing else is `low`. With the previous body's report, a verdict needs at least one
    signal that is new or occurs more often.
- Wired into change review:
  - `analyze_change` runs both bodies through the heuristics. Hosts the code hides count
    as referenced hosts, which closes day 5's limitation on URLs built with `atob` or
    joined from pieces. The analysis carries the signals the new body added and the
    verdicts on them, and each verdict raises the severity (before the payment-page step).
    Going back to an earlier body skips the new-host rule but not the heuristics: the old
    body may be the skimmer coming back.
  - New scripts get every signal and verdict in their finding and the severity of the worst
    verdict.
  - New `script.suspicious` finding kind: a script on a page's first scan with a `high`
    verdict or worse is reported instead of becoming part of the baseline. Medium verdicts
    stay in the baseline. No migration: `findings.kind` is a free `VARCHAR(64)`.
  - "Its own" destinations are the script's host and the site's origin hosts (ports
    ignored), passed by the scanner.
- `sentinel inspect FILE [--script-host] [--site-host ...] [--fail-on] [--json]` runs the
  heuristics on a local file with no database (exit 5 under `--fail-on`).
  `sentinel scripts inspect SITE LOCATOR [--version]` and
  `GET /v1/sites/{name}/scripts/{id}/inspect?version=` run them on a stored version,
  read-only. `scripts diff`, the diff endpoint and `findings show` print or return the
  verdicts and new signals. `scan run` no longer marks a script `~` for a finding that
  isn't a change.
- `jstokens.py` now owns the literal helpers (`unescape`, `string_value`, `urls_in`),
  shared by `changes.references` and the heuristics.
- `tests/fixtures/heuristics/`: a corpus of 13 inert, skimmer-shaped samples and 7 benign
  look-alikes, each declaring its context and the exact verdicts it must get.
- CI: a step runs `sentinel inspect` on the corpus (a skimmer fails `--fail-on high`, the
  PSP library given its own host passes, a hidden loader host is reported); the fixture
  smoke test checks the planted beacon's verdict and adds a page that already runs a
  base64-hidden pixel skimmer, expecting a `critical` `script.suspicious` with the hidden
  host and a matching `scripts inspect`.
- README: a skimmer heuristics walkthrough, the "Review a change" walkthrough re-recorded
  from a fresh real run (the finding now carries the verdicts), new commands and endpoint,
  design notes.

**Tests**

- 542 tests locally on Python 3.13 against SQLite and PostgreSQL 16 (112 new), 100% line
  and branch coverage. Ruff and mypy (strict) are clean.
- New: `test_heuristics.py` (the corpus with exact verdicts, decoding and its failure
  cases, folding and its cap, computed members, escaped strings and identifiers,
  templates, every sink and destination kind, look-alikes that aren't sinks, bindings,
  every collection, wallet, obfuscation and injection rule, truncation, serialization,
  verdict combinations and the "needs a new signal" rule); `test_changes.py` (suspicious
  severity, verdicts raising added and changed scripts, hidden hosts as referenced hosts);
  `test_findings.py` (a skimmer on the first scan, a medium one staying in the baseline,
  new scripts carrying verdicts, first-party destinations staying quiet, inspecting stored
  versions); API and CLI tests for `inspect`, `scripts inspect`, the diff and finding
  output, and findings stored before today.
- Rough cost, measured locally once: `inspect()` on a 1.25 MB concatenation of the benign
  corpus took about 0.8 s.
- Both CI smoke scripts and the new corpus step were run locally against PostgreSQL 16
  before pushing, and the README output comes from a real run.

**Known limitations (deliberate for now)**

- Static analysis only: data flow is followed through literal assignments, not through
  functions, objects or arrays, so `fetch(cfg.endpoint)` is "computed at runtime". Day 11's
  renderer will see what actually runs.
- The rules can be evaded by anyone who reads them, and some legitimate code trips
  `medium` verdicts (old `'<scr' + 'ipt>'` snippets read as hidden text, for example). A
  verdict says where to look; it never approves anything.
- Scripts already in the inventory are not re-inspected until they change;
  `sentinel scripts inspect` covers them on demand.

**Next (day 7):** the CSP report collector. `report-uri` and Reporting API formats, schema
validation, size limits, per-site rate limits, dedupe and fingerprinting.

## Day 7 — 2026-11-27: CSP report collector

**Done**

- `csp_reports.py`: pure parsing for both browser formats.
  - `report-uri` (`application/csp-report`, `{"csp-report": {…}}`, CSP Level 2 names) and
    the Reporting API (`application/reports+json`, a batch in which only `csp-violation`
    entries count). `application/json` is accepted for either, by shape; a shape that
    contradicts the content type is refused rather than guessed at.
  - Pydantic schemas per report with lax types (`"12"` is a line number), length caps and
    `extra="ignore"`. One bad report in a batch is counted, not fatal.
  - Normalization: document, blocked and source URLs keep only origin and path (no query,
    fragment or credentials; lowercased host, IDNA, default port dropped, IPv6 bracketed);
    `data:`/`blob:` and other opaque or authority-less schemes keep only the scheme, and
    old browsers' bare `data` becomes `data:`; keywords (`inline`, `eval`, `wasm-eval`,
    `trusted-types-*`, `self`) are kept as such; the directive comes from
    `effective-directive`, falling back to the first token of `violated-directive`; a
    missing disposition is `unknown`; samples are cut to 40 characters and stripped of
    control characters; the policy is kept up to 4096 characters and hashed in full. The
    referrer and user agent are never kept.
  - Drop reasons: `invalid`, `not_csp`, `foreign_document` (the page isn't on the site's
    allowed origins), `extension` (blocked or source URL in a browser extension),
    `batch_limit` and `group_limit`.
  - `Violation.fingerprint()`: SHA-256 over page, directive, blocked kind and value,
    source file, line and disposition. Column, sample and policy text are left out on
    purpose (minified builds move columns; samples are attacker-controlled).
- `violations.py` and migration `0006`: a `csp_violations` table with one row per
  (site, fingerprint), `count`, `first_seen_at`/`last_seen_at`, the format of the latest
  report, and `blocked_host` ready for day 8's aggregates. A request's reports are folded
  in memory, then written with one `INSERT … ON CONFLICT DO UPDATE` per request (the same
  statement on PostgreSQL and SQLite). A per-site cap on groups (default 10,000) drops
  reports that would open a new group while known groups keep counting. Listing with
  filters (directive, disposition, blocked host, since), two orders and totals.
- `ratelimit.py`: a keyed token bucket (injectable clock), charged per report; a refused
  request takes nothing and gets the wait time.
- API (`api/csp.py`):
  - `POST /v1/reports/csp/{site}` answers `202` with received/accepted/new/updated and
    drop counts. `413` from `Content-Length` and again while streaming (a missing or
    understated length doesn't help), `415` for other content types or a compressed body,
    `400` for a body that isn't a report payload, `429` with `Retry-After` when over the
    limit. The bucket is charged before any write, and a rejected request still costs one
    token. `404` for an unknown site.
  - `OPTIONS` on the same path answers CORS preflights (Reporting API deliveries need
    them) with `Access-Control-Allow-Origin` only for the site's own origins.
  - `GET /v1/sites/{site}/csp/violations` and `…/violations/{id}` (with the policy).
- Settings: `SENTINEL_CSP_MAX_BODY_BYTES` (64 KiB), `…_MAX_REPORTS_PER_REQUEST` (100),
  `…_REPORTS_PER_MINUTE` (600), `…_BURST` (300, must cover a full batch),
  `…_MAX_GROUPS_PER_SITE` (10,000).
- CLI: `sentinel csp ingest SITE FILE|- [--format] [--json]` replays a saved payload
  through the same pipeline (no rate limit), `sentinel csp violations` and
  `sentinel csp show`.
- `examples/csp-reports/`: a synthetic `report-uri` payload and a Reporting API batch (two
  reports of one beacon differing only in query strings, an inline violation, extension
  noise, another site's page, a deprecation report). All hosts are on `.test` or
  `example.com`.
- CI: the API smoke test posts both payloads and checks the grouping, the drop reasons,
  that no query string was stored, preflights for an allowed and a foreign origin, `413`
  and `415`, and a CLI replay.
- README: a "Collect CSP reports" walkthrough recorded from a real run against
  PostgreSQL 16, the new endpoints, settings, data model and design notes.
- Fix: the first push of the day went red on Python 3.12. The smoke test created a site
  through the API and got `404` for it on the very next request. The request session was
  a FastAPI dependency with the default `"request"` scope, whose cleanup (the commit) runs
  after the response has been sent, so a client could act on a `201` before the row was
  committed, and a failed commit would have been hidden behind a success. The session
  now uses `scope="function"` (FastAPI ≥ 0.121), which commits before the response goes
  out; a test records the order of the commit and the response start.

**Tests**

- 711 tests locally on Python 3.13 against SQLite and PostgreSQL 16 (169 new), 100% line
  and branch coverage. Ruff and mypy (strict) are clean; the package builds.
- New: `test_csp_reports.py` (URL stripping and what it refuses, blocked values, directives,
  extensions, content types and shapes, every drop reason, truncation and full-policy
  hashing, what a fingerprint ignores and what it tells apart, the example payloads, batch
  limits); `test_violations.py` (upserts and counters, timestamps on conflict, format of the
  latest report, the group cap, site isolation, filters and ordering, cascade on site
  delete); `test_ratelimit.py`; `test_api_csp.py` (both payloads end to end, filters, 404s,
  413 by length and by stream, 415, 400, rate limiting per report, batch caps, the token a
  refused request costs, CORS for allowed and foreign origins); `test_cli_csp.py`.
- The CI smoke step was run locally against PostgreSQL 16 before pushing.

**Known limitations (deliberate for now)**

- The rate limit lives in each API process. With several replicas each enforces it on
  its own share; a shared limit belongs with day 8's ingest path.
- Reports are written inside the request. Day 8 adds the buffered batch path with
  backpressure and optional Kafka.
- The group cap is checked per request, so concurrent requests can overshoot it by a few
  groups.
- Report endpoints are unauthenticated by nature; anyone can post plausible reports about
  a site's own pages. The limits bound the cost, and counts are signals, not evidence.

**Next (day 8):** high-volume ingest. A buffered batch-insert path with backpressure and
optional Kafka (aiokafka) behind an interface, and rolling aggregates per directive and
blocked host.

## Day 8 — 2026-11-28: high-volume ingest

**Done**

- One batch writer for every path (`violations.write_batch`). It takes pending batches
  (site, time accepted, violations) from any number of requests and merges them in memory
  first, so each distinct group costs one row in one upsert, and so does each rollup key.
  First-seen keeps the earliest and last-seen the latest, and the format shown follows the
  newest report (`LEAST`/`GREATEST` on PostgreSQL, SQLite's scalar `min`/`max`), so a late
  batch from a retried flush or a lagging consumer doesn't rewind anything. Inserts are
  chunked at 500 rows. Reports for a site deleted in the meantime are counted as
  `site_gone`. The per-site group cap applies per batch.
- Hourly rollups (migration `0007`, `csp_rollups`): accepted reports per UTC hour,
  directive, blocked key (the host for URLs; the keyword or scheme otherwise, such as
  `inline`, `eval` or `data:`) and disposition. Only reports that made it into a group are
  rolled up, so the group cap bounds this table too.
  - `violations.rollup()`: the last N whole hours by directive, blocked key or both, each
    with its count in the window before and a `new` flag, totals for both windows and a
    gap-free hourly series. `prune_rollups()` for retention.
  - `GET /v1/sites/{site}/csp/rollups`, `sentinel csp rollups` (with a sparkline) and
    `sentinel csp prune`.
- Ingest modes (`ingest.py`, `SENTINEL_CSP_INGEST_MODE`):
  - `direct` (the default) is the day 7 behaviour, now through the batch writer.
  - `buffered`: `BufferedSink` appends to an in-process buffer and answers at once. A
    background task flushes every interval, or early once `flush_at` reports are waiting.
    It is bounded: past `max_pending` the collector answers `503` with `Retry-After`. A
    failed flush puts its batch back in front, in order, and retries with exponential
    backoff (up to 60 s), so a database outage becomes `503`s instead of lost reports.
    Rollup pruning runs with the flushes, at most hourly.
  - `kafka`: `QueueSink` publishes each request's reports as one JSON message keyed by
    site and answers once the broker has acknowledged it (`acks=all`, idempotent
    producer); a broker failure or timeout is a `503`. `ReportConsumer` applies messages:
    per batch, in one transaction, it makes sure each partition has a row in
    `ingest_offsets`, locks them (`SELECT … FOR UPDATE`), skips records below the stored
    offset, writes the rest and moves the offsets on. Only then does it commit to the
    broker, and a failed commit is just logged. On every partition assignment it seeks to
    the stored offsets. A batch that fails to apply is retried from the stored offsets
    with backoff. Unreadable messages are logged and skipped, with their offsets stored.
  - Behind two small protocols, `Publisher` and `Subscriber`. `kafka.py` implements them
    with aiokafka (a new optional extra, `script-sentinel[kafka]`); `MemoryBroker`
    implements them in memory with per-group committed offsets.
  - `sentinel csp consume [--idle-exit N] [--batch N]` runs the consumer until SIGINT or
    SIGTERM.
  - `GET /v1/csp/ingest` shows the process's mode and its sink's counters (pending,
    flushes, written, dropped by reason, refused, last error; or published and failures).
  - The collector's response says which mode answered. `groups_new` and `groups_updated`
    are `null` when the reports were queued.
- Settings: `SENTINEL_CSP_INGEST_MODE`, `…_BUFFER_MAX_REPORTS` (50,000),
  `…_FLUSH_REPORTS` (1,000), `…_FLUSH_INTERVAL_SECONDS` (1), `…_ROLLUP_RETENTION_DAYS`
  (62), `SENTINEL_KAFKA_BOOTSTRAP_SERVERS`, `…_TOPIC`, `…_CONSUMER_GROUP` and
  `…_SEND_TIMEOUT_SECONDS`, with validation (kafka mode needs brokers; the buffer must
  hold a flush and a full request).
- `examples/csp_load.py`: a load generator that sends synthetic Reporting API batches
  (hosts on `.test`) with N concurrent connections and prints what came back.
- Fix: a deadlock that the load generator found. With 32 concurrent requests in direct
  mode on PostgreSQL, 684 of 2,000 requests failed with `500` ("deadlock detected"):
  requests whose upserts touched the same group or rollup rows in different orders locked
  them in different orders. The day 7 upsert had the same problem; the rollups made it
  much more likely. Rows are now written in key order, so writers queue instead of
  deadlocking. A PostgreSQL test runs ten writers whose batches overlap in opposite orders;
  it failed three runs out of three without the fix.
- Fix: shutting down the buffered sink cancelled the flusher, so a flush in progress lost
  its batch (the transaction rolled back and the batch was already out of the buffer).
  The Python 3.12 run of the load-generator test caught it. Now `close()` asks the flusher
  to stop and waits for it. A flush stuck past `stop_timeout` is still cancelled, but its
  batch goes back into the buffer for the final write.
- One local load run per mode (2,000 requests × 20 reports, 32 connections, one uvicorn
  process, PostgreSQL 16 and the generator on the same 2-vCPU machine): direct 27.0 s
  (1,482 reports/s), buffered 12.8 s (3,132 reports/s), every request `202`, all 40,000
  reports written in both. Before the deadlock fix, direct took 491 s with 684 `500`s.
  These are single runs on a small shared machine, recorded as measured.
- CI: a Kafka 3.9 service container. The real-broker tests run against it, and a new smoke
  step sends 10,000 reports to a buffered collector (all written and rolled up) and runs a
  payload through kafka mode and `sentinel csp consume` twice (written once, nothing
  reread).
- README: the ingest modes with real output, rollups, the load numbers and how they were
  taken, the new endpoints and settings, design notes, and the updated diagrams.

**Tests**

- 803 tests pass locally on Python 3.13 and on 3.12, against SQLite and PostgreSQL 16 (92
  new), with 100% line and branch coverage on 3.13. Ruff and mypy (strict) are clean. The
  real-broker Kafka test is skipped locally (no broker in this environment) and runs in CI.
- New: `test_rollups.py` (merging across requests, first/last seen and format under
  out-of-order batches, the group cap per site and its effect on rollups, deleted sites,
  chunking past 1,000 rows, window queries by each dimension with filters, empty windows,
  pruning and cascade, and the concurrent-writers deadlock test on PostgreSQL);
  `test_ingest.py` (the message format and what it refuses; the buffered sink's size and
  interval flushes, backpressure, failed flushes kept in order with backoff, a flush in
  progress at shutdown, a stuck one cancelled without loss, pruning; the queue sink; the
  consumer's offsets across redelivery after a failed broker commit, a failed batch, poison
  messages and separate groups); `test_api_ingest.py` (each mode through the API, `503`
  with `Retry-After` and CORS, the status endpoint, shutdown flushing, kafka mode through
  the in-memory broker and the consumer, settings validation, the load generator against
  the buffered collector); `test_cli_ingest.py`; `test_kafka.py` (the adapters against a
  stand-in for aiokafka, and the real-broker round trip in CI).
- The buffered part of the new CI smoke step was run locally against PostgreSQL 16. The
  kafka part could only be checked in CI.

**Known limitations (deliberate for now)**

- What is still in the buffer when a buffered process is killed is lost; kafka mode is
  the durable option.
- The kafka mode API needs the broker at startup (the producer connects on boot).
- If a consumer's transaction commits and the process dies before the broker commit, the
  batch is reread and skipped, not recounted. But a batch cancelled in the middle of its
  database commit in buffered mode goes back into the buffer, and if that commit had in
  fact landed, it would be counted twice. That needs a stuck commit and a shutdown at the
  same moment.
- The rate limit is still per process; with several API replicas each enforces its own
  share.

**Next (day 9):** the CSP builder. Suggest a policy from the approved script inventory and
the reports seen, compare report-only with the enforced policy, and give a rollout
checklist.

## Day 9 — 2026-11-29: CSP builder

**Done**

- `csp_policy.py`: CSP Level 3 as data, with no I/O.
  - Parsing follows the spec's rules: the first occurrence of a directive wins, and a
    header can carry several comma-separated policies, each enforced. Repeated
    directives, unknown directives and invalid sources become warnings and are dropped,
    as browsers drop them.
  - Every source expression is classified: keyword, nonce, hash, scheme, host or `*`.
    Serialization uses a conventional directive order.
  - Matching follows the spec's algorithms:
    - directive fallback (`script-src-elem` → `script-src` → `default-src`, `worker-src`
      through `child-src`, and so on);
    - scheme matching with the `http:` → `https:` and `ws:` upgrades;
    - `*.` host wildcards, ports (including `*` and the 80 → 443 upgrade) and
      percent-decoded paths;
    - `'self'`, including the secure upgrade on default ports;
    - `*` not matching `data:` or `blob:`.
  - `check_script` decides one parser-inserted `<script>` the way the pre-request and
    inline checks do:
    - nonce first, then integrity metadata against hash sources;
    - `'strict-dynamic'` ignores host sources;
    - `'unsafe-inline'` is ignored next to a nonce, a hash or `'strict-dynamic'`;
    - inline blocks are matched by SHA-256, SHA-384 or SHA-512 hash.
  - Nonces are compared through the same 16-character digest the scanner already stores,
    so the nonce itself is never kept.
  - `check_resource` decides a reported URL, scheme or `inline`/`eval` keyword.
  - Anything the stored data can't decide comes back `unknown`, not a guess: a SHA-256
    source when only the body's SHA-384 is known, an inline report, or a URL report under a
    nonce.
  - Also: `diff` (per directive, with nonces compared as "a nonce") and `weaknesses`
    (`'unsafe-inline'` that is really in force, `'unsafe-eval'`, `*`, `https:`/`data:`
    in script-src, `object-src` that isn't `'none'`, no `base-uri`, no reporting).
- `csp_builder.py` loads, in a few queries:
  - each page's latest two successful snapshots, using a window function. The latest is
    the inventory and the deployed policies. The one before only tells whether nonces
    change;
  - inline bodies, for SHA-256/512 hashes. External bodies are never loaded;
  - report groups seen in the window;
  - hosts named in high or critical findings (`hosts_added`, `hidden_hosts`), whatever
    the finding's status.
- `suggest` builds the policy.
  - Script sources come only from approved scripts:
    - `'self'` for same-origin code;
    - a host source at `origin`, `directory` or `url` granularity, with `;` and `,`
      percent-encoded. IPv6 literals are warned about, since CSP can't name them;
    - a SHA-384 hash for each inline block and import map;
    - or `'nonce-{nonce}'` with `--nonce`.
  - The fixed parts are `object-src 'none'`, `base-uri`, `form-action`,
    `frame-ancestors`, `report-uri` and `report-to` (with a `Reporting-Endpoints` header
    pointing at the collector under the new `SENTINEL_PUBLIC_URL`), and
    `upgrade-insecure-requests` when every page is https.
  - Report-derived sources are added for passive directives only (images, styles, fonts,
    media, frames, manifests), and only above `min_reports`. A directive created from
    reports gets `default-src`'s sources, so it doesn't lose `'self'`.
  - Everything else becomes a candidate with a reason:
    - script hosts that aren't in the inventory;
    - `eval`;
    - inline code outside `style-src`;
    - `data:` where it isn't safe;
    - `connect-src`, `form-action` and `worker-src` unless `from_reports=all`;
    - flagged hosts;
    - anything below the threshold.
  - Pending and rejected scripts are listed with what enforcing would do to them.
  - Pinned third-party scripts served without `integrity` get the value to add.
  - A warning names any unapproved script that an approved script's host source lets in
    anyway (a pending tag on the same CDN origin as an approved library).
- `compare` decides every script on every page against the page's enforced policies
  (headers plus `<meta>`), its report-only policy, the suggestion and an optional
  candidate. It tallies approved scripts blocked (breakage) and unapproved ones allowed
  (gaps), and evaluates the window's reports against the suggestion and the candidate.
- `checklist` lists 12 ordered steps, each `pass`, `warn`, `fail` or `todo` with its
  items:
  - every page scanned;
  - nothing pending on payment pages (6.4.3);
  - a policy deployed and reporting;
  - reports arriving;
  - deployed policies cover the approved inventory, and block what isn't approved;
  - script violations explained by the inventory;
  - nonces that change between scans;
  - no weak sources;
  - SRI on pinned scripts;
  - enforce.

  `ready_to_enforce` is true when nothing fails.
- API: `GET /v1/sites/{site}/csp/suggestion`, `/csp/compare` and `/csp/checklist`, with
  typed response models. CLI: `sentinel csp suggest` (text, `--json`, or `--header` for
  scripts), `csp compare [--candidate …]` and `csp checklist [--fail-if-not-ready]`
  (exit 6).
- Found on the fixture shop: its checkout serves a report-only policy with a nonce, but
  its import map has no nonce. Enforcing that policy would block the approved import map.
  The fixture also serves the same nonce on every response, which the checklist flags
  after two scans.
- CI: the fixture scan smoke step now checks:
  - the suggested policy and its SRI advice;
  - that `compare` finds the import map breakage while the suggestion blocks nothing
    approved;
  - that `checklist --fail-if-not-ready` exits 6 on exactly those two failures;
  - that a candidate with the import map's hash clears the checkout.
- README: a "Build a policy" section with real output, the new endpoints, the setting,
  the diagram and the layout.

**Tests**

- 922 tests pass locally on Python 3.13 and 3.12, against SQLite and PostgreSQL 16 (119
  new), with 100% line and branch coverage on 3.13. Ruff and mypy (strict) are clean.
- New: `test_csp_policy.py` covers parsing and its warnings, every source kind and
  invalid ones, serialization, fallback lists, URL matching, nonces by digest and the
  placeholder, `'unsafe-inline'` neutralised, hashes (all three algorithms, base64url,
  unknown digests), `'strict-dynamic'` and integrity, several policies at once, reported
  resources, diffs and weaknesses.
- `test_csp_builder.py` covers suggestions from hand-built contexts (granularity, nonce
  mode, IPv6 and `;` in URLs, option validation, every reason a report source is left
  out, `from_reports` modes, page scope), comparisons with breakage, gaps and unknowns,
  checklists for a new site, a ready site, an enforcing site and a broken one, and a run
  against a real scan of the fixture servers. That run covers a pinned vendor, a pending
  tag, a nonce'd inline block, an import map, a flagged finding, ingested reports, and a
  static nonce that clears after the nonce changes.
- `test_api_csp_builder.py` and `test_cli_csp_builder.py` cover the endpoints, errors
  (`404`, `422`), and the CLI's text, JSON and exit codes.
- The new CI smoke lines were run locally against PostgreSQL 16 first.

**Known limitations (deliberate for now)**

- A `data:` URL in `src` is inventoried as inline code (day 2). The comparison checks it
  against hash sources, while a browser checks it against `data:`.
- Scripts that other scripts load at runtime aren't in the inventory until day 11's
  renderer. Until then they show up only as unexplained script violations in reports, and
  under `'strict-dynamic'` they can't be judged.
- Inline event handlers (`onclick=…`) aren't inventoried, so `script-src-attr` isn't
  suggested.
- A suggestion is site-wide unless `--page` is given. One `'self'` stands for each page's
  own origin, so a site with several origins may need a policy per origin.

**Next (day 10):** the worker and alerts. Per-site scan schedules (at most every 7 days
by default), Postgres advisory locks, retries with backoff, and a transactional outbox with
HMAC-signed webhooks (Slack-compatible payload).

## Day 10 — 2026-11-30: worker and alerts

**Done**

- `schedule.py`: per-site scan schedules.
  - A `scan_schedules` row per site: next run, paused, last attempt, last success, last
    scan, consecutive failures, last error, and whether this failure streak was alerted.
    A site without a row (never scanned) is due at once; a site without pages never is.
  - Any scan that inventories a page (CLI, API or schedule) moves the next run to one
    interval after it started, in the scan's transaction. Changing a site's interval
    re-plans from the last success. A failed manual scan leaves the schedule alone.
  - A failed scheduled scan (nothing inventoried, or an exception) backs off
    exponentially with ±20% jitter: 5 minutes, doubling, at most 6 hours, never past the
    site's interval. After `SENTINEL_SCAN_FAILURE_ALERT_AFTER` failures in a row (3) a
    `scan.failed` alert is queued, once per streak, and the scan that ends the streak
    queues `scan.recovered`.
  - `overdue` flags a site with no successful scan in seven days (counted from its
    creation before the first one): the PCI DSS 11.6.1 window.
  - Locks: a session-level `pg_try_advisory_lock` per site, keyed by a stable 64-bit hash
    of its id, held on a dedicated autocommit connection for the scan and released on exit
    (or with the connection, if the worker dies). The worker re-checks that the site is
    still due once it holds the lock. SQLite gets a process-local lock instead.
- `outbox.py`: the transactional outbox. A scan's findings become one `findings.raised`
  event (worst severity, counts per severity, up to 20 findings listed), inserted in the
  scan's own transaction with one pending delivery per subscribed webhook. Events are
  deduplicated by key. A webhook subscribes when it is enabled, covers the site (or all
  sites), lists the event kind and the event is at least its `min_severity`; recoveries
  skip the severity filter, so whoever heard about a failure hears it ended.
- `webhooks.py`:
  - Registry: name, URL (http(s), no credentials or fragment), optional site, events,
    minimum severity, format, enabled. The `whsec_…` secret is shown on creation and
    rotation only.
  - Signatures follow Standard Webhooks: `webhook-id` (the delivery id, stable across
    retries), `webhook-timestamp`, and `webhook-signature: v1,<base64 HMAC-SHA256 of
    id.timestamp.body>`. `verify()` checks one with a 5-minute tolerance, accepts any of
    several signatures (rotation) and compares in constant time.
  - Rendering: JSON (the event plus a ready-made `text` line) or Slack (`text` and
    `blocks` only), with mrkdwn escaping and Slack's 3,000-character section limit.
  - The dispatcher claims due deliveries with `FOR UPDATE SKIP LOCKED` plus a
    compare-and-set on `next_attempt_at`, which doubles as a lease, commits, and only then
    posts. 2xx is delivered. Network errors, timeouts, 408, 425, 429 and 5xx are retried
    with backoff (30 s doubling to 1 h, or a longer `Retry-After`, capped at 6 h) up to 8
    attempts. Other statuses, redirects included, fail at once. A result is recorded only
    if the delivery still carries the claim's lease, so a dispatcher whose lease ran out
    can't overwrite the one that took over.
- `worker.py` and `sentinel worker [--once] [--poll S] [--json]`: each tick scans the due
  sites (two at a time by default) under their locks with `trigger=schedule`, then drains
  due deliveries. A tick that fails (say, the database restarting) is logged and retried
  on the next poll. SIGINT and SIGTERM stop it cleanly.
- CLI: `schedule list|pause|resume|run-now`, `webhooks
  add|list|update|rotate-secret|remove|test|deliveries|retry` and `alerts list`. API:
  `/v1/schedules`, `/v1/sites/{name}/schedule[/pause|/resume|/run-now]`, `/v1/webhooks`
  (CRUD, rotate-secret, test, deliveries), `/v1/deliveries/{id}/retry` and `/v1/alerts`.
- Migration 0008: `scan_schedules`, `webhooks`, `outbox_events`, `webhook_deliveries`.
- `examples/webhook_receiver.py`: a standard-library receiver that verifies each
  signature, logs JSON lines and can answer 503 to its first N requests.
- CI: a new smoke step against PostgreSQL:
  - a baseline tick, then nothing due;
  - the fixture vendor tag compromised mid-run and the site made due;
  - a `findings.raised` alert that the receiver verifies, after one 503 and a retry with
    the same `webhook-id`;
  - two workers racing for one due site, of which exactly one scans it.
- Found while building it: the first version of the claim read rows and then updated
  them, and on SQLite (where reads don't lock) three concurrent dispatchers sent 16
  messages for 12 deliveries. The compare-and-set claim fixed it, and the test that
  caught it now runs on both databases. Signature timestamps also come from the wall
  clock now, separate from the injected scheduling clock, because receivers check them
  against their own.

**Tests**

- 1,061 tests pass locally on Python 3.13 against SQLite and PostgreSQL 16 (139 new), with
  100% line and branch coverage, and on Python 3.12 against SQLite. Ruff and mypy (strict)
  are clean.
- New: `test_schedule.py` (backoff and jitter bounds, due ordering, pausing, interval
  changes, failure streaks with one alert each and the recovery, overdue flags, lock keys,
  local locks, advisory locks across two engines on PostgreSQL), `test_outbox.py`
  (subscription filters, idempotent enqueue, the findings summary, and a scan rolled back
  with its alert while a committed one keeps it), `test_webhooks.py` (a signature vector
  computed independently, verify edge cases, rendering, the registry, delivery outcomes,
  `Retry-After`, permanent failures, disabled webhooks, leases and fencing, concurrent
  dispatchers, the HTTP sender against the example receiver and `MockTransport`),
  `test_worker.py` (a compromised vendor reaching a real receiver, failures backing off
  and recovering, errors rolled back, locked and stale sites, the run loop),
  `test_api_alerts.py` and `test_cli_worker.py`.
- The new CI step was run locally against PostgreSQL 16 first.

**Known limitations (deliberate for now)**

- Webhook secrets are stored in plain text in the database (HMAC needs the key itself).
  Anyone who can read the database can forge messages; encrypting them at rest with a
  key from the environment would close that.
- Webhook URLs are not checked against private address ranges. Only operators can
  register them today; with day 13's API keys that will matter more.
- The worker scans inside one transaction per site, as `scan run` does: the network phase
  holds no row locks, but the transaction is open while pages are fetched.
- One alert per scan, not per finding, so a webhook's `min_severity` is compared with the
  scan's worst finding and the message lists all of them (up to 20).

**Next (day 11):** dynamic scripts. An optional Playwright renderer behind an interface
catches scripts injected at runtime, with a fake renderer for tests, and the scanner merges
static and rendered inventories.

## Day 11 — 2026-12-01: dynamic scripts

**Done**

- `render.py`: rendering pages in a headless browser.
  - A `Renderer` protocol (`render(url, allowed_origins)` returns a `RenderResult`, never
    raises; `aclose()`), a `FakeRenderer` with canned results per URL for tests, and
    `PlaywrightRenderer` behind the new optional `render` extra.
  - `PlaywrightRenderer` launches one Chromium per process on first use (again if it went
    away) and renders each page in a fresh context, at most `SENTINEL_RENDER_CONCURRENCY`
    at once. It waits for the load event, then up to `SENTINEL_RENDER_SETTLE_SECONDS` for
    the network to go quiet so loaders get to load.
  - What it records:
    - a `MutationObserver` installed with `Page.addScriptToEvaluateOnNewDocument` in an
      isolated world keeps every `<script>` element that enters the document, with the
      attributes it had on insertion and whether it is still connected at the end. Page
      scripts can't see or tamper with it;
    - CDP `Network.requestWillBeSent` events for script requests add scripts with no
      element (module imports, `import()`), and their initiator stacks say which script
      loaded each one;
    - only the main frame counts.
  - Guard rails: images, media and fonts are never downloaded, service workers are
    blocked, a script's navigation off the allowlist is answered with an empty 204 (the
    browser stays put), and a page that redirects off the allowlist fails to render.
  - `merge_rendered` appends what only the running page had to the static inventory:
    external scripts by URL, inline blocks by text (newlines normalized the way browsers
    do, duplicates counted), data blocks skipped, `data:` URLs decoded, unfetchable
    sources (`blob:`) and oversized blocks turned into warnings, at most 500 per page.
    Each added script is `injected` or `imported`, with its initiator, and `detached`
    when its element removed itself (also a page warning).
- Scanner: sites have a `render_pages` switch (CLI `sites add --render`, `sites update
  --render/--no-render`, API `render_pages`). Every page of such a site that was fetched
  is rendered at the URL the fetcher ended up at; rendered scripts are then fetched,
  hashed, versioned, authorized and judged like static ones. A failed render keeps the
  static inventory; with `SENTINEL_RENDERER=off` the snapshot says rendering was
  `unavailable`. Snapshots record the render status, error, time and how many scripts it
  added; observations record discovery, initiator and `detached`.
- Findings: a script only rendering found is measured against the page's first
  successful *render*, so turning rendering on for a site is a baseline too (no flood of
  `script.added`). Findings on rendered scripts carry `rendered_pages`, `loaded_by` and
  `detached`, and `findings show` prints who loaded it.
- CSP: the evaluator now knows whether a script was parser-inserted. Injected scripts and
  module imports are allowed by `'strict-dynamic'` (CSP3 §6.7.1.1), and a module import
  blocked under a nonce policy is `unknown`, since imports carry the importing script's
  nonce, which isn't recorded.
- Output: `scan run` prints the render line per page and marks rendered scripts
  (`injected`, `imported`, `REMOVED ITS ELEMENT`, `loaded by …`); the JSON and the API
  carry `render`, `discovery`, `loaded_by` and `detached`.
- The API shares one renderer across requests and the worker one across its scans; both
  close it on shutdown. Settings: `SENTINEL_RENDERER` (`off` or `playwright`),
  `SENTINEL_RENDER_TIMEOUT_SECONDS`, `SENTINEL_RENDER_SETTLE_SECONDS`,
  `SENTINEL_RENDER_CONCURRENCY`, `SENTINEL_RENDER_BROWSER_PATH`,
  `SENTINEL_RENDER_USER_AGENT` (unset keeps the browser's own, so cloaking pages serve the
  browser what browsers get).
- Migration 0009: `sites.render_pages`, render columns on `page_snapshots`, and
  `discovery`, `initiator` and `detached` on `script_observations`.
- Fixture shop: `support.html`, where an inline snippet injects the chat widget's
  `loader.js`, which injects `chat-ui.js` and an inline config block, and `support.mjs`
  imports `hours.mjs`. Static parsing finds 3 scripts there; rendering finds all 7.
- CI installs Chromium and runs the browser tests. A new smoke step scans the support
  page statically (3 scripts), with rendering on but no renderer (`unavailable`), then
  with Playwright (7 scripts, the 4 new ones with their initiators, no findings on the
  first render), then compromises `chat-ui.js` and expects `--fail-on high` to exit 5 with
  a `script.changed` finding whose `loaded_by` is the loader.
- Found while building it:
  - Aborting a script's off-allowlist navigation made Chromium replace the page with an
    error page, which then failed the render. Answering it with a 204 keeps the page.
  - With the 204, `page.goto(wait_until="load")` waited for the navigation that never
    commits and timed out; the renderer now waits for the commit and then for
    `document.readyState`.
  - The first real render recorded `hours.mjs` as a classic script. Script requests with
    no element of their own are module graph loads, so they are now recorded as modules.

**Tests**

- 1,101 tests pass locally (40 new) on Python 3.13 against SQLite and PostgreSQL 16 with headless
  Chromium (Playwright 1.65 driving the sandbox's preinstalled Chromium headless shell),
  with 100% line and branch coverage. Ruff and mypy (strict) are clean.
- New: `test_render.py` (merging: duplicates, CRLF, injected and imported scripts,
  detached ones, everything that can't be inventoried, the cap; combining recorder
  elements with network requests; initiators; the fake; settings; a missing Playwright
  package; and against real Chromium: the fixture support page, a script that removes
  itself, an inline script given its text after insertion, a blocked image, a redirect off
  the allowlist, a script navigating away, a refused connection and a browser that went
  away) and `test_scan_render.py` (the merged inventory with fetches, versions and
  authorization; a compromised injected script; a new injected script with its loader;
  turning rendering on as a baseline; static scripts on a baselined page; unavailable and
  failed renders; pages that fail to fetch; `'strict-dynamic'` and module imports in the
  CSP evaluator and the compare view; the CLI, API and worker).
- The new CI smoke step was run locally against PostgreSQL 16 first, and the README output
  comes from a real run against the fixture shop.

**Known limitations (deliberate for now)**

- Scripts are fetched again by the HTTP fetcher to be hashed, not taken from the browser's
  responses, so a CDN that serves different bodies to different clients could show the
  browser one script and the fetcher another. Comparing the browser's response hashes
  with the fetched ones would catch that cloaking.
- The recorder sees what happens before rendering settles. Code that waits for a click,
  a form field or a timer longer than the settle time isn't triggered; the static
  heuristics still read the loader's code.
- Inline event handlers (`onclick="…"`), `eval` and `new Function` bodies, and scripts
  in iframes (another document, often the PSP's own) are not inventoried.
- Initiators come from the browser's network events, so injected inline blocks (no
  request) have no initiator.

**Next (day 12):** evidence and the explainer. 6.4.3/11.6.1 evidence exports (inventory
with justifications, scan history, alerts and the audit trail's verified head hash) in
JSON and Markdown, plus an optional LLM diff explainer with a deterministic fake.

## Day 12 — 2026-12-02: evidence and explainer

**Done**

- `evidence.py`: PCI DSS 6.4.3 / 11.6.1-style evidence for one site over a period (90 days
  by default, at most 400; `--since`, `--until`, `--days`; times without a timezone are
  UTC), as one JSON document:
  - `pages`: every registered page, plus pages removed since that have snapshots in the
    period. For each: successful inventories, failures by outcome, robots.txt skips, the
    last inventory, the longest stretch without a successful one and every stretch over
    7 days. Stretches start at the last inventory before the period (or when the page was
    added) and run to the period's end, so a gap still open then counts. Also the security
    headers it served last and each time they changed (header names, and the `<meta>` CSP).
  - `inventory`: the scripts of each page's last successful inventory in the period, with
    the status they had at the end of that scan (the least authorized one if pages
    disagree) and the status now, the decision, scope, who decided and when, the
    justification and whether it came from the decision or a policy (named), the body's
    SHA-384, SRI value and size, whether the page sets `integrity` and what the check
    found, how the script was discovered and what loaded it.
  - `scans` (totals by status and trigger, the most recent 500 listed), `findings` (raised
    in the period, or raised before it and not resolved by its start; how and when each
    was handled, hours to resolve, stored explanations), `alerts` (outbox events with
    delivery counts, and the webhooks covering the site, never their URLs or secrets) and
    `audit` (the chain verified in full, its head as of the period's end, the period's
    events).
  - `checks`: ten pass/warn/fail lines tied to 6.4.3, 11.6.1 or general: payment pages
    registered, checked at least every 7 days, checks succeeding, every script approved,
    every approval justified, integrity (an `integrity` mismatch fails, an unhashed script
    warns), security headers (no CSP at all warns), findings handled (an unresolved high or
    critical fails, others warn), alerts configured (none, or failed deliveries, warn),
    audit trail intact. Each lists what's behind it. The notes say they are not a
    compliance determination.
  - `digest`: SHA-256 over the canonical JSON of the rest. `verify_document` rechecks it;
    `verify_against` checks the database still holds the exported head event, with the same
    hash, at the same sequence number, and that the chain still verifies. A rebuilt chain
    passes `audit verify` but fails this; a shortened one loses the event.
  - `render_markdown`: the report, rendered from the JSON so the two always agree (cells
    escaped, long lists shortened with a pointer to the JSON).
- `explain.py`: plain-language explanations of findings.
  - `facts_of(finding)`: what an explainer gets, built from the finding's stored detail
    only (reasons, verdicts, signals with clipped evidence, new and hidden hosts, URLs,
    size, entropy, similarity, rendering context, diff hunks).
  - `BuiltinExplainer`: deterministic and offline. A summary per finding kind (changed,
    reverted, reformatted, added, suspicious), details (verdicts, new and hidden hosts,
    size and entropy changes, the loader, a self-removing element, the signals when there
    is no verdict, the added code that names a new host, made readable again), and a next
    step by kind and severity.
  - `LlmExplainer`: any OpenAI-compatible `/chat/completions` endpoint (temperature 0, JSON
    response format, optional bearer key, one client per process). The facts are sent as
    one JSON document after instructions that call it untrusted data; `fit()` cuts it to
    `SENTINEL_LLM_MAX_INPUT_CHARS` by dropping the last hunks, then signals, hosts and
    pages, never the reasons or verdicts. The answer must be a JSON object with a summary,
    details and a recommendation (a code fence is tolerated); lengths are capped and
    control and bidi characters stripped, anything else is rejected.
  - `explain_finding`: stores one explanation per finding and explainer (migration 0010,
    `finding_explanations`) with the SHA-256 of exactly what was sent, reuses it unless
    `refresh`, and when the explainer fails returns the built-in explanation with
    `fallback` set and stores nothing.
- CLI: `sentinel evidence export | verify [--against-db] | render`, `--fail-on-gaps` (exit
  7), `--format json|markdown`, `-o FILE`; `sentinel findings explain ID [--refresh]
  [--json]`; `findings show` prints stored explanations.
- API: `GET /v1/sites/{name}/evidence?since&until&days&format=json|markdown` and
  `POST /v1/findings/{id}/explain?refresh=`. The app builds one explainer and closes it on
  shutdown.
- Settings: `SENTINEL_EXPLAINER` (`builtin` or `llm`), `SENTINEL_LLM_BASE_URL`,
  `SENTINEL_LLM_MODEL`, `SENTINEL_LLM_API_KEY` (a secret, never printed),
  `SENTINEL_LLM_TIMEOUT_SECONDS`, `SENTINEL_LLM_MAX_INPUT_CHARS`.
- CI: a new smoke step approves the fixture inventory and expects a clean export (9 pass,
  1 warn for alerts), compromises the analytics tag and expects `--fail-on-gaps` to exit
  7 with exactly the authorization and findings checks failing, explains the finding with
  the built-in explainer and through an unreachable LLM (fallback), verifies two exports
  against the database, rejects an edited copy, renders the Markdown, and checks the same
  over HTTP.
- Found while building and testing it:
  - The first version of the inventory listed a script's pages in snapshot order, so the
    same data could export in two orders; lists are sorted now, which keeps digests of
    re-exports comparable.
  - The findings check counted high findings twice in its "other open findings" number;
    it was rewritten around one list of unresolved findings.
  - A page's row can be younger than its snapshots (a page removed and added again), which
    made the first stretch negative; it now starts no later than the first inventory.

**Tests**

- 1,190 tests pass locally (89 new) on Python 3.13 against SQLite and PostgreSQL 16 with
  headless Chromium, with 100% line and branch coverage. Ruff and mypy (strict) are clean,
  and the package builds.
- New: `test_evidence.py` (the period; coverage and gaps measured from before the period
  and to its end; failed checks and robots skips; status at the inventory against status
  now; policy and decision justifications and a missing one; the least authorized status
  across pages; removed pages; integrity mismatches and unhashed scripts; header changes
  including `<meta>`; findings raised, explained and resolved, and older ones still open;
  webhooks without their URLs and failed deliveries; the audit head as of the period's
  end; digests; a rebuilt, an edited and a shortened trail; a recreated site; the
  Markdown; listing caps; rendered scripts with their loader), `test_explain.py` (facts,
  every summary and recommendation path, `fit`, answer validation including bidi and
  control characters, the LLM request and every failure, settings, storage, reuse,
  refresh and fallback), `test_cli_evidence.py` and `test_api_evidence.py`.
- The new CI smoke step was run locally against PostgreSQL 16 first, and the README output
  comes from a real run against the fixture shop.

**Known limitations (deliberate for now)**

- The checks read what script-sentinel recorded. They can't see scripts it was never
  pointed at (pages not registered, iframes, scripts loaded after user interaction), and
  "approved with a justification" says someone wrote one, not that it is a good one.
- An export is as trustworthy as where it is kept: the digest finds edits, but someone
  who can rewrite both the database and every stored export can still rewrite history.
  Signing exports with a key the database's administrators don't hold would close that.
- Justifications, finding statuses and webhooks are as of the export, not as of the
  period's end; authorization statuses in the inventory are as of each page's last check.
- No model was run for the LLM explainer here: the tests use a stand-in endpoint, so its
  explanations' quality is untested. It is advisory by design.

**Next (day 13):** observability, auth and deploy. API keys for the REST API (the audit
trail's actor comes from the key), Prometheus metrics, OTel traces, Docker Compose (API,
worker, Postgres, optional Kafka), and an end-to-end test in CI where the fixture vendor
script is compromised mid-run and an alert has to fire.

## Day 13 — 2026-12-03: observability, auth and deploy

**Done**

- `auth.py` and `api/auth.py`: API keys for the REST API.
  - A token is `sst_<prefix>_<secret>`: a 12-hex-character public prefix that finds the
    row and a 256-bit secret. Only the SHA-256 of the whole token is stored (migration
    0011, `api_keys`) and compared with `hmac.compare_digest`; an unknown prefix is
    compared against a dummy so it costs the same as a wrong secret. Keys can expire
    (`--expires-in-days`) and be revoked; `last_used_at` is written at most once a minute.
  - Roles, each including the ones below: `reader` (every `GET` except webhook reads,
    since a Slack webhook URL is a credential), `operator` (scans, schedule pause, resume
    and run-now, finding triage, explanations, webhook tests, delivery retries) and
    `admin` (sites, pages, decisions, policies, webhooks). Every route declares its role
    with a `Reader`, `Operator` or `Admin` parameter; the CSP collector, `/healthz`,
    `/readyz` and `/metrics` stay open. `401` with `WWW-Authenticate: Bearer` (plus
    `error="invalid_token"` for a bad key), `403` for a key without the role.
  - The audit trail's actor comes from the key: with a key, `actor` may be left out or
    repeat the key's name, and naming anyone else is a `422`. With
    `SENTINEL_AUTH_MODE=off` (local trials only; `serve` warns) the request still names it.
  - Keys are managed only from the CLI (`sentinel keys create | list | revoke`,
    `--token-only` for scripts), which talks to the database directly: no API key can mint
    another. The OpenAPI document declares the bearer scheme, so `/docs` has "Authorize".
- `metrics.py` and `api/middleware.py`: Prometheus metrics. HTTP requests by method,
  route template and status, and their latency; auth failures by reason; scans by trigger
  and status, and their duration; findings by kind and severity; CSP reports accepted or
  dropped by reason; webhook attempts by outcome; worker ticks; buffered and Kafka sink
  gauges read at scrape time; build info. No label names a site, a URL or a key. The API
  serves `/metrics` (`SENTINEL_METRICS_ENABLED`), the worker `--metrics-port`
  (`SENTINEL_WORKER_METRICS_PORT`, bound to `127.0.0.1` unless `--metrics-host`).
- `telemetry.py`: OpenTelemetry tracing, off unless `SENTINEL_OTEL_EXPORTER` is `otlp` or
  `console` (the `otel` extra holds the SDK and the OTLP exporter; the code only depends on
  the API). FastAPI 0.142+ has its own server spans, which continue an incoming
  `traceparent` and are named after the route template, so the app configures those
  (probes and the scrape left out) rather than adding a second set; FastAPI's floor is now
  0.142. Spans of our own: `scan` with `scan.fetch_pages`, `page.fetch`, `page.render`,
  `scan.fetch_scripts` and `scan.record`; `webhook.dispatch` and `webhook.deliver` (never
  the URL); `finding.explain`. Trace context is never sent to scanned sites or webhooks.
  Sampling is parent-based with `SENTINEL_OTEL_SAMPLE_RATIO`.
- Deploy: a non-root `Dockerfile` (uv, locked, `kafka` and `otel` extras; Chromium left
  out to keep it small) and `compose.yaml`: PostgreSQL with a health check, a one-shot
  `migrate`, the API with a readiness check, the worker with its metrics port, and
  profiles `kafka` (broker and `csp consume`) and `tracing` (Jaeger). Every published port
  is bound to `127.0.0.1`. `compose.e2e.yaml` adds the fixture shop and a webhook
  receiver; `examples/serve.py` got `--advertise` so the shop's pages point at a host name
  other containers can reach.
- `scripts/e2e.sh`, run by a new `e2e` CI job: builds and starts the stack, issues three
  keys inside the API container, checks `401` and `403`, registers the shop, its page and
  a webhook with the admin key, waits for the worker's baseline scan, approves the
  analytics tag (actor `e2e-admin`, and a spoofed actor gets `422`), appends a beacon to
  the tag on disk, asks for a scan with the operator key, and waits for a verified
  `findings.raised` alert naming the tag. Then it checks the API's and the worker's
  metrics and that Jaeger has the worker's `scan` and `webhook.deliver` traces and the
  API's approval request.
- CI's existing smoke steps now issue a key with the CLI and send it, and check a `401`
  without one.
- Found while building and testing it:
  - The route walk caught `GET .../versions/{id}/content` without a role on the first run.
  - FastAPI 0.165 already traces requests, so the first version (a middleware with its own
    server spans) produced two server spans per request, the second one a fresh root; the
    middleware now only counts.
  - Running the worker against a local OTLP sink showed a `worker.tick` span every poll,
    burying the scans; ticks no longer get a span, each scan is its own trace, and an idle
    delivery poll leaves none.
  - The e2e script's first metric check assumed label order; it now matches labels in any
    order.

**Tests**

- New: `test_auth.py` (tokens and their hash, names, expiry, listing, revocation,
  `authenticate` for malformed, unknown, wrong-secret, revoked and expired tokens, the
  once-a-minute `last_used_at`, role ranks), `test_api_auth.py` (auth on by default; every
  `/v1` route but the collector declares the expected role, checked against the OpenAPI
  document; `401`/`403` and their failure counters; the actor rule with a key and with auth
  off; the open endpoints; `last_used_at`), `test_observability.py` (route-template labels
  and no site names; metrics off; scan, finding and CSP counters; the buffered gauges while
  the app runs; the server span continuing a `traceparent`; a `500` marked as an error; a
  scan's span tree; tracing off by default; providers with service name and sampler; the
  exporters), `test_cli_keys.py` (create, list, revoke, errors, the worker's metrics port
  and its tracer provider), plus metric and span checks in `test_webhooks.py` and
  `test_worker.py` and `--advertise` in `test_examples.py`. The rest of the suite runs
  with auth off (a conftest fixture) since it tests what is behind the check.
- Locally the new and touched test files pass against SQLite and PostgreSQL 16, the full
  suite passes against SQLite with Chromium, and ruff, ruff format and strict mypy are
  clean.
- Docker Hub is blocked in this sandbox, so the image and the Compose stack were not built
  here: the `e2e` job is their first real run. Before pushing, the same script ran against
  local processes (API, worker, fixture shop, receiver on PostgreSQL), and the API's and
  worker's traces were checked against a local OTLP sink, so everything but the containers
  themselves was exercised.

**Known limitations (deliberate for now)**

- Keys are bearer tokens: anyone holding one can use it until it expires or is revoked.
  There is no rate limit on failed attempts yet (they are counted), and no per-site
  scoping: a key sees every site.
- Metrics live in each process; several API processes behind a load balancer need each
  scraped (the usual Prometheus setup), and the CSP rate limit is still per process.
- A scan triggered with `run-now` and the worker's scan are separate traces; carrying the
  request's trace context through the database to the worker would link them.
- The image has no Chromium, so rendering needs a host install or an image built on top.

**Next (day 14):** finish. README polish with real output, Mermaid diagrams (including
auth and observability), a clean-clone check, threat model and limitations, and a "What
I'd do next" list; mark the project completed.

## Day 14 — 2026-12-04: finish

**Done**

- Clean-clone check: a fresh `git clone`, `uv sync`, `ruff check`, `ruff format --check`,
  strict `mypy` and the full suite against PostgreSQL 16 (1,249 passed, 6 skipped: Kafka
  and the browser tests, which need a broker and `SENTINEL_TEST_BROWSER`). Then the quick
  start on SQLite, as written: register the demo shop, baseline, authorize, compromise the
  analytics tag, get the `critical` finding (exit 5), explain it, verify the audit trail,
  export evidence (`--fail-on-gaps` exits 7 on the demo's real gaps) and verify the export
  against the database. Then `sentinel keys create` and `sentinel serve`: `401` without a
  key, the sites list with a reader key, `403` for a reader asking for a scan. Nothing in
  the README's commands needed fixing; the README's new "See it work" section is that run's
  output.
- `netguard.py`, the address guard promised on day 3: with `SENTINEL_BLOCK_PRIVATE_ADDRESSES`
  on, script downloads off a site's own origins and webhook deliveries refuse private,
  loopback, link-local, carrier-grade NAT, multicast, reserved and documentation addresses,
  and IPv4 addresses inside IPv6 (mapped, NAT64, 6to4, Teredo).
  - The check is a network backend under httpx, not a pre-check: it resolves the host once,
    requires every address to pass (a name with one public and one private address is
    refused), and connects to the checked address, so DNS rebinding can't swap the answer.
    TLS still gets the URL's host for SNI and certificate checks; a test with a local TLS
    server shows a matching name succeeds and a mismatched one fails verification while both
    connect to the same address.
  - Pages, and scripts on the site's own allowed origins, are exempt (the operator listed
    them), but a redirect off them goes through the guard. Exceptions are CIDRs in
    `SENTINEL_PRIVATE_ADDRESS_ALLOWLIST`, validated at startup.
  - A refused script is a `fetch_error` with the reason in the scan output and the stored
    fetch; a refused delivery records the reason and retries like any failure.
  - Off by default so the local demo (a CDN on `127.0.0.1`) keeps working; `compose.yaml`
    turns it on, and the e2e overlay lists Docker's private ranges as exceptions so the
    end-to-end job runs with the guard on, through the allowlist.
- README: a status line saying it is complete, a shorter summary, "See it work" (real
  output), a "How it works" section with the three loops, the component flowchart, a
  sequence diagram of a compromised vendor between scans through to the signed webhook, and
  a diagram of what each key role may do; the ER diagram is folded away. Every Mermaid
  diagram was rendered with `mmdc` to check it parses. New sections: "Threat model and
  limitations" and "What I'd do next".
- `docs/THREAT_MODEL.md`: assets, adversaries (a compromised vendor first), a
  trust-boundary diagram, and threats with their mitigations and what is left, grouped as
  evasion, content attacks on the sentinel, SSRF, forged reports and flooding, keys and the
  audit trail, and observability leaks; plus a short list for running it safely.

**Tests**

- New: `test_netguard.py` (public and non-public addresses, including embedded IPv4 and
  scoped IPv6; CIDR parsing; allowlist holes; resolution that checks every address, empty
  answers, resolver errors and timeouts; the backend connecting to the checked address and
  falling back to the next one; unix sockets refused; TLS name verification while
  connecting by address; script downloads with the guard, the site's own origins and a
  redirect off them; a scan that keeps first-party scripts and refuses the CDN's; a
  refused webhook delivery; the settings). `trustme` joins the dev dependencies for the
  TLS test.
- Locally: the full suite against SQLite and PostgreSQL 16 (1,293 passed, 6 skipped), the
  renderer tests against headless Chromium, and ruff, ruff format and strict mypy clean.
- Docker Hub is still blocked here, so the Compose change (the guard on, the e2e
  allowlist) is first exercised by CI's `e2e` job. The guard itself was run against the
  local demo: on, the CDN's two scripts are refused with the reason shown; with
  `127.0.0.0/8` allowed, they are fetched.

- CI: the first push of the day was cancelled on Python 3.12 by the check job's 15-minute
  timeout, in the last smoke step, with every earlier step green. Day 13's run had already
  taken 14m53s on 3.12, so the job had simply outgrown it; the timeout is now 25 minutes.

**Known limitations**

- The renderer's own subresource requests don't go through the guard, and webhook URLs are
  checked when delivered, not when registered.
- With the guard on, webhook deliveries ignore proxy environment variables (they connect
  directly); behind an egress proxy, enforce the rule at the proxy instead.
- The rest are in the README's "Threat model and limitations" and the threat model.

**Project complete.** 14 of 14 milestones shipped. What's next is in the README's "What
I'd do next".

## Maintenance (2026-12-08): the address guard covers the renderer and webhook registration

The "Guard the renderer's traffic … and check webhook URLs when they are registered" item
from "What I'd do next", which day 14's log listed as a known limitation.

**The gap.** With `SENTINEL_BLOCK_PRIVATE_ADDRESSES` on, script downloads and webhook
deliveries were guarded, but headless Chromium connected wherever the page told it to: a
script, `fetch()`, iframe or worker request aimed at `169.254.169.254` or an internal host
went straight out from the worker's network. Webhook URLs on loopback or private addresses
were accepted and only failed at delivery.

**What changed**

- With the guard on, the renderer makes the browser's requests itself. Every request
  (the page, scripts, `fetch()`, iframes, workers' requests, all routed at the context
  level) is fetched with httpx and handed back with `route.fulfill`. Hops on the site's own
  origins go straight out, as they do for the fetcher; every other hop goes through the
  guard's transport, which resolves, checks and connects to the checked address, so DNS
  rebinding can't get past it either. Refused requests are aborted, counted and listed on
  the render result, and the snapshot gets a warning naming them.
- The renderer follows redirects itself. My first version forwarded only the first hop
  and passed redirects back to the browser; the off-site test showed `/z.js` being fetched
  without going through the route, because Playwright doesn't route a redirect's next hop.
  That meant a first-party URL redirecting to a private address would have bypassed the
  guard. Now each hop is chosen and checked here (up to `SENTINEL_MAX_REDIRECTS`), 303 and
  POST-on-301/302 become GET, cookies and `Authorization` stay with the first origin, and a
  main-frame redirect off the allowlist fails the first navigation (with the existing
  "navigated off the allowlist" error) or leaves the page in place for a later one.
  Bodies are capped at `SENTINEL_MAX_SCRIPT_BYTES` and decoded before they're handed back.
- WebSockets to other origins are closed with the guard on (the guard can't carry them)
  and counted on the result.
- Webhooks: `create_webhook`/`update_webhook` (API, CLI) resolve a new URL's host through
  the guard and refuse a non-public address with a validation error (422, exit code 2)
  that names the address and the allowlist setting. Deliveries are still checked; a host
  that doesn't resolve yet is accepted for that reason. A URL with an out-of-range port is
  rejected up front.
- CI's rendering smoke step now also scans with the guard on and checks the warning.

**Checks**

- Against the local demo (SQLite, headless Chromium): guard off renders 4 extra scripts as
  before; guard on refuses the CDN loader on 127.0.0.1:8001 (`scripts_added` 2, warning
  `the address guard refused 1 request(s) the rendered page made to non-public addresses:
  http://127.0.0.1:8001/widgets/v1/loader.js`, the scanner's own download refused too);
  guard on with `127.0.0.0/8` allowed renders all 4 again.

**Known limitations**

- With the guard on, a redirected script's body reaches the browser under its first URL,
  so that URL is what's inventoried (the scanner's download follows the redirect anyway).
- `<link rel=preconnect>` hints can still open a bare TCP connection, and WebRTC isn't
  blocked. Both are in the README and the threat model.

## Maintenance (2026-12-09): signed evidence exports

The "Sign evidence exports" item from "What I'd do next", which the day 12 log and the
threat model listed as an open gap.

**The gap.** An export's digest catches an edited file, and its audit head lets
`evidence verify --against-db` catch a trail rebuilt since. Neither stops someone who can
rewrite the database *and* the stored exports: they rebuild the trail, export again, and
the new digest matches.

**What changed**

- New `signing.py`: Ed25519 keys (PKCS#8 PEM, optionally encrypted) and signatures, with
  the `cryptography` package as a runtime dependency. A signature records the algorithm,
  the raw public key and its id (32 hex digits of its SHA-256) and covers the export's
  canonical JSON without the `signature` member, so the digest is signed too. The digest
  itself now leaves out `signature`, so the same export has the same digest signed or not
  and older exports verify as before.
- `sentinel evidence keygen KEYFILE` writes the private key (mode 0600, created
  exclusively, encrypted when `SENTINEL_EVIDENCE_SIGNING_KEY_PASSPHRASE` is set) and
  `KEYFILE.pub`; it never overwrites either. `sentinel evidence public-key` prints a key's
  public half. Keys from `openssl genpkey -algorithm ed25519` (plain or `-aes256`) load too.
- `evidence export --signing-key PEM`, or `SENTINEL_EVIDENCE_SIGNING_KEY_FILE` for the CLI
  and `GET /v1/sites/{name}/evidence`, signs exports; the API loads the key when it
  starts and refuses to start if it can't. The Markdown report names the signing key (or
  says "not signed").
- `evidence verify` and `evidence render` check a signature whenever there is one. With
  `--public-key` (repeatable, for rotation) the export must be signed by one of those keys,
  matched on the whole key rather than the id: unsigned copies and copies signed by any
  other key fail. Without it, a signature is only reported as intact, and the output says
  to give `--public-key`. `--json` output gains a `signature` member.
- CI's evidence smoke step signs an export, verifies it against the public key and the
  database, checks that a forged copy (re-digested and re-signed with another key) and a
  stripped copy pass without a key but fail with it, and verifies a signed API export.

**Checks**

- Against the local demo (SQLite, the fixture shop after the vendor compromise): the
  keygen → signed export → verify flow, the forged and stripped copies, and a signed API
  export; the README's console blocks are that run's output. An `openssl genpkey` key
  (plain and encrypted) signs and verifies the same way.

**Known limitations**

- A key on the API host is only as safe as that host; sign from a separate job when the
  API's operators are among those you guard against.
- No trusted timestamps or transparency log: a stolen key can sign back-dated exports.
  Both are in the threat model.

## Maintenance (2026-12-11): webhook URLs and secrets encrypted at rest

From "What I'd do next": encrypt webhook secrets at rest. A signing secret is an HMAC key,
so unlike an API key it can't be stored as a hash; the worker needs the key itself. The
URL needed the same treatment, because a Slack incoming webhook URL is a credential on its
own. Until now both sat in the `webhooks` table as given, so a backup, a replica or
read-only database access handed them over.

**What changed**

- New `sealing.py`: a keyring of AES-256-GCM keys (`ID=BASE64`, 32 bytes each). The first
  key seals; the others only open, for rotation. A sealed value is
  `sealed:v1:<key id>:<base64url(nonce ‖ ciphertext ‖ tag)>` with a random 96-bit nonce,
  and its authenticated data names the row and field (`webhook/<id>/url`), so a value
  copied into another webhook or field doesn't open. Plaintext values (rows written
  before a keyring) are returned as is. Error messages name key ids, never key material:
  a keyring entry missing its id would otherwise have echoed the key itself, which a test
  caught on the first run.
- Settings `SENTINEL_WEBHOOK_KEYS` and `SENTINEL_WEBHOOK_KEYS_FILE` (not both; empty counts
  as unset, so Compose can pass `${SENTINEL_WEBHOOK_KEYS:-}` through). They're parsed when
  the API, the worker or a CLI command starts, not in the settings validator, because
  pydantic's validation errors print the input and would have shown the keys.
- `webhooks.py`: create, update and rotate seal with the keyring; `credentials()` opens a
  webhook's URL and secret; `StoredCredentials` says how they're stored and, if they can't
  be opened, why. The dispatcher opens them when it claims a delivery. If it can't (no
  keyring, or the key was removed), nothing is sent: the attempt is recorded as a
  retryable failure with the reason, so it goes out once the keyring is back and fails
  for good after `max_attempts` like any other failure.
- `sentinel webhooks keygen [--key-id]` prints a keyring entry. `sentinel webhooks reseal`
  seals plaintext rows and moves rows under an older key to the first one (`rewrapped`);
  `--dry-run` reports, `--check` exits 8 while anything isn't stored as wanted, and
  `--plaintext` decrypts everything. Rows it can't open are reported and left alone
  (exit 1). It locks the rows it reads, so it can't race a rotate.
- `webhooks list`/`add`/`update`, `GET /v1/webhooks` and the create, update and rotate
  responses show `encrypted`, `key_ids` and `credentials_error`. A webhook whose
  credentials can't be opened is still listed, with `url: null`.
- Migration 0012 makes `webhooks.url` and `webhooks.secret` TEXT (a sealed value is longer
  than the plaintext). Its downgrade leaves them TEXT and logs a warning when rows are
  still sealed, pointing at `reseal --plaintext`. My first version refused to downgrade
  instead, but that also blocked `db downgrade base`, which drops the table anyway (the
  test fixtures and CI's smoke steps do exactly that).
- Compose passes `SENTINEL_WEBHOOK_KEYS` through. The e2e script generates a throwaway key,
  checks the API's `encrypted`/`key_ids`, and reads the row from PostgreSQL to check it
  holds only `sealed:v1:e2e:` values with neither the URL nor the secret in it; the
  signed alert still has to arrive. CI's worker smoke step adds a webhook before the
  keyring, expects `reseal --check` to exit 8, reseals, then runs a worker without the key
  (retried with the reason, nothing sent) and one with it (delivered and verified).
- README: a new "Encrypt webhook URLs and secrets at rest" section with real output,
  two settings, the API table and the limitation line. Threat model: the secrets asset,
  a new row for reading credentials from a database copy, and a hardening step. The item
  is replaced in "What I'd do next" by what is left of it: a KMS for the keyring.

**Checks**

- Locally on SQLite + PostgreSQL 16: 1,373 passed, 12 skipped (the headless-browser and
  one SQLite-only skip; this sandbox's Chromium build doesn't match Playwright's, and
  rendering is untouched). The new and changed modules have 100% line and branch
  coverage; ruff, ruff format, strict mypy and `uv build` are clean.
- Ran against PostgreSQL by hand: keygen → add (encrypted) next to a plaintext webhook →
  `reseal --check` exit 8 → reseal → `psql` shows only ciphertext. Then a worker without
  the keyring (retried, reason recorded), with it (the example receiver verified the
  signature), a rotation to a second key (`rewrapped`), the old key dropped and another
  verified delivery. The README's console block is that run's output.
- CI's changed smoke step ran locally against PostgreSQL. Docker isn't available here, so
  the e2e change runs for the first time in CI.

**Known limitations**

- Off unless a keyring is set; rows written before it stay plaintext until `reseal`.
- The API and worker hosts hold both the database and the keyring, so this protects copies
  of the database, not a compromised host.
- A value is bound to its row and field, not to a version: someone who can write the
  database can put back an older sealed URL of the same webhook.
- No KMS yet (Vault Transit or a cloud KMS wrapping a data key); that's the item left in
  "What I'd do next".

## Maintenance (2026-12-13): site-scoped API keys and a failed-attempt throttle

From "What I'd do next": scope keys to sites and rate-limit failed authentication. Every
key reached every site, so a team that owns one storefront needed a key that could also
read (and, as an admin, change) every other one. And failed attempts were only counted in
a metric: a client could send bad keys as fast as it liked, each costing a database
lookup.

**What changed**

- `ratelimit.FailureThrottle`: a token bucket per client address that is only charged when
  an attempt fails, checked before the key is looked up. Once an address has used up
  `SENTINEL_AUTH_FAILURE_BURST` (default 20; 0 turns it off) it gets `429` with
  `Retry-After` until `SENTINEL_AUTH_FAILURES_PER_MINUTE` (default 4) gives attempts back.
  Malformed, unknown, revoked and expired keys count; a request without a key (a
  misconfigured client) and a valid key without the role don't. It tracks at most
  `SENTINEL_AUTH_FAILURE_MAX_CLIENTS` addresses, dropping refilled buckets first and then
  the longest idle, since an attacker can pick addresses from a large range. New
  `throttled` reason on `sentinel_auth_failures_total`.
- Site scopes: `api_keys.site_scoped` plus an `api_key_sites` join table (migration 0013).
  A flag and not "no rows means every site", so a key whose sites are all deleted reaches
  nothing; a re-created site of the same name has a new id and isn't reached either. The
  downgrade revokes scoped keys before dropping the flag, since they would otherwise reach
  every site.
- Enforcement lives in the key dependency, which knows the route template:
  `/v1/sites/{name}/…` is checked by name (another site is a `404` with the same body as a
  missing one); the routes in `SITE_FILTERED` (the sites, schedules and alerts lists, and
  scans and findings by id, including acknowledge/resolve/reopen and explain) filter or
  check by the object's site in the handler, before anything changes; every other route
  is `403` for a scoped key. So a new cross-site route is closed to scoped keys by default.
  `outbox.list_events` takes `site_ids` so the alerts list filters in SQL.
- CLI: `keys create --site` (repeatable), `keys scope NAME --site …` / `--all-sites`, and
  `keys list`/`create`/`revoke` show the sites (`sites` in JSON: null for every site).
- The e2e script adds a second site and a key scoped to the first, and checks the lists,
  a `404` for the other site and a `403` for the ingest status.
- README: two design bullets, the API walkthrough with real output, three settings, the
  limitation line and "What I'd do next" (the item is done; what's left is OIDC for
  people and a shared store for both limits). Threat model rows and hardening updated.

**Checks**

- A test walks every route that isn't under `/v1/sites/{name}` or in `SITE_FILTERED` and
  calls it with a scoped admin key: all `403`. Another scans a second site through the API
  and checks the scoped key gets `404` for its scan, finding and every action on them
  (and that the finding stays open), filtered lists, and the new scope after
  `set_key_sites`.
- Locally on SQLite + PostgreSQL 16: 1,403 passed, 12 skipped (the headless-browser tests,
  the Kafka broker test and one SQLite-only skip; rendering and Kafka are untouched). Every
  new and changed module has 100% line and branch coverage; ruff, ruff format, strict mypy
  and `uv build` are clean.
- The README's console blocks are a real run against PostgreSQL 16 (`serve` with
  `SENTINEL_AUTH_FAILURE_BURST=5`). Docker isn't available here, so the e2e change runs for
  the first time in CI.

**Known limitations**

- Both limits are per API process; replicas don't share counts.
- The throttle counts per address: many addresses get many tries (harmless against 256-bit
  secrets, but still load). Behind a proxy it needs uvicorn's `FORWARDED_ALLOW_IPS`, or all
  clients share the proxy's address and one noisy client throttles everyone.
- Scopes are per site, not per page or script, and can only be set from the CLI.

## Maintenance (2026-12-15): rate limits shared between API replicas

From "What I'd do next": a shared store for the limits. The CSP report budget and the
failed-attempt throttle were token buckets in each API process, so with N replicas behind
a load balancer a site could send N times its budget and an address could try N times as
many bad keys. A real run with two replicas showed it: 12 of 12 reports accepted against a
burst of 10, and 7 of 7 bad keys answered `401` against a burst of 5.

**What changed**

- `SENTINEL_LIMIT_STORE=database` (default `memory`, which keeps today's behaviour) moves
  both limits into `rate_limit_buckets` (migration 0014): `(scope, key)`, tokens, last
  update and the time the bucket is full again, all in seconds on the database's clock
  (`clock_timestamp()` on PostgreSQL, `julianday('now')` on SQLite), so replicas whose
  clocks drift still refill a bucket at one rate. Each change locks the row
  (`SELECT … FOR UPDATE`, created with `ON CONFLICT DO NOTHING` when missing).
- The CSP collector leases tokens (`limitstore.SharedRateLimiter`): it takes up to
  `SENTINEL_CSP_LIMIT_LEASE` (default 10, capped at the burst) from the site's bucket in
  one round trip and spends them locally. Tokens leave the shared bucket before they're
  spent, so the replicas together never accept more than the limit; at most a lease per
  site per replica sits unspent. Local bookkeeping only changes between awaits, so
  concurrent requests can't spend one token twice.
- The throttle (`limitstore.SharedFailureThrottle`) writes each failure through and keeps
  what it last read or wrote per address for `SENTINEL_LIMIT_SYNC_SECONDS` (default 1),
  refilling it on its own clock meanwhile. A throttled address is still refused before
  any key lookup, and neither a working client nor a flood costs more than one
  primary-key read per sync interval per replica. The trade-off: each replica may allow
  one extra attempt per interval.
- If the database can't be reached, each replica falls back to its own in-process
  bucket, logs once on the way down and once on the way back, and counts
  `sentinel_limit_store_errors_total{limit}`. The limits weaken to the default instead of
  switching off.
- The in-process `RateLimiter` and `FailureThrottle` methods became coroutines behind two
  small protocols (`ReportLimiter`, `AttemptThrottle`), so the collector and the key check
  don't care which store they have.
- Rows exist only while a bucket isn't full. The worker deletes full ones on each tick
  (`limits_pruned` in `--json` tick output, only with the database store), and the CLI
  gets `sentinel limits list [--scope] [--json]`, `limits clear SCOPE KEY` (let an address
  you've fixed back in) and `limits prune`.
- README: a design note, a walkthrough with real output from two replicas (default and
  shared), three settings, the layout, the limitation line and "What I'd do next" (the
  item is done). Threat model rows and the hardening advice updated.

**Checks**

- `tests/test_limitstore.py` (53 tests on SQLite and PostgreSQL 16): the bucket operations
  with a test clock and with the database's own clock; leases and refusals that take
  nothing; three replicas sharing a burst of 20 out of 60 requests; 80 concurrent
  requests on two limiters never overspending (row locks, PostgreSQL); the sync interval
  in both directions, including `limits clear` taking effect at the next read; bounded
  memory; the fallback with its log lines and metric; two FastAPI apps sharing one CSP
  budget and one throttle; the worker's pruning; the CLI.
- Real run: two `sentinel serve` processes on PostgreSQL 16, first with the default store
  (12/12 reports, 7/7 bad keys through), then shared (10 reports accepted between them,
  the address throttled on the seventh attempt, `limits clear` letting a valid key back
  in). The output is in the README.

**Known limitations**

- Shared limits cost a round trip per lease on the collector and up to one read per
  address per second per replica on authenticated requests.
- Each replica may allow one extra failed attempt per sync interval, and leased CSP tokens
  stay with the replica that leased them.
- It's meant for PostgreSQL. SQLite works, but it is one file and has one writer, so there
  is nothing to share.

## Maintenance (2026-12-17): catch scripts that cloak

From "What I'd do next": catch cloaking. A skimmer that cloaks serves its payload only to
what looks like a shopper's browser and clean code to everything else. The scanner hashed
only what its own fetcher downloaded, so it couldn't see one, even on rendered pages: the
headless browser ran the payload, but nobody looked at the bytes it received.

**What changed**

- The renderer keeps the body of every script the main frame downloaded (`2xx`, decoded),
  under the URL the page asked for (redirects followed back to it, fragment dropped),
  from Playwright's response events, with or without the address guard. Each body is
  capped by `SENTINEL_MAX_SCRIPT_BYTES` and each page by 32 MiB; what doesn't fit is
  counted. The fake renderer takes canned bodies.
- `cloaking.check_bodies` compares each with the fetcher's body for the same URL: `match`;
  otherwise one more download, then `differs` (the fetcher got its first body again),
  `volatile` (it didn't: the script changes on every request) or `unchecked` (the second
  download failed, or there was no fetcher body). Migration 0015 records the outcome, the
  browser's SHA-384 and, for `differs`, the version on each `script_fetches` row; the CLI
  (`browser vs fetcher: …` and a warning), `scan show --json` and the API show them, and
  `sentinel_render_checks_total{outcome}` counts them.
- A body that `differs` is recorded as a version the script serves (a pinned approval goes
  back to `pending`; it isn't counted as a change of the script) and raises the new
  `script.cloaked` finding instead of `script.changed`: the diff from the fetcher's body to
  the browser's, the heuristics' verdicts on the browser's, `medium` by default, `high` with
  hosts only the browser's body references, `low` when only comments or whitespace differ,
  one step up on a payment page. It is raised on a page's first scan too, not again while
  a finding for the same body is open or acknowledged, and never for an approved body (a
  vendor that serves builds by user agent on purpose is accepted by approving the script).
- The built-in explainer and `findings show` describe it. The fixture CDN can simulate
  cloaking: a `NAME.browser.js` next to `NAME.js` is served instead of it to browsers only.
- README: the Features row, the loop and diagram in "How it works", a walkthrough with real
  output, the layout, the limitation line and "What I'd do next" (the item now asks only
  for more vantage points). The threat model row is updated.

**Checks**

- `tests/test_cloaking.py` (SQLite and PostgreSQL 16): match; differs with the finding, its
  versions and the explainer; one finding while open or acknowledged, again after
  resolving, none after approving; cloaking and a real change in the same scan (two
  findings, the change measured on the fetcher's body); volatile; a failed second download
  and a fetcher that got no body (unchecked); whitespace only; sites that don't render; the
  CLI and API. A real Chromium test: a CDN that serves the skimmer only to `Mozilla/` user
  agents is caught as `critical` on a payment page, with one browser download and two
  fetcher downloads.
- `tests/test_render.py`: real Chromium keeps decoded bodies under the first URL of a
  redirect, without the fragment, and skips a `404` and an iframe's scripts; the per-body
  and per-page limits; bodies handed over by the address guard.
- Real run against the fixture shop and CDN with headless Chromium: five scripts matched;
  after dropping a skimmed `chat-ui.browser.js` on the CDN, `4 match, 1 differs` and a
  `high` `script.cloaked` finding whose diff shows the card skimmer, while the scanner's
  view reported `0 scripts changed`. The next scan recorded `differs` without a second
  finding; after removing the file, `5 match` again. The output is in the README.

**Known limitations**

- Only rendered pages are checked, and the browser and the fetcher run from the same
  network location on the same schedule, so cloaking keyed on address, region, first visit
  or time of day isn't caught.
- The fetcher downloads scripts after the browser rendered the pages; a release between
  the two can show up as `differs` once.
- `--fail-on` gates on the findings a scan raises, so while a `script.cloaked` finding is
  open, later scans that still see the difference don't fail the gate again (the same rule
  as for changes).

## Maintenance (2026-12-19): people sign in with their identity provider

From "What I'd do next": OIDC for people. The audit trail is the evidence that somebody
approved a script, but the only actor the API knew was a key's name. A team sharing a key
showed up as one name, and access ended when somebody remembered to revoke the key, not
when the person left.

**What changed**

- With `SENTINEL_OIDC_ISSUER`, `SENTINEL_OIDC_AUDIENCE` and `SENTINEL_OIDC_ROLE_MAP` set,
  the API accepts that issuer's JWTs next to API keys (`oidc.py`). Off by default; keys
  work exactly as before. Half-configured settings stop the API with the reason.
- Checks: asymmetric algorithms only and matched to the key's type, `iss`, `aud`, `exp` and
  `sub` required, 30 seconds of leeway, no logout tokens, no RSA keys under 2048 bits. The
  JWT handling is PyJWT's (a new dependency, on the `cryptography` the project already
  uses); fetching the keys is ours, since PyJWT's client is synchronous.
- Keys come from the discovery document or `SENTINEL_OIDC_JWKS_URL`, cached for five
  minutes. An unknown key id refetches them at most once per 30 seconds, and concurrent
  requests share one fetch. While the issuer is down, cached keys serve for up to an hour,
  then tokens get `503`; API keys are unaffected.
- Groups map to roles on every site or one (`operator@shop=shop-team`), and a person holds
  all the roles their groups give. Each request works out where the person holds the role
  its endpoint needs and reuses the site-scope rules of scoped keys. One difference: a site
  they may read but not change answers `403` with the missing role, not `404`.
- The actor is `oidc:` plus a claim (`email`, unless it is marked unverified). Key names
  can't contain a colon, so neither can pass for the other.
- Refused tokens count towards the failed-attempt throttle only when the signature doesn't
  hold. New `sentinel_auth_failures_total` reasons: `claims` and `unavailable`.
- `sentinel oidc check [--token-file FILE|-]` fetches the keys with the API's settings and
  shows who a token names and which roles it gives.
- `examples/oidc_issuer.py`, a toy issuer for the tests, CI and the README walkthrough.
  Compose passes the settings through. README, configuration and threat model updated.

**Checks**

- `tests/test_oidc.py`: forged tokens (`none`, the public key as an HMAC secret, a
  stripped or altered signature, another key under a published id, another issuer), tokens
  that don't fit, rotation, withdrawal, 50 made-up key ids causing one fetch, 20 requests
  at once sharing one, outages, broken providers and unusable keys, then per-site roles,
  the audit trail and the throttle through the API on SQLite and PostgreSQL, and the CLI
  against the example issuer.
- Real run: `sentinel serve` on PostgreSQL 16 with the example issuer, including a key
  rotation and the issuer going away. The output is in the README. A new CI step repeats
  the main part.

**Known limitations**

- Tokens are checked, not revoked: a person keeps their access until the token expires, so
  lifetimes should be short.
- There is no login flow; a proxy or the provider's CLI gets the token. A browser sign-in
  belongs with the triage UI.
- It was tested against the example issuer and fake providers, not against a hosted
  identity provider.

## Maintenance (2026-12-21): the test suite runs in a fraction of the time

CI's check job had grown to about 21 of its 25-minute limit, 16 minutes of it in pytest,
so the next feature would have pushed it over.

**Where the time went**

- A local run with `--durations=0` (SQLite, PostgreSQL 16 and headless Chromium, no
  coverage) took 430 s, and 300 s of that was fixture setup: every test that asked for a
  database ran all fifteen migrations, and on PostgreSQL a full downgrade to `base` first.

**What changed**

- `tests/testdb.py`: SQLite is migrated once per process into a template file that each test
  copies with SQLite's backup API. PostgreSQL is migrated once into the process's database
  and truncated between tests (`TRUNCATE … RESTART IDENTITY CASCADE`, with a 10 s lock
  timeout so a leaked connection fails a test instead of hanging it). If a test leaves the
  schema off the head revision, as the migration tests can, the schema is dropped and
  rebuilt before the next test. The migrations keep their own tests in `test_migrations.py`.
- Under pytest-xdist each worker uses its own database next to the configured one
  (`sentinel_gw0`, `sentinel_gw1`, …), created on first use. CI runs `pytest -n auto`.
- New dev dependency: `pytest-xdist`. The README's development section says how to run it.

**Measured**

- Locally on 2 cores: 430 s before, 147 s with the new fixtures (setup 300 s → 27 s),
  83–86 s with `-n 2`, 136 s with `-n 2` and coverage. Every run passed (1,562 passed,
  2 skipped; the Kafka test needs a broker).
- CI on 03cb780: the test step took 2:04 (3.12) and 1:43 (3.13) on 4 workers, down from
  about 16 minutes. The check jobs finished in about 6 minutes instead of 21. 1,563 passed,
  1 skipped, coverage 99.84%, gate 95%.

**Left as is**

- The smoke steps after the tests take about 3 minutes; they start real servers and are
  worth their time.

## Maintenance (2026-12-23): a triage page for the people who decide

From "What I'd do next": a small triage UI over the API. Approvals and findings are the
human half of 6.4.3 and 11.6.1, but the only ways to make them were the CLI and raw API
calls, and the people who approve scripts (a payments lead, a security reviewer) are often
not the ones with a terminal on the host.

**What changed**

- `/triage` (`triage_ui/`): three static files served by the API, no build step, no new
  runtime dependency, on by default and off with `SENTINEL_TRIAGE_UI_ENABLED=false`. It
  signs in with an API key or a person's token and calls `/v1` like any client, so it has
  no access of its own and the audit trail names whoever's key or token it holds.
- Tabs: *Approvals* (pending scripts, their hashes, why they are pending, the heuristics'
  verdicts on the current body, their unresolved findings; approve with a justification and
  scope, reject with a reason), *Findings* (worst first, filtered by status and severity;
  severity reasons, verdicts, new hosts and URLs, the token diff; acknowledge, resolve with
  a required note, reopen, explain), *Inventory* and *Evidence* (the checks, digest,
  signature and audit-trail state, and downloads; the JSON is saved exactly as served so
  it still verifies). The address names the site, tab and finding, so a finding can be
  linked.
- What it shows is hostile, so the page builds no HTML from data and makes no links from
  locators. The CSP allows scripts, styles and requests from the page's origin only, no
  inline code or framing, and trusted types with no policy. Each view load carries a
  generation number, so a slow answer never draws over a newer one.
- The key stays in memory unless *Keep for this tab* is ticked (then `sessionStorage`).
- README section with a real screenshot, API and configuration rows, threat model rows.
  The CI e2e job checks that the image serves the page with its policy.

**Checks**

- `tests/test_triage_page.py` (19 tests): headers, ETags and the page's lack of inline code;
  no HTML sinks or absolute API paths in the script; turning it off; serving it grants
  nothing. In real Chromium against a live API on SQLite with keys on: a wrong key, an
  admin rejecting and approving (checked in the API and the audit trail), a reader refused
  by the API with the reason shown, a finding worked from open to resolved and reopened by
  link after a reload, the evidence downloads verifying, and a held response arriving late
  and being dropped. A skimmer in the fixture carries `</pre><img src=x onerror=…>`; the
  test checks it is shown as text and no image or handler appears.
- One real bug before pushing: the screenshot showed the Approvals tab under the Findings
  tab. `display: grid` on the tab overrode `[hidden]`. Fixed in the stylesheet; the test
  now checks only one tab is visible, and fails without the fix.
- Real run: the README's demo (fixture shop, compromised analytics tag) on SQLite, an
  admin key, `sentinel serve`, and the page in headless Chromium at desktop and phone
  widths. The README screenshot is from that run.

**Known limitations**

- No sign-in flow: a key or a token is pasted. An OpenID Connect code flow with PKCE is now
  the "What I'd do next" item.
- The page doesn't know the caller's role, so it offers every action and shows the API's
  `403` when one isn't allowed.

## Maintenance (2026-12-25): signing in on the triage page

From "What I'd do next": an OpenID Connect sign-in on the triage page, so people don't
paste tokens, and a page that shows who they are and hides what their role can't do.

**What changed**

- `GET /v1/whoami` (`api/identity.py`): the caller's actor, kind (`api_key`, `person`,
  `anonymous`), every role held per site and when the key or token expires. It needs the
  reader role and is site-filtered, so a scoped key or a person sees only their own grants.
  `Principal` now carries the grants and the expiry.
- The page reads it at sign-in, shows who is signed in, and replaces the approval controls
  (admin) and the finding status actions (operator) with a note naming the role needed.
  Against an API without the endpoint it offers everything, as before.
- Sign-in through the provider (`oidc_login.py`, `SENTINEL_TRIAGE_OIDC_*`): the
  authorization code flow with PKCE. `GET /triage/config` tells the page where to send
  people. The page keeps the verifier, state and nonce in the tab's `sessionStorage`, checks
  the state on the way back, and takes the code out of the address at once.
  `POST /triage/token` exchanges the code at the provider's token endpoint (HTTP Basic for
  a confidential client) and checks the token with the API's own verifier, plus the nonce
  for an ID token. Only then does it hand the token back (`no-store`, no refresh token, no
  cookie). Refused codes count against the API key throttle. A new metric,
  `sentinel_triage_sign_ins_total{outcome}`, counts sign-ins. Settings that can't work
  together stop the API at startup, for example an ID token whose client id isn't an
  accepted audience. The page signs out by itself when the token expires.
- The toy issuer gained `/authorize` (a form that asks who to be) and the code grant with
  PKCE checks. Compose passes the new settings through. The CI identity-provider smoke
  step now runs the code flow with curl and openssl and checks the token on `/v1/whoami`.
- Fetching the issuer's documents moved into helpers in `oidc.py`, shared by the key set
  and the login client.

**Checks**

- `tests/test_api_whoami.py`: keys of each role, an expiring key, a scoped key, auth off,
  a person's per-site grants, a person without roles.
- `tests/test_triage_sign_in.py` (48 cases): settings that can't work, the page's
  configuration (off, on, a configured redirect URL, the provider down), and the exchange
  against the real toy issuer: success with the token working on the API, a reused code, a
  wrong verifier, a wrong nonce, no role, bad requests, JSON only, the throttle, access
  tokens. Against a scripted provider: Basic client authentication with escaping, answers
  without the token, unacceptable or malformed tokens, sanitized provider errors, 5xx,
  unreachable, oversized answers, unsafe endpoints.
- Browser tests (real Chromium): a reader and an operator see only what their role allows,
  and an API without `/v1/whoami` falls back to the old behaviour. A person signs in through
  the toy issuer, comes back to the tab their link named with the code gone from the
  address, approves a script under their own name, and is signed out when the token
  expires (with a fake clock). A provider-scoped operator sees the findings actions but not
  approvals. A cancelled sign-in, a planted `?code=` link (never exchanged) and groups with
  no role are each refused with a clear notice.
- Locally (2 workers, SQLite + PostgreSQL 16 + Chromium): 1,647 passed, 2 skipped, 99%
  coverage. ruff, format, strict mypy and build are clean. The CI smoke step was run
  locally against PostgreSQL and passed.
- Real run: the demo site on SQLite, the toy issuer and `sentinel serve`, in headless
  Chromium. Bob (`engineering`, `shop-team`) signed in and saw "operator on demo" and the
  approval note. Alice (`sec-admins`) signed in and approved a script, recorded as
  `oidc:alice@example.com`. The README screenshot is from that run.

**Known limitations**

- A sign-in lasts as long as the token; there is no refresh. A server-side session holding
  the refresh token is the new "What I'd do next" item.
- Tested against the toy issuer only, not against a hosted provider.
- The page's role view is fixed at sign-in; a role changed at the provider shows at the
  next sign-in (the API checks the token on every request either way).

## Maintenance (2026-12-27): the webhook keyring wrapped by Vault Transit

From "What I'd do next": a KMS for the webhook keyring. The keys that seal webhook URLs
and secrets lived in the environment or a mounted file, so the deployment's configuration
plus a database backup opened every credential.

**What changed**

- `kms.py`: a Vault (or OpenBao) Transit client over httpx. `unwrap` (`decrypt`, and the
  result must be a 32-byte key), `wrap` (`encrypt`), `rewrap`, `new_data_key`
  (`datakey/wrapped`, so the plain key never leaves Vault) and `latest_version` (read the
  key). Errors name the operation, the key and Vault's own message, never the token.
  HTTPS only, except to localhost; proxy variables are ignored; a private CA can be given.
- Keyring entries can be `ID=vault:v1:…`. `Keyring.parse` hands such an entry (any value
  with a `:`, which base64 never has) to an `unwrap` callback and keeps the wrapped text
  next to the key, so it can be reported and re-wrapped. A duplicate id now stops parsing
  before anything is sent to Vault. `Keyring`'s repr no longer includes the keys.
- `Settings.vault_transit()` and `SENTINEL_VAULT_*` (address, Transit key and mount, token
  or token file, namespace, CA bundle, timeout). A half-configured Vault fails at startup
  even when nothing is wrapped. `webhook_keyring()` unwraps each wrapped entry once; the
  API, the worker and the CLI already build the keyring at startup, so a refused or
  unreachable Vault stops them with the reason (exit 2).
- CLI: `webhooks keygen --wrap`, `webhooks wrap-keys` (wraps plain entries, re-wraps
  entries under an older Transit version, prints the keyring in the same order; `--check`
  exits 8 if anything would change) and `webhooks keyring` (each key's role and how it is
  stored; `--check` exits 8 while an entry is plain or behind).
- `examples/vault_transit.py`: a toy Transit engine (versioned AES-256-GCM keys, Vault's
  JSON shapes, one static token) for the demo and the tests.
- CI: a `hashicorp/vault:1.18` dev-mode service. The Transit tests run against it, and a
  new smoke step seals a webhook with a plain key, wraps the keyring, adds a Vault-generated
  key and reseals, rotates the Transit key and re-wraps, starts the API with the wrapped
  keyring and reads the webhook's URL, then checks that `serve` and `worker` refuse to start
  with a revoked token.
- Compose passes the `SENTINEL_VAULT_*` settings through. README section with real output
  (against the toy engine), settings table, threat model row.

**Tests**

- `tests/test_kms.py` (52 cases): ciphertext and address rules, the config checks, the
  client against the toy engine (wrap, unwrap, rotate and rewrap, a wrapped data key,
  refusals without the token in the message, wrong-length or foreign ciphertext, an
  unreachable Vault), scripted answers it can't use (no data, non-base64, redirects, long
  or multi-line error lists), the headers and paths it sends, settings (half-configured,
  token file), keyrings that mix plain and wrapped entries and still open what the plain key sealed,
  one Vault request per wrapped key, the API refusing to start with a revoked token, and
  the three CLI commands through a Transit key rotation. Two of them run the same steps
  against real Vault when `SENTINEL_TEST_VAULT_ADDR` is set (CI).
- The first CI run against real Vault (1.18, dev mode) passed, and its log showed Vault
  folding a revoked token's refusal into a multi-line "2 errors occurred" string. The
  client now puts that on one line (`HTTP 403: permission denied; invalid token`).
- Locally (2 workers, SQLite + PostgreSQL 16, no Vault): 1,673 passed, 28 skipped (browser
  and Vault tests), 98% coverage. ruff, format, strict mypy and build are clean. The new
  CI smoke step was run locally against the toy engine and passed.
- Real run: the README's walk-through, against the toy engine and SQLite.

**Known limitations**

- Token authentication only (a static token or the Vault agent's sink file). Vault's
  Kubernetes or AppRole login and cloud KMS (AWS, Google) are the new "What I'd do next"
  item.
- The keys are unwrapped at startup and held in memory; a token revoked later doesn't stop
  a running process, only the next start.
- The wrapped key isn't bound to its key id (Transit's associated data isn't used). A
  relabelled entry just fails to open the rows sealed under its real id.

## Maintenance (2026-12-29): log in to Vault with AppRole or Kubernetes

Waiting for flag-janitor's repository, so another maintenance day. decision-gate had
yesterday; today went to script-sentinel. I took half of "Cloud KMS and Vault auth methods
for the wrapped keyring" from "What I'd do next": the Vault logins. Cloud KMS stays on the
list.

**The gap.** The wrapped keyring needed a Vault token in the environment or the agent's
sink file: one more long-lived secret, readable from the same places the keyring used to
be. And `serve` and `worker` opened the keyring twice at startup (once to fail cleanly,
once in the app), so they asked Vault twice.

**What shipped**

- `SENTINEL_VAULT_AUTH_METHOD`: `token` (the default, unchanged), `approle` (role ID plus
  a secret ID from `SENTINEL_VAULT_SECRET_ID` or `SENTINEL_VAULT_SECRET_ID_FILE`) or
  `kubernetes` (a Vault role and the service account token file). `SENTINEL_VAULT_AUTH_MOUNT`
  names a mount other than the method's own. Namespace and CA settings apply to the login.
- `kms.VaultLogin` and a lazy login in `VaultTransit`: it logs in on the first request that
  needs a token, once, and on close revokes that token with `auth/token/revoke-self`. A
  token that was given is never revoked. A failed revoke is tolerated (the keys are already
  in memory and the token still has its TTL) and reported on `VaultTransit.revoked`.
- One login per process: `create_app(webhook_keyring=…)` and `build_worker(keyring=…)` take
  the keyring `serve` and `worker` already opened, and `webhooks keyring` reads the Transit
  version over the same client. A secret ID limited in uses is spent once per start. A
  keyring with no wrapped entries never logs in.
- Settings that can't work together stop startup with exit 2: a login method plus a token,
  AppRole without a secret ID, both secret ID settings, a role setting for the other
  method, an unknown method, an unreadable or empty token file. A refused login names the
  method and mount (`Vault refused the AppRole login at auth/approle: HTTP 400: invalid
  role or secret ID`), never the secret.
- `examples/vault_transit.py` gained `--approle ROLE_ID=SECRET_ID` and `--kubernetes
  ROLE=TOKEN_FILE`, the two login endpoints and `revoke-self`, and prints each login and
  revocation when run from the command line.
- CI's Vault smoke step now also enables AppRole on real Vault with a decrypt-only policy,
  runs `worker --once` and `serve` with the secret ID from a file, reads a webhook's URL,
  checks that the number of tokens in Vault is back where it started (each process revoked
  its own), and that a wrong secret ID stops startup without echoing it.
- README section with real output (toy engine), settings rows, Compose pass-through, threat
  model rows.

**Tests**

- `tests/test_vault_login.py` (52 cases): the login's validation and repr, token-or-login,
  AppRole and Kubernetes against the toy engine (one lazy login, revoked on close, the
  revoked token refused), a given token left alone, refused logins without the secret in
  the message, the requests a login sends (no token header, namespace, custom mount, the
  issued token on later requests), answers without a token, an unreachable login, failed
  revokes, every settings combination above, the keyring and the API and worker taking a
  keyring already opened, and the CLI logging in once per command. One test runs a real
  AppRole with a decrypt-only policy and checks the token is gone afterwards (CI only).
- Locally (SQLite + PostgreSQL 16, no Vault): 1,724 passed, 29 skipped (browser and Vault
  tests), 98% coverage. ruff, format, strict mypy and build are clean. The real-Vault test
  and the new smoke lines run in CI only: no Vault binary or image is reachable from where
  this was built.
- Real run: the README walkthrough, against the toy engine and SQLite.

**Known limitations**

- Kubernetes auth is tested against the toy engine and scripted answers only; CI has no
  cluster for Vault to review a service account token with.
- Response-wrapped secret IDs (`wrap_ttl`) aren't unwrapped; mount the plain secret ID, or
  use the Vault agent and `SENTINEL_VAULT_TOKEN_FILE`.
- Cloud KMS (AWS, Google) is still the "What I'd do next" item.


## Maintenance (2026-12-31): the webhook keyring wrapped by AWS KMS

Waiting for flag-janitor's repository, so another maintenance day. decision-gate had
yesterday; today went to script-sentinel. I took the AWS half of "Cloud KMS for the wrapped
keyring" from "What I'd do next". Google Cloud KMS stays on the list.

**The gap.** On AWS without Vault, the keyring could only sit in the environment or a
mounted file, where the deployment config plus a database backup open every webhook
credential.

**What shipped**

- `SENTINEL_AWS_KMS_KEY_ID` (a key id, ARN or alias), `SENTINEL_AWS_REGION` (or from a key
  ARN, `AWS_REGION`, the profile), `SENTINEL_AWS_KMS_ENDPOINT` (VPC endpoint or emulator;
  HTTPS, HTTP only to localhost) and `SENTINEL_AWS_KMS_TIMEOUT_SECONDS`. Entries are
  `ID=aws-kms:<base64>`, unwrapped once at startup like Transit entries.
- Every wrap carries the encryption context `{"service": "script-sentinel",
  "keyring_entry": "<id>"}`, so an entry swapped or pasted under another id fails at
  startup, and CloudTrail records which entry each `Decrypt` was for. (Transit entries
  aren't bound to their id; that's unchanged.)
- Every unwrap names `KeyId`, so an entry under any other key is refused. Moving to a
  different key is `wrap-keys --from-key <old key>` (repeatable, AWS only): the old
  entries are opened under the old key and re-encrypted with `ReEncrypt`, which never
  returns the plaintext. KMS's own rotation keeps the key id and needs nothing.
- Credentials come from botocore's chain (environment, profile, web identity, container
  endpoint, instance role), so there's no secret setting of its own. botocore is the new
  optional `aws` extra, and the image installs it.
- `kms.KeyService`: Vault Transit and AWS KMS behind one interface (`owns`, `unwrap`,
  `wrap_entry`, `new_entry`, `rewrap_entry`, `status`). `keygen --wrap`, `wrap-keys` and
  `keyring --check` use it, and `Settings.key_service()` picks one. Configuring both stops
  startup (exit 2), and a `vault:` entry under AWS KMS (or the other way round) is named
  and refused before any request. The keyring and wrap-keys JSON gain `key_service` and
  `key`; the Vault fields (`transit_key`, `latest_version`) are unchanged.
- Refusals read on one line and name the entry, the operation and the key, plus a hint
  when the cause is a wrong id or key. Missing credentials say so rather than guessing.
- New dev dependencies: botocore, moto, Flask and flask-cors (moto's server mode).
- README section with real output, settings rows, Compose pass-through, threat model rows
  and hardening advice.

**Tests**

- `tests/test_aws_kms.py` (39 cases) against moto's KMS server on loopback, through
  botocore's real signing, retries and error parsing: the ciphertext format, the region
  rules, settings that can't work together, wrap and unwrap (KMS itself opens the result
  under the entry's context), data keys generated wrapped, an entry under another id or
  another key refused, `--from-key` and `ReEncrypt`, values that aren't keys, an
  unreachable endpoint, missing credentials, one-line refusals with every previous key
  tried, the keyring through the settings and the API, and the CLI (`keygen --wrap`,
  `keyring`, `wrap-keys`, a move to a new key, `--from-key` with Vault, and no secret key
  in any error). `tests/test_kms.py` gained a test of Transit's side of the interface.
- A new CI smoke step runs moto's KMS and IAM with signatures and IAM policies enforced:
  wraps a plain keyring, reseals onto a KMS-generated key, moves to a second KMS key with
  `--from-key`, then runs `worker --once` and `serve` as a user that may only
  `kms:Decrypt` and reads a webhook's URL. That user can't generate keys, and a wrong
  secret key stops startup without being echoed. I ran the step locally before pushing.
- Locally (SQLite + PostgreSQL 16, no Vault): 1,764 passed, 29 skipped (browser and Vault
  tests), 98% coverage (`aws_kms.py` 99%). ruff, format, strict mypy and build are clean.

**Known limitations**

- Only tested against moto, not real KMS. Real KMS reports a wrong key as
  `IncorrectKeyException` where moto says `AccessDeniedException`; both get the same hint.
  moto checks IAM actions but not the resource, so the CI user is decrypt-only on every key.
- No migration between key services: a keyring wrapped by Vault can't be moved to AWS KMS
  with one command (unwrap with Vault into a plain keyring by hand, or start new keys with
  `keygen --wrap` and `reseal`).
- Google Cloud KMS is still the "What I'd do next" item.

## Maintenance (2027-01-02): keeping triage sign-ins past their token

Taken from "What I'd do next": "Longer sign-ins on the triage page". The run also found a
test that started failing with the new year.

**The gaps**

- A sign-in through the identity provider lasted as long as the provider's token, often an
  hour. The page then signed people out, and every new tab or reload needed the provider
  again. The refresh token the provider sent was dropped.
- `test_export_takes_a_period` used `--since 2027-01-01` as "a start after now". From
  today that is in the past, so the export succeeded, the test failed, and CI on main
  would have turned red on its next run.

**What shipped**

- The test computes a date 30 days ahead instead.
- `SENTINEL_TRIAGE_SESSION_HOURS` (off by default, at most 720) and
  `SENTINEL_TRIAGE_SESSION_IDLE_MINUTES` (default 60). Sessions need the triage client id
  and a webhook keyring; without one the API refuses to start, and `serve` says why
  (exit 2).
- `triage_sessions` (migration 0016): the SHA-256 of the browser's handle, the actor, the
  hash of `sub`, the refresh token and the last token handed out (both sealed, bound to
  the row and field), the hash of the sign-in's nonce, and the created, last-used and
  end times. Ended and expired rows are pruned as new sessions start.
- `POST /triage/token` now also starts a session when the provider gives a refresh token.
  It sets an `HttpOnly`, `SameSite=Strict` cookie with `Path=/triage/session`, `Secure`
  except on plain HTTP to localhost, and answers `session: {expires_at, renew_at}`.
- `POST /triage/session` renews. It reuses the last token while that has more than 90 s
  left; otherwise it refreshes at the provider and keeps a rotated refresh token. Renewals
  of one session are serialised by a row lock and a process lock, so tabs or replicas
  renewing together never present a refresh token twice. A renewal must still give a
  role, name the same `sub` and repeat the sign-in's nonce if it has one. Otherwise the
  session ends (`401`, or `403` for no role) and the cookie is cleared. A provider that
  can't be reached is a `503` that keeps the session.
- `DELETE /triage/session` deletes the session and revokes the refresh token at the
  provider's `revocation_endpoint` (RFC 7009), best effort.
- `LoginClient.refresh` and `LoginClient.revoke`. The code exchange and the refresh share
  one grant path, with the same token checks and error wording.
- The page renews before `renew_at` and retries while the provider is down, until the
  token runs out. A new tab or a reload resumes the session without going to the
  provider. Sign out ends the session, and the page says so when a session has ended.
- `sentinel_triage_sessions_total{outcome}`: started, no_refresh_token, reused, renewed,
  unavailable, signed_out, and each reason a session ends.
- The example issuer now has the `refresh_token` grant with rotation and reuse detection
  (a token used twice ends the grant, as strict providers do), `/revoke` and
  `--token-ttl`.
- README section with real output from the toy issuer, endpoint and settings rows, Compose
  pass-through and a threat model row.

**Tests**

- `tests/test_triage_sessions.py` (31 tests, 52 cases across SQLite and PostgreSQL 16):
  - Through the API against the example issuer: the cookie's attributes and path
    (including behind a configured prefix), what is stored and sealed, reuse, a real
    refresh with rotation, a grant revoked at the issuer, a missing or unknown cookie and
    the throttle, JSON only, a provider that is down, another replica with a role map
    that gives no role, a dropped keyring key, and sign-out with revocation at the issuer.
  - Against a scripted provider: idle and maximum age, pruning, another `sub`, another
    nonce, a provider that doesn't rotate, refusals, tabs renewing at once refreshing
    once, and two stores on PostgreSQL renewing at once refreshing once. I checked that
    both concurrency tests fail without the locks.
  - The client's refresh and revocation requests.
- `tests/test_triage_page.py`: in Chromium, sign in, fast-forward to the renewal, check
  that the bearer changed and `document.cookie` is empty, open a second tab that starts
  signed in, and sign out.
- Locally (SQLite + PG 16, Chromium): 1,841 passed, 5 skipped (Vault and Kafka tests,
  plus one SQLite-only skip), 99% coverage. ruff, format, strict mypy and build are clean.

**Known limitations**

- Tested against the toy issuer only, not Keycloak, Entra or Okta.
- A bearer handed out before sign-out stays valid until it expires. A logout at the
  provider ends the session only at its next renewal (back-channel logout is the new
  "What I'd do next" item).
