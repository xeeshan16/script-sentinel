# Threat model

What script-sentinel defends, against whom, how, and what it leaves to other controls. It
is written for someone deciding whether to run it, and for a reviewer checking the design.

script-sentinel is a **detective** control. It finds out that a script on your pages
changed or looks malicious, and proves that you were watching. It does not stop a script
from running: that is the job of a Content Security Policy and Subresource Integrity, which
it helps you build and check.

## Scope

In scope: the API, the worker, the CLI, the CSP collector, the database they share, the
optional Kafka path, the optional headless renderer and LLM explainer, and the Compose
stack. Out of scope: the security of the monitored sites themselves, the host and network
the service runs on, and the systems that receive its webhooks.

## Assets

| Asset | Why it matters |
| --- | --- |
| Inventory, decisions and the audit trail | They are the evidence for PCI DSS 6.4.3 and 11.6.1. Someone who can change them silently can hide a skimmer or fake compliance. |
| The alert path (findings, outbox, webhooks) | An attacker who can stop alerts buys time on the payment page. |
| Secrets | API keys, webhook signing secrets and URLs (a Slack webhook URL is itself a credential), the webhook keyring, the evidence signing key, the database password, an optional LLM API key. |
| The network the service runs in | The scanner makes requests chosen partly by page content: a way in to metadata services and internal hosts, if unchecked. |
| Personal data in CSP reports | Report URLs can carry order numbers, e-mail addresses and session tokens. |
| Availability | Of the collector (public by necessity), the database and the worker. |

## Adversaries

1. **A compromised vendor or a skimmer author** (the main one). Controls the bodies of
   third-party scripts, and can see the scanner's requests. Wants to run code on payment
   pages without being noticed, and may attack the sentinel through the content it serves.
2. **Anyone on the internet.** Can reach the CSP collector, which browsers call without
   credentials, and can post forged or flooding reports.
3. **Someone holding a leaked API key or sign-in token**, of any role.
4. **An insider with database write access.** Can change rows directly.
5. **Someone who controls page content or a redirect** (an XSS on the monitored site, a
   compromised CMS), and tries to use the scanner to reach internal addresses.

## Trust boundaries

```mermaid
flowchart LR
    subgraph internet["Internet (untrusted)"]
        browsers["Users' browsers"]
        vendors["Vendor CDNs"]
        sites["Monitored pages"]
        receivers["Webhook receivers"]
        llm["LLM endpoint (optional)"]
    end
    subgraph service["script-sentinel"]
        collector["CSP collector<br/>(no auth)"]
        api["REST API<br/>(keys or OIDC tokens, roles)"]
        worker["Worker + scanner<br/>(+ renderer)"]
        db[("PostgreSQL")]
        kafka[["Kafka (optional)"]]
    end
    operators["Operators<br/>(CLI on the host)"]
    browsers -- reports --> collector
    collector --> db
    collector --> kafka --> db
    api --> db
    worker --> db
    worker -- "GET pages (allowlist)" --> sites
    worker -- "GET scripts (address guard)" --> vendors
    worker -- "signed POST (address guard)" --> receivers
    api -- "finding evidence only" --> llm
    operators -- "keys, migrations" --> db
```

Every arrow from the internet into the service carries untrusted data: report bodies,
page HTML, script bodies, webhook responses and model output.

## Threats and mitigations

### The vendor hides or evades

| Threat | Mitigation | What's left |
| --- | --- | --- |
| A vendor changes a script between scans | Scans run on a schedule (at most 7 days apart, as often as hourly); every body outside the last-seen set is a finding; pinned approvals send the script back to `pending` | A change that is live and reverted between two scans is missed. CSP and SRI are the preventive controls; the collector shows what browsers blocked in between |
| Cosmetic noise to hide a real change | Diffs and the normalized hash ignore comments and whitespace; the token diff is bounded but marks coarse results; new hosts and heuristics signals are computed on the whole body, not the diff | A large rewrite produces a large diff a person must read |
| Obfuscation (`atob`, `fromCharCode`, string joins, packers, `_0x` names) | The heuristics partly evaluate literals before matching and flag packers and `eval` of decoded text | Static analysis can be evaded by anyone who reads the rules; data flow through functions and objects isn't followed. A verdict says where to look; it never approves |
| Scripts injected at runtime | The optional renderer records every script element in an isolated world, plus module imports, with the initiator | Code that waits for user interaction or a long timer isn't triggered while the page settles |
| Cloaking: serving the scanner a clean body | The renderer uses the browser's own User-Agent by default and keeps the bodies it received; each is compared with the fetcher's download, a difference is confirmed by a second download, and the browser's body raises `script.cloaked` with the diff | Only on rendered pages, and both run from one network location on one schedule: cloaking keyed on address, region, first visit or time isn't caught. More vantage points are on the [next steps](../README.md#what-id-do-next) list |
| An already-compromised script at first sight | A page's first scan runs the heuristics and reports a skimmer instead of baselining it | A subtle skimmer below the heuristics' thresholds becomes the baseline; the human approval with a justification is the control |
| Code outside what is monitored | Payment pages are flagged and the evidence export lists coverage | Pages not registered, iframes (including a PSP's own) and inline event handlers are not inventoried |

### Content attacks on the sentinel

| Threat | Mitigation | What's left |
| --- | --- | --- |
| Huge pages or scripts, slow servers, redirect loops | Size caps (checked while streaming), connect/read timeouts and an overall deadline, a redirect cap; oversized pages are reported, never half-parsed | — |
| Pathological JavaScript for the tokenizer or diff | The tokenizer handles unterminated input; the diff has a work budget and falls back to coarse output; hashing runs off the event loop | A very large body still costs CPU up to `SENTINEL_MAX_SCRIPT_BYTES` |
| Stored script bodies served back as active content | Version bodies are served as `text/plain` with `nosniff` and a sandboxing CSP | — |
| A script body or locator that attacks whoever reviews it (XSS in the triage page) | The triage page builds the DOM from text nodes only, never HTML strings, and shows locators as text, not links. Its CSP allows script, style and requests from its own origin only, forbids inline code and framing, and requires trusted types with no policy, so no HTML sink accepts a string. A browser test puts markup with an event handler into a skimmer and checks nothing is built from it, and a source check keeps HTML sinks out of the script | A browser bug in CSP or trusted types. The key the page holds is as exposed as anything on the API's origin: serve the API on its own origin, and only tick *Keep for this tab* on a machine you trust |
| Prompt injection against the LLM explainer | Only the finding's stored evidence is sent, marked as untrusted data; the answer must be one capped JSON object with control and bidi characters stripped; severities and verdicts never depend on it, and failures fall back to the built-in explainer | A skimmer can still change the advice text a person reads next to the rules' facts |
| The renderer as an attack surface | Chromium runs headless with images, media and fonts not downloaded, navigations off the allowlist stopped, and the recorder in an isolated world page scripts can't see | Chromium itself is exposed to hostile pages; keep it updated, and run the renderer in its own container if you use it |

### Reaching the inside of the network (SSRF)

| Threat | Mitigation | What's left |
| --- | --- | --- |
| A page lists scripts at `169.254.169.254`, `localhost` or internal hosts | Pages are fetched only from the site's allowed origins, with every redirect hop checked. With `SENTINEL_BLOCK_PRIVATE_ADDRESSES` on (the Compose default), script downloads off the site's own origins refuse non-public addresses: private, loopback, link-local, carrier-grade NAT, multicast, reserved, and IPv4 inside IPv6 (mapped, NAT64, 6to4, Teredo) | Off by default outside Compose so the local demo works; turn it on in production |
| DNS rebinding around the check | The guard resolves once, requires every address to pass, and connects to the address it checked; TLS verifies the certificate against the URL's host | — |
| A redirect from a public script to an internal address | Every hop goes through the guard | — |
| A webhook URL aimed at an internal service | Deliveries go through the same guard, and with the guard on a URL that resolves to a non-public address is refused when registered or changed; webhooks can only be registered with an `admin` key or the CLI | A name that resolves to a public address when registered and a private one later is refused at delivery, not registration (the delivery records why). With the guard on, deliveries ignore proxy environment variables |
| The renderer's own requests | Navigations are kept on the allowlist. With the guard on, Chromium opens no HTTP connections: every request is intercepted and made by the renderer, which follows redirects itself (Playwright doesn't route a redirect's next hop) and sends each hop off the site's origins through the guard; cookies stay with the first origin across redirects; WebSockets off the site are closed | `<link rel=preconnect>` hints can still open a bare TCP connection, and WebRTC isn't blocked; run the renderer on a network without access to internal services if that matters |

### Forged reports and flooding

| Threat | Mitigation | What's left |
| --- | --- | --- |
| Flooding the collector | Body caps (declared and while streaming), no compressed bodies, a per-request batch cap, a per-site token bucket charged per report before anything is parsed further, a per-site group cap, bounded buffers with `503` and `Retry-After` | The rate limit is per API process unless `SENTINEL_LIMIT_STORE=database`; shared, the replicas never accept more than the limit together, and an unreachable database drops each back to its own count |
| Forged reports to hide or invent problems | Reports about documents off the site's origins are dropped; CORS preflights succeed only for the site's own origins; reports are grouped, so a flood shows up as counts | Anyone can post plausible reports about a site's own pages. Counts are signals, not evidence, and evidence exports don't depend on them |
| Personal data in reports | Queries, fragments and credentials are stripped from every URL, `data:` and `blob:` keep only the scheme, samples are capped, referrers and user agents are never stored | The page path itself is kept |

### Keys, roles and the audit trail

| Threat | Mitigation | What's left |
| --- | --- | --- |
| Guessing or stealing keys from the database | 256-bit random secrets; only a SHA-256 of the token is stored, compared in constant time (an unknown prefix is compared against a dummy); failed attempts are throttled per client address, and a throttled address gets `429` before any key is looked up | Keys are bearer tokens: a leaked key works until it expires or is revoked. The throttle is per API process unless `SENTINEL_LIMIT_STORE=database` (shared, each replica may allow one extra attempt per `SENTINEL_LIMIT_SYNC_SECONDS`), and per address, so many addresses get many tries (harmless against 256-bit secrets, but they still cost requests); behind a proxy it needs `FORWARDED_ALLOW_IPS`, or every client shares the proxy's address |
| A key used beyond its purpose | Three roles, checked per route; a test walks every route so a new one can't ship without a role; keys can be limited to sites, and then another site (or a scan or finding of one) answers `404` like a missing one, lists show only the key's sites, and cross-site endpoints answer `403` unless explicitly made site-aware; a key whose sites are deleted reaches nothing; keys can only be created from the CLI, so no API key can mint another | Scopes are per site, not per page or per script; an unscoped key still sees every site. Downgrading past migration 0013 revokes scoped keys rather than widening them |
| Forged or misdirected sign-in tokens | Only with `SENTINEL_OIDC_ISSUER`. Asymmetric algorithms only, matched to the key's type, so `none` and a public key used as an HMAC secret are refused; the issuer, an audience and the expiry are required and checked, logout tokens are refused, RSA keys under 2048 bits are ignored; the issuer's documents are size-capped, fetched over HTTPS without following redirects, and the discovery document has to name the configured issuer; made-up key ids cause at most one fetch per 30 seconds; roles come only from mapped groups | Whoever controls the identity provider controls who is an admin here. Tokens are bearer tokens and aren't checked for revocation: they work until they expire. A key the issuer withdrew stays trusted for up to five minutes, or an hour while the issuer can't be reached |
| A stolen or injected sign-in code on the triage page | Only with `SENTINEL_TRIAGE_OIDC_CLIENT_ID`. The authorization code flow with PKCE (S256): a code is useless without the verifier, which never leaves the tab that made it. The page checks `state` before it sends a code anywhere, so a code planted in a link is never exchanged. It takes the code out of the address and the history at once, and the page sends no referrer. The exchange accepts only the registered redirect URL and JSON (a cross-site form can't post it without a preflight, which nothing allows). An ID token must carry the tab's nonce. The token is checked like any bearer before it is returned, with `no-store`. Refused codes count against the address with the API key throttle. Without sessions no cookie exists to ride on | The page still holds a bearer token, so anything that runs on the API's origin can read it (serve the API on its own origin). Whoever controls the provider, or a person's account there, signs in as that person |
| A stolen or replayed triage session | Only with `SENTINEL_TRIAGE_SESSION_HOURS`. The refresh token never reaches the browser; it is stored sealed with the keyring (bound to its row and field), so the database alone renews nothing, and sessions refuse to start without a keyring. The browser's handle is 256 random bits, stored only as a SHA-256, in an `HttpOnly`, `SameSite=Strict`, `Secure` cookie whose path is the session endpoint; `/v1` never reads it. Renewing takes JSON only (a cross-site form can't send it without a preflight) and answers `no-store`; unknown handles count against the address. Every renewal is checked like a sign-in (signature, audience, a role under the current role map, the same `sub`, the sign-in's nonce if the ID token carries one), and a grant the provider stopped honouring ends the session. Renewals are serialised per session, so a refresh token is never presented twice. Sessions end at a maximum age and when idle, and signing out revokes the refresh token at the provider (RFC 7009) | Script on the API's origin can't read the cookie but can ask for tokens while a page is open. A bearer handed out before signing out works until it expires. A provider without a revocation endpoint keeps the grant until its own expiry, and a provider-side logout only ends the session at its next renewal |
| The page offering what the caller can't do, or hiding what they can | `GET /v1/whoami` lists the caller's own grants (a scoped key or a person sees only theirs). The page uses it only to decide which controls to show; every change is still authorized by the API. Without the endpoint (an older API) it offers everything and shows the API's answer | A role changed at the provider shows on the page at the next sign-in |
| Writing someone else's name into the audit trail | The actor is the key's name, or `oidc:` and a claim of the person's token, which no key name can imitate; naming anyone else is a `422`; an email the provider marks unverified is refused | With `SENTINEL_AUTH_MODE=off` requests name their actor; the server warns when it starts that way. The claim is only as good as the provider: one that reassigns addresses or lets people edit the claim blurs who acted (`SENTINEL_OIDC_ACTOR_CLAIM=sub` avoids it) |
| Editing history in the database | The audit trail is hash-chained per site, and `audit verify` finds the first edited, removed or reordered event; evidence exports carry the head hash, and `evidence verify --against-db` finds a trail that was rebuilt or cut short since; exports can be signed with an Ed25519 key that never touches the database, and `evidence verify --public-key` refuses unsigned copies and copies signed by any other key | Unsigned exports can still be rebuilt by someone who can rewrite the database and every stored export. A signing key on the API host is only as safe as that host: whoever controls it can sign a rebuilt export, so sign from a separate machine or job when the API's operators are among those you guard against. There is no timestamping or transparency log, so a stolen key can sign back-dated exports; rotate it and have assessors note which key ids they accept |
| Stopping alerts | Alerts are written in the scan's own transaction and delivered at least once with leases and fencing; failed scans alert after a streak, and schedules show 11.6.1 overdue sites | An attacker with database access can delete outbox rows. Watch the worker's metrics and `/v1/schedules` from outside |
| Webhook forgery | Standard Webhooks HMAC-SHA256 signatures with a timestamp and a stable `webhook-id` for deduplication; secrets are shown once and can be rotated | See the next row for how the secrets are stored |
| Reading webhook credentials from a copy of the database | With `SENTINEL_WEBHOOK_KEYS`, URLs and secrets are stored AES-256-GCM encrypted with a key that is never in the database; each value is bound to its webhook and field, so a sealed URL copied into another row doesn't open (it can't be used to redirect alerts); keys rotate by id (`webhooks reseal`, `--check` exits 8 while anything is plaintext or under an old key); a missing key retries the delivery with the reason and never sends unsigned | Off unless the keyring is set, and rows written before it stay plaintext until `reseal`. Whoever holds both the database and the keyring (the API and worker hosts) can read them. Someone who can write the database can still delete a webhook or put back an older sealed value of the same row and field (the value is bound to the row, not to a version). With the keyring wrapped by Vault Transit or AWS KMS, the running API and worker still hold the keys in memory, and a token or role allowed to decrypt with the key unwraps them |
| Reading the keyring from the deployment (environment, `docker inspect`, a copied secret) | Entries can hold their key wrapped by Vault Transit (`ID=vault:v1:…`); the API, worker and CLI unwrap them once at startup under a Vault token and policy (a static token, or one from an AppRole or Kubernetes login that is revoked right after), so each unwrap is in Vault's audit log and revoking the policy stops new processes. A refused or unreachable Vault stops startup; the token goes only to HTTPS (or localhost), proxy variables are ignored, and errors never echo it. `webhooks keyring --check` exits 8 while an entry is plain or under an older Transit version | Opt-in. A running process holds the plain keys in memory. With AppRole or Kubernetes login the process's token is revoked once the keys are unwrapped, but whoever holds the role ID and secret ID (or can run a pod under the bound service account) can log in the same way; a failed revoke leaves the token alive until its TTL. No Google Cloud KMS. The Transit key isn't bound to key ids, so a wrapped entry can be relabelled; it then just fails to open the rows sealed under its real id |
| The same, on AWS without Vault | Entries can be wrapped by AWS KMS instead (`ID=aws-kms:…`), unwrapped once at startup under the process's AWS role (botocore's chain: web identity, container or instance role, so no secret setting of its own). Each wrap carries the encryption context `service=script-sentinel, keyring_entry=<id>`, so an entry swapped or pasted under another id fails at startup, and CloudTrail records which entry each `Decrypt` was for. Every unwrap is pinned to `SENTINEL_AWS_KMS_KEY_ID`, so an entry under another key (even one the role may use) is refused; moving keys is an explicit `wrap-keys --from-key` (`ReEncrypt`, plaintext never returned). A custom endpoint must be HTTPS (or localhost); configuring Vault and AWS KMS together stops startup | Opt-in. A running process holds the plain keys in memory, and anything that can act as its role (a pod under the same service account, code on the instance) can call `Decrypt` with the right context. Credentials and retries are botocore's; the client is only tested against moto in CI, not real KMS |

### Leaking through observability

Metric labels name routes, outcomes, kinds and severities, never a site, a URL or a key.
Spans name sites and routes, never page bodies, tokens or webhook URLs (a Slack webhook URL
is itself a credential), and trace context is never sent to scanned sites or webhooks.
Evidence exports never include webhook URLs or secrets.

## Running it safely

- Turn on `SENTINEL_BLOCK_PRIVATE_ADDRESSES` (Compose does) and list only the networks you
  need in `SENTINEL_PRIVATE_ADDRESS_ALLOWLIST`.
- Keep `SENTINEL_AUTH_MODE=api_key`. Give each client its own key with the smallest role,
  only the sites it needs (`--site`) and an expiry; revoke keys you no longer use. Behind a
  reverse proxy, set `FORWARDED_ALLOW_IPS` so the failed-attempt throttle sees client
  addresses. Have people sign in through your identity provider (`SENTINEL_OIDC_ISSUER`)
  with short-lived tokens, and leave keys to machines. With more than one API replica, set `SENTINEL_LIMIT_STORE=database` so the
  throttle and the CSP rate limit count once for all of them.
- Change the database password, keep PostgreSQL off the public network, and back up the
  database and the evidence exports to different places.
- Put the API behind TLS. Only the CSP collector needs to be reachable from the internet;
  `/metrics`, `/triage` and the rest of `/v1` don't. If people use the triage page, give
  the API an origin of its own (not a path under another app), since the page's key lives
  on that origin.
- Store evidence exports (or at least their digests and audit heads) somewhere the database
  administrators can't write, and sign them (`sentinel evidence keygen`,
  `SENTINEL_EVIDENCE_SIGNING_KEY_FILE`) with a key those administrators can't read. Hand
  assessors the public key separately, and have them verify with `--public-key`.
- Set `SENTINEL_WEBHOOK_KEYS` (or `SENTINEL_WEBHOOK_KEYS_FILE` from a secret store), run
  `sentinel webhooks reseal`, and keep the keyring out of database backups.
  Better, wrap it with Vault Transit (`sentinel webhooks wrap-keys`), give the API and
  worker a token that can only `decrypt` with the key, and run `webhooks keyring --check`
  after rotating the Transit key. On Kubernetes, prefer `SENTINEL_VAULT_AUTH_METHOD=kubernetes`
  (no Vault secret in the pod) or AppRole over a static token, with a short `token_ttl`.
  On AWS, wrap it with KMS instead (`SENTINEL_AWS_KMS_KEY_ID`), give the API and worker a
  role that may only `kms:Decrypt` with the key (a key policy condition on
  `kms:EncryptionContext:service` narrows it further), and keep `Encrypt`, `ReEncrypt*`
  and `GenerateDataKeyWithoutPlaintext` for an operator's role.
- If you render pages, run the worker on a network that can't reach internal services, and
  keep the browser updated.
- Treat findings as the start of an investigation. Pair the sentinel with an enforced CSP
  and SRI on payment pages; the CSP builder and checklist are there to get you to one.
