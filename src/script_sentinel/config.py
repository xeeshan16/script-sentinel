"""Runtime settings, read from ``SENTINEL_*`` environment variables."""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING, Any, Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from script_sentinel import __version__

if TYPE_CHECKING:
    import httpx

    from script_sentinel.aws_kms import AwsKms
    from script_sentinel.explain import Explainer
    from script_sentinel.fetch import FetchLimits
    from script_sentinel.kms import KeyService, VaultLogin, VaultTransit
    from script_sentinel.netguard import AddressGuard
    from script_sentinel.oidc import OidcConfig
    from script_sentinel.oidc_login import LoginConfig
    from script_sentinel.render import Renderer
    from script_sentinel.schedule import RetryPolicy
    from script_sentinel.sealing import Keyring
    from script_sentinel.signing import Signer
    from script_sentinel.triage_sessions import SessionConfig
    from script_sentinel.violations import IngestLimits
    from script_sentinel.webhooks import DeliveryPolicy

DEFAULT_DATABASE_URL = "postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinel"

# PCI DSS 11.6.1 asks for tamper detection at least once every seven days.
MAX_SCAN_INTERVAL_HOURS = 168

DEFAULT_USER_AGENT = (
    f"script-sentinel/{__version__} (+https://github.com/xeeshan16/script-sentinel)"
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", extra="ignore")

    database_url: str = Field(
        default=DEFAULT_DATABASE_URL,
        description="SQLAlchemy async URL. PostgreSQL (asyncpg) in production, SQLite "
        "(aiosqlite) for tests and local trials.",
    )
    default_scan_interval_hours: int = Field(
        default=MAX_SCAN_INTERVAL_HOURS,
        ge=1,
        le=MAX_SCAN_INTERVAL_HOURS,
        description="Scan interval for sites that don't set their own.",
    )
    log_level: Literal["debug", "info", "warning", "error"] = "info"
    auth_mode: Literal["api_key", "off"] = Field(
        default="api_key",
        description="api_key: every /v1 request except the CSP report collector needs "
        "'Authorization: Bearer <key>' (create keys with `sentinel keys create`), and the "
        "audit trail's actor is the key's name (with SENTINEL_OIDC_ISSUER, people's tokens "
        "work too). off: no authentication, and changes name "
        "their actor in the request (only for local trials).",
    )
    auth_failure_burst: int = Field(
        default=20,
        ge=0,
        le=100_000,
        description="Failed API key attempts (malformed, unknown, revoked or expired keys) a "
        "client address may make before its requests are refused with 429 (per API process, "
        "unless SENTINEL_LIMIT_STORE=database); 0 turns the throttle off. Behind a proxy, "
        "set uvicorn's FORWARDED_ALLOW_IPS so the address is the client's, not the proxy's.",
    )
    auth_failures_per_minute: float = Field(
        default=4.0,
        gt=0,
        le=100_000,
        description="How fast a throttled address gets failed attempts back.",
    )
    oidc_issuer: str | None = Field(
        default=None,
        max_length=512,
        description="An OpenID Connect issuer whose tokens the API accepts next to API keys, "
        "so people sign in as themselves (e.g. https://login.example.com/realms/eng). It "
        "must equal the tokens' iss claim exactly.",
    )
    oidc_audience: str = Field(
        default="",
        max_length=2048,
        description="Comma-separated audiences; a token's aud claim must name one of them. "
        "Required with an issuer.",
    )
    oidc_role_map: str = Field(
        default="",
        max_length=16_384,
        description="Who gets which role: ROLE[@SITE]=VALUE entries separated by semicolons "
        "or newlines, matched against the role claim's values, e.g. 'admin=sec-admins; "
        "reader=engineering; operator@shop=shop-team'. Required with an issuer.",
    )
    oidc_role_claim: str = Field(
        default="groups",
        min_length=1,
        max_length=256,
        description="The claim that lists a person's groups or roles; a dotted path reaches "
        "into nested claims (realm_access.roles for Keycloak).",
    )
    oidc_actor_claim: str = Field(
        default="email",
        min_length=1,
        max_length=256,
        description="The claim that names a person in the audit trail, as 'oidc:<value>'. "
        "Pick one people can't change themselves; sub is the only one the standard "
        "promises never to reassign.",
    )
    oidc_jwks_url: str | None = Field(
        default=None,
        max_length=512,
        description="Where the issuer's signing keys are, for one without a discovery "
        "document (default: the jwks_uri it names).",
    )
    triage_oidc_client_id: str | None = Field(
        default=None,
        max_length=256,
        description="The client id registered at the identity provider for the triage "
        "page. Set, the page offers 'Sign in with your identity provider' (authorization "
        "code flow with PKCE) next to pasting a key. Needs SENTINEL_OIDC_ISSUER.",
    )
    triage_oidc_client_secret: SecretStr | None = Field(
        default=None,
        description="The client's secret, for a provider that registers the page as a "
        "confidential client; it stays on the server, which does the code exchange. Leave "
        "unset for a public client (PKCE alone).",
    )
    triage_oidc_scopes: str = Field(
        default="openid email profile",
        max_length=1024,
        description="Scopes the page asks for, space-separated. Must include openid; add "
        "whatever makes the provider put the role claim in the token (e.g. groups).",
    )
    triage_oidc_token: Literal["id_token", "access_token"] = Field(
        default="id_token",
        description="Which token from the sign-in the page uses as its bearer. id_token: "
        "its audience is the client id, so that must be in SENTINEL_OIDC_AUDIENCE. "
        "access_token: for providers that issue JWT access tokens for this API.",
    )
    triage_oidc_redirect_url: str | None = Field(
        default=None,
        max_length=1024,
        description="The triage page's address as registered at the provider (e.g. "
        "https://sentinel.example.com/triage). Default: /triage on the address the request "
        "came to, which is right unless a proxy changes the host or adds a path prefix.",
    )
    triage_session_hours: float = Field(
        default=0,
        ge=0,
        le=720,
        description="Keep people signed in on the triage page for up to this many hours "
        "(0: off, a sign-in lasts as long as the provider's token). The provider's refresh "
        "token is sealed with the webhook keyring and kept on the server; the browser holds "
        "only an HttpOnly cookie naming the session, and the page trades it for a new token "
        "before the current one expires. Needs SENTINEL_TRIAGE_OIDC_CLIENT_ID, a keyring "
        "(SENTINEL_WEBHOOK_KEYS or SENTINEL_WEBHOOK_KEYS_FILE) and a provider that issues "
        "refresh tokens (some only with the offline_access scope).",
    )
    triage_session_idle_minutes: float = Field(
        default=60,
        ge=5,
        le=1440,
        description="A session that no open page has renewed for this long ends, so a "
        "browser left closed has to sign in again. An open page renews before this.",
    )
    auth_failure_max_clients: int = Field(
        default=10_000,
        ge=1,
        le=10_000_000,
        description="Client addresses the failure throttle tracks at once (bounds memory).",
    )
    limit_store: Literal["memory", "database"] = Field(
        default="memory",
        description="Where the CSP report budget and the failed API key throttle keep their "
        "counts. memory: each API process its own. database: shared by every replica "
        "through the database (meant for PostgreSQL), falling back to the process's own "
        "count while the database can't be reached.",
    )
    limit_sync_seconds: float = Field(
        default=1.0,
        ge=0,
        le=60,
        description="With the database store: how long a replica reuses what it last read "
        "or wrote for a client address before reading it again (0 reads on every request). "
        "Failures on other replicas show up within this long.",
    )
    metrics_enabled: bool = Field(
        default=True, description="Serve Prometheus metrics at /metrics on the API."
    )
    triage_ui_enabled: bool = Field(
        default=True,
        description="Serve the triage page at /triage. It has no data or access of its own: "
        "it signs in with an API key or token and uses the API like any client.",
    )
    worker_metrics_port: int | None = Field(
        default=None,
        ge=1,
        le=65535,
        description="Serve the worker's Prometheus metrics on this port (unset: don't).",
    )
    otel_exporter: Literal["off", "otlp", "console"] = Field(
        default="off",
        description="Where OpenTelemetry traces go. otlp: OTLP over HTTP, to "
        "OTEL_EXPORTER_OTLP_ENDPOINT (default http://localhost:4318); console: stdout. "
        "Needs pip install 'script-sentinel[otel]'.",
    )
    otel_service_name: str = Field(
        default="script-sentinel",
        min_length=1,
        max_length=128,
        description="The service.name resource attribute on traces.",
    )
    otel_sample_ratio: float = Field(
        default=1.0,
        ge=0,
        le=1,
        description="Share of new traces recorded; a request that arrives with a sampled "
        "traceparent is always recorded.",
    )
    user_agent: str = Field(
        default=DEFAULT_USER_AGENT,
        min_length=1,
        max_length=256,
        description="User-Agent for page fetches. The part before the first '/' is the "
        "robots.txt product token.",
    )
    fetch_timeout_seconds: float = Field(
        default=10.0, gt=0, le=120, description="Deadline for fetching one page."
    )
    max_page_bytes: int = Field(
        default=2 * 1024 * 1024,
        ge=1024,
        le=64 * 1024 * 1024,
        description="Pages larger than this are reported as too_large instead of parsed.",
    )
    max_script_bytes: int = Field(
        default=5 * 1024 * 1024,
        ge=1024,
        le=64 * 1024 * 1024,
        description="External scripts larger than this are reported as too_large, not hashed.",
    )
    max_redirects: int = Field(default=5, ge=0, le=20)
    scan_concurrency: int = Field(
        default=4, ge=1, le=64, description="Pages fetched at once during a scan."
    )

    csp_max_body_bytes: int = Field(
        default=64 * 1024,
        ge=1024,
        le=1024 * 1024,
        description="Larger CSP report requests are refused with 413 before being parsed.",
    )
    csp_max_reports_per_request: int = Field(
        default=100,
        ge=1,
        le=1000,
        description="Reports read from one Reporting API batch; the rest count as dropped.",
    )
    csp_reports_per_minute: int = Field(
        default=600,
        ge=1,
        le=1_000_000,
        description="Sustained CSP reports accepted per site per minute (per API process, "
        "unless SENTINEL_LIMIT_STORE=database).",
    )
    csp_burst: int = Field(
        default=300,
        ge=1,
        le=1_000_000,
        description="Reports a site may send at once before the rate limit applies.",
    )
    csp_limit_lease: int = Field(
        default=10,
        ge=1,
        le=1_000_000,
        description="With the database store: tokens a replica takes from a site's shared "
        "budget at a time, so it goes to the database about once per this many reports. "
        "At most this many per site per replica sit unspent. Capped at the burst.",
    )
    csp_max_groups_per_site: int = Field(
        default=10_000,
        ge=1,
        le=10_000_000,
        description="Distinct violation groups kept per site; new ones beyond it are dropped.",
    )

    csp_ingest_mode: Literal["direct", "buffered", "kafka"] = Field(
        default="direct",
        description="direct: write reports inside the request. buffered: an in-process "
        "buffer flushed in batches. kafka: publish to a topic for `sentinel csp consume`.",
    )
    csp_buffer_max_reports: int = Field(
        default=50_000,
        ge=1,
        le=10_000_000,
        description="Reports the buffer holds before the collector answers 503 (buffered).",
    )
    csp_flush_reports: int = Field(
        default=1_000,
        ge=1,
        le=1_000_000,
        description="Flush as soon as this many reports are waiting (buffered).",
    )
    csp_flush_interval_seconds: float = Field(
        default=1.0, gt=0, le=60, description="Flush at least this often (buffered)."
    )
    csp_rollup_retention_days: int = Field(
        default=62,
        ge=1,
        le=3650,
        description="Hourly rollups older than this are pruned. Comparing a window with "
        "the one before it needs twice the window.",
    )
    public_url: str | None = Field(
        default=None,
        pattern=r"^https?://[^\s/?#]+(/[^\s?#]*)?$",
        max_length=512,
        description="Where browsers reach this service (e.g. https://sentinel.example.com). "
        "Suggested policies point report-uri and Reporting-Endpoints at its collector.",
    )
    kafka_bootstrap_servers: str | None = Field(
        default=None, description="Comma-separated host:port list (kafka mode)."
    )
    kafka_topic: str = Field(
        default="sentinel.csp-reports",
        pattern=r"^[A-Za-z0-9._-]{1,249}$",
        description="Topic the collector publishes reports to.",
    )
    kafka_consumer_group: str = Field(default="script-sentinel", min_length=1, max_length=128)
    kafka_send_timeout_seconds: float = Field(
        default=5.0,
        gt=0,
        le=60,
        description="How long a request waits for the broker before answering 503.",
    )

    worker_poll_seconds: float = Field(
        default=30.0, gt=0, le=3600, description="How often the worker looks for due work."
    )
    worker_scan_concurrency: int = Field(
        default=2, ge=1, le=64, description="Sites one worker scans at once."
    )
    scan_retry_base_seconds: float = Field(
        default=300.0,
        gt=0,
        le=86_400,
        description="First wait after a scheduled scan fails; doubles per failure.",
    )
    scan_retry_max_seconds: float = Field(
        default=6 * 3600.0,
        gt=0,
        le=MAX_SCAN_INTERVAL_HOURS * 3600,
        description="Longest wait between retries (never longer than the site's interval).",
    )
    scan_failure_alert_after: int = Field(
        default=3,
        ge=1,
        le=100,
        description="Failed scheduled scans in a row before a scan.failed alert.",
    )
    webhook_timeout_seconds: float = Field(
        default=10.0, gt=0, le=120, description="Deadline for one webhook request."
    )
    webhook_max_attempts: int = Field(
        default=8, ge=1, le=100, description="Attempts before a delivery is marked failed."
    )
    webhook_retry_base_seconds: float = Field(
        default=30.0, gt=0, le=86_400, description="First wait after a failed delivery."
    )
    webhook_retry_max_seconds: float = Field(
        default=3600.0, gt=0, le=7 * 86_400, description="Longest wait between deliveries."
    )
    webhook_keys: SecretStr | None = Field(
        default=None,
        description="Keys that encrypt webhook URLs and signing secrets at rest: `ID=BASE64` "
        "entries (32 random bytes each, from `sentinel webhooks keygen`), separated by commas "
        "or newlines. The first key encrypts; the others only decrypt, for rotation.",
    )
    webhook_keys_file: str | None = Field(
        default=None,
        description="A file with the same entries, one per line (a Docker or Kubernetes "
        "secret). Not together with webhook_keys.",
    )
    vault_addr: str | None = Field(
        default=None,
        description="HashiCorp Vault (or OpenBao) whose Transit engine wraps the webhook "
        "keyring: entries `ID=vault:v1:…` are unwrapped there at startup. HTTPS (HTTP only "
        "for localhost).",
    )
    vault_transit_key: str | None = Field(
        default=None, description="The Transit key that wraps the keyring's data keys."
    )
    vault_transit_mount: str = Field(
        default="transit", description="Where the Transit engine is mounted."
    )
    vault_token: SecretStr | None = Field(
        default=None,
        description="A Vault token whose policy allows `decrypt` on the key (and `encrypt`, "
        "`rewrap`, `datakey` and `read` for the CLI commands that wrap keys).",
    )
    vault_token_file: str | None = Field(
        default=None,
        description="A file holding the token (the Vault agent's sink). Not together with "
        "vault_token.",
    )
    vault_auth_method: str | None = Field(
        default=None,
        description="How to get the Vault token: `token` (the default: vault_token or "
        "vault_token_file), `approle` (log in with vault_role_id and a secret ID) or "
        "`kubernetes` (log in with the pod's service account token under "
        "vault_kubernetes_role). A token from a login is revoked once the keys are "
        "unwrapped.",
    )
    vault_auth_mount: str | None = Field(
        default=None,
        description="Where the login method is mounted (default: `approle` or `kubernetes`).",
    )
    vault_role_id: str | None = Field(default=None, description="The AppRole role ID.")
    vault_secret_id: SecretStr | None = Field(default=None, description="The AppRole secret ID.")
    vault_secret_id_file: str | None = Field(
        default=None,
        description="A file holding the secret ID (a mounted secret). Not together with "
        "vault_secret_id.",
    )
    vault_kubernetes_role: str | None = Field(
        default=None, description="The Vault role to log in under with Kubernetes auth."
    )
    vault_kubernetes_token_file: str = Field(
        default="/var/run/secrets/kubernetes.io/serviceaccount/token",
        description="The service account token for Kubernetes auth (a projected token "
        "with Vault as its audience is better than the default one).",
    )
    vault_namespace: str | None = Field(
        default=None, description="Vault Enterprise / HCP namespace, sent as X-Vault-Namespace."
    )
    vault_ca_cert: str | None = Field(
        default=None, description="A CA bundle (PEM) to verify Vault's certificate with."
    )
    vault_timeout_seconds: float = Field(
        default=5.0, gt=0, le=60, description="Deadline for one Vault request."
    )
    aws_kms_key_id: str | None = Field(
        default=None,
        description="An AWS KMS key (id, ARN, `alias/…` or alias ARN) that wraps the webhook "
        "keyring instead of Vault: entries `ID=aws-kms:…` are unwrapped there at startup, "
        "each bound to its id. Credentials come from the usual AWS chain (environment, "
        "profile, web identity, container or instance role). Not together with vault_addr.",
    )
    aws_region: str | None = Field(
        default=None,
        description="The KMS key's region (default: from a key ARN, then AWS_REGION or the "
        "profile).",
    )
    aws_kms_endpoint: str | None = Field(
        default=None,
        description="A KMS endpoint other than the region's own (a VPC endpoint, or a local "
        "emulator). HTTPS (HTTP only for localhost).",
    )
    aws_kms_timeout_seconds: float = Field(
        default=5.0, gt=0, le=60, description="Connect and read deadline for one KMS request."
    )
    block_private_addresses: bool = Field(
        default=False,
        description="Refuse to download scripts from, or deliver webhooks to, hosts that "
        "resolve to private, loopback, link-local or other non-public addresses (cloud "
        "metadata services, internal hosts). Pages and scripts on a site's own allowed "
        "origins are exempt. Off by default so the local demo works; turn it on in "
        "production.",
    )
    private_address_allowlist: str = Field(
        default="",
        max_length=4096,
        description="Comma-separated networks (CIDRs or addresses) that stay reachable "
        "with block_private_addresses on, e.g. an internal webhook receiver's.",
    )
    renderer: Literal["off", "playwright"] = Field(
        default="off",
        description="How sites with render_pages load pages in a browser. off: they keep "
        "their static inventory and the snapshot says rendering was unavailable. playwright: "
        "headless Chromium (pip install 'script-sentinel[render]').",
    )
    render_timeout_seconds: float = Field(
        default=20.0, gt=0, le=120, description="Deadline for a rendered page's load event."
    )
    render_settle_seconds: float = Field(
        default=2.0,
        ge=0,
        le=30,
        description="After the load event, wait at most this long for the network to go "
        "quiet, so scripts that load scripts get the chance to.",
    )
    render_concurrency: int = Field(
        default=2, ge=1, le=16, description="Pages rendered at once per process."
    )
    render_browser_path: str | None = Field(
        default=None, description="A Chromium binary to use instead of Playwright's own."
    )
    render_user_agent: str | None = Field(
        default=None,
        max_length=512,
        description="The browser's User-Agent. Unset keeps the browser's own, so pages that "
        "serve different code to crawlers serve the rendered page what browsers get.",
    )
    explainer: Literal["builtin", "llm"] = Field(
        default="builtin",
        description="Who explains findings in plain language. builtin: deterministic, from "
        "the finding's evidence only, no network. llm: an OpenAI-compatible chat completions "
        "endpoint (a local Ollama, vLLM or llama.cpp server, or a hosted one); it is "
        "advisory and falls back to builtin when the endpoint fails.",
    )
    llm_base_url: str | None = Field(
        default=None,
        max_length=512,
        description="The endpoint's base URL, e.g. http://localhost:11434/v1 for Ollama.",
    )
    llm_model: str | None = Field(default=None, max_length=128, description="The model name.")
    llm_api_key: SecretStr | None = Field(
        default=None, description="Sent as a bearer token, if the endpoint needs one."
    )
    llm_timeout_seconds: float = Field(
        default=60.0, gt=0, le=600, description="Deadline for one explanation request."
    )
    llm_max_input_chars: int = Field(
        default=12_000,
        ge=1_000,
        le=200_000,
        description="Cap on the evidence sent to the model (the diff hunks are cut first).",
    )

    evidence_signing_key_file: str | None = Field(
        default=None,
        description="An Ed25519 private key (PKCS#8 PEM, from `sentinel evidence keygen` or "
        "`openssl genpkey -algorithm ed25519`) that signs evidence exports from the CLI and "
        "the API. Keep it out of reach of the database's administrators; assessors verify "
        "exports against its public key.",
    )
    evidence_signing_key_passphrase: SecretStr | None = Field(
        default=None,
        description="The passphrase of an encrypted signing key (also used by "
        "`sentinel evidence keygen` to encrypt a new one).",
    )

    @model_validator(mode="after")
    def _consistent(self) -> Settings:
        if self.csp_burst < self.csp_max_reports_per_request:
            raise ValueError(
                "csp_burst must be at least csp_max_reports_per_request, or a full batch "
                "could never be accepted"
            )
        if self.csp_buffer_max_reports < max(
            self.csp_flush_reports, self.csp_max_reports_per_request
        ):
            raise ValueError(
                "csp_buffer_max_reports must be at least csp_flush_reports and "
                "csp_max_reports_per_request"
            )
        if self.scan_retry_max_seconds < self.scan_retry_base_seconds:
            raise ValueError("scan_retry_max_seconds must be at least scan_retry_base_seconds")
        if self.webhook_retry_max_seconds < self.webhook_retry_base_seconds:
            raise ValueError(
                "webhook_retry_max_seconds must be at least webhook_retry_base_seconds"
            )
        if self.csp_ingest_mode == "kafka" and not self.kafka_bootstrap_servers:
            raise ValueError("csp_ingest_mode=kafka needs kafka_bootstrap_servers")
        if self.explainer == "llm" and not (self.llm_base_url and self.llm_model):
            raise ValueError("explainer=llm needs llm_base_url and llm_model")
        from script_sentinel.netguard import parse_networks

        parse_networks(self.private_address_allowlist.split(","))
        return self

    def ingest_limits(self) -> IngestLimits:
        from script_sentinel.violations import IngestLimits

        return IngestLimits(
            max_reports=self.csp_max_reports_per_request,
            max_groups=self.csp_max_groups_per_site,
        )

    def retry_policy(self) -> RetryPolicy:
        from script_sentinel.schedule import RetryPolicy

        return RetryPolicy(
            base_seconds=self.scan_retry_base_seconds,
            max_seconds=self.scan_retry_max_seconds,
            alert_after=self.scan_failure_alert_after,
        )

    def delivery_policy(self) -> DeliveryPolicy:
        from script_sentinel.webhooks import DeliveryPolicy

        return DeliveryPolicy(
            max_attempts=self.webhook_max_attempts,
            base_seconds=self.webhook_retry_base_seconds,
            max_seconds=self.webhook_retry_max_seconds,
        )

    def make_renderer(self) -> Renderer | None:
        """The configured renderer, or None when rendering is off. The caller closes it."""
        if self.renderer == "off":
            return None
        from script_sentinel.render import PlaywrightRenderer, RenderLimits

        return PlaywrightRenderer(
            RenderLimits(
                timeout_seconds=self.render_timeout_seconds,
                settle_seconds=self.render_settle_seconds,
                concurrency=self.render_concurrency,
                browser_path=self.render_browser_path,
                user_agent=self.render_user_agent,
                max_response_bytes=self.max_script_bytes,
                max_redirects=self.max_redirects,
            ),
            address_guard=self.address_guard(),
        )

    def make_explainer(self) -> Explainer:
        """The configured explainer. The caller closes it."""
        from script_sentinel.explain import BuiltinExplainer, LlmExplainer, LlmLimits

        if self.explainer == "builtin":
            return BuiltinExplainer()
        # Both are checked by _consistent.
        assert self.llm_base_url is not None
        assert self.llm_model is not None
        return LlmExplainer(
            self.llm_base_url,
            self.llm_model,
            api_key=self.llm_api_key.get_secret_value() if self.llm_api_key else None,
            limits=LlmLimits(
                timeout_seconds=self.llm_timeout_seconds,
                max_input_chars=self.llm_max_input_chars,
            ),
        )

    def signing_passphrase(self) -> bytes | None:
        if self.evidence_signing_key_passphrase is None:
            return None
        return self.evidence_signing_key_passphrase.get_secret_value().encode() or None

    def make_evidence_signer(self) -> Signer | None:
        """The signer for evidence exports, or None without a key. Raises SigningError
        when the key can't be loaded, so a misconfigured key fails at startup."""
        if not self.evidence_signing_key_file:
            return None
        from pathlib import Path

        from script_sentinel.signing import Signer, load_private_key

        path = Path(self.evidence_signing_key_file).expanduser()
        return Signer(load_private_key(path, self.signing_passphrase()))

    def webhook_keys_text(self) -> str | None:
        """The keyring's entries as configured (keys or wrapped keys), or None without
        one. Raises KeyringError when they can't be read."""
        from script_sentinel.sealing import KeyringError

        # Empty counts as unset, so Compose can pass ${SENTINEL_WEBHOOK_KEYS:-} through.
        keys = self.webhook_keys.get_secret_value().strip() if self.webhook_keys else ""
        if keys and self.webhook_keys_file:
            raise KeyringError("set SENTINEL_WEBHOOK_KEYS or SENTINEL_WEBHOOK_KEYS_FILE, not both")
        if keys:
            return keys
        if not self.webhook_keys_file:
            return None
        from pathlib import Path

        path = Path(self.webhook_keys_file).expanduser()
        try:
            return path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise KeyringError(f"cannot read the webhook keys file {path}: {exc}") from None

    def vault_transit(self, transport: httpx.BaseTransport | None = None) -> VaultTransit | None:
        """The Transit client that wraps the keyring, or None if Vault isn't configured.
        Raises KeyringError when it is half-configured. Files (a token, a secret ID, a
        service account token) are read here, so a missing one fails at startup; a login
        happens only when the first Transit request needs it."""
        from script_sentinel.kms import TransitConfig, VaultTransit
        from script_sentinel.sealing import KeyringError

        # Empty strings count as unset (Compose passes ${VAR:-} through).
        addr = (self.vault_addr or "").strip()
        key = (self.vault_transit_key or "").strip()
        method = (self.vault_auth_method or "").strip().lower()
        token = self.vault_token.get_secret_value().strip() if self.vault_token else ""
        token_file = (self.vault_token_file or "").strip()
        login_fields = {
            "SENTINEL_VAULT_ROLE_ID": (self.vault_role_id or "").strip(),
            "SENTINEL_VAULT_SECRET_ID": (
                self.vault_secret_id.get_secret_value().strip() if self.vault_secret_id else ""
            ),
            "SENTINEL_VAULT_SECRET_ID_FILE": (self.vault_secret_id_file or "").strip(),
            "SENTINEL_VAULT_KUBERNETES_ROLE": (self.vault_kubernetes_role or "").strip(),
            "SENTINEL_VAULT_AUTH_MOUNT": (self.vault_auth_mount or "").strip(),
        }
        if not (addr or key or method or token or token_file or any(login_fields.values())):
            return None
        if not addr:
            raise KeyringError(
                "SENTINEL_VAULT_TRANSIT_KEY or a Vault credential is set without "
                "SENTINEL_VAULT_ADDR"
            )
        if not key:
            raise KeyringError("SENTINEL_VAULT_ADDR needs SENTINEL_VAULT_TRANSIT_KEY")
        if method not in {"", "token", "approle", "kubernetes"}:
            raise KeyringError(
                f"SENTINEL_VAULT_AUTH_METHOD {self.vault_auth_method!r} is not token, approle "
                "or kubernetes"
            )
        config_fields: dict[str, Any] = {
            "addr": addr,
            "key": key,
            "mount": self.vault_transit_mount,
            "namespace": (self.vault_namespace or "").strip() or None,
            "ca_cert": (self.vault_ca_cert or "").strip() or None,
            "timeout": self.vault_timeout_seconds,
        }
        if method in {"", "token"}:
            stray = [name for name, value in login_fields.items() if value]
            if stray:
                raise KeyringError(
                    f"{stray[0]} is for logging in: set SENTINEL_VAULT_AUTH_METHOD to approle "
                    "or kubernetes"
                )
            config_fields["token"] = _vault_token(token, token_file)
        else:
            if token or token_file:
                raise KeyringError(
                    f"SENTINEL_VAULT_AUTH_METHOD={method} logs in for a token: don't set "
                    "SENTINEL_VAULT_TOKEN or SENTINEL_VAULT_TOKEN_FILE as well"
                )
            config_fields["login"] = self._vault_login(method, login_fields)
        return VaultTransit(TransitConfig(**config_fields), transport)

    def _vault_login(self, method: str, fields: dict[str, str]) -> VaultLogin:
        from script_sentinel.kms import VaultLogin
        from script_sentinel.sealing import KeyringError

        mount = fields["SENTINEL_VAULT_AUTH_MOUNT"]
        if method == "approle":
            if fields["SENTINEL_VAULT_KUBERNETES_ROLE"]:
                raise KeyringError(
                    "SENTINEL_VAULT_KUBERNETES_ROLE is for SENTINEL_VAULT_AUTH_METHOD=kubernetes"
                )
            role_id = fields["SENTINEL_VAULT_ROLE_ID"]
            if not role_id:
                raise KeyringError(
                    "SENTINEL_VAULT_AUTH_METHOD=approle needs SENTINEL_VAULT_ROLE_ID"
                )
            secret, secret_file = (
                fields["SENTINEL_VAULT_SECRET_ID"],
                fields["SENTINEL_VAULT_SECRET_ID_FILE"],
            )
            if secret and secret_file:
                raise KeyringError(
                    "set SENTINEL_VAULT_SECRET_ID or SENTINEL_VAULT_SECRET_ID_FILE, not both"
                )
            if secret_file:
                secret = _read_secret_file(secret_file, "the Vault secret ID file")
            if not secret:
                raise KeyringError(
                    "SENTINEL_VAULT_AUTH_METHOD=approle needs a secret ID: "
                    "SENTINEL_VAULT_SECRET_ID or SENTINEL_VAULT_SECRET_ID_FILE"
                )
            return VaultLogin("approle", role_id, secret, mount)
        for name in (
            "SENTINEL_VAULT_ROLE_ID",
            "SENTINEL_VAULT_SECRET_ID",
            "SENTINEL_VAULT_SECRET_ID_FILE",
        ):
            if fields[name]:
                raise KeyringError(f"{name} is for SENTINEL_VAULT_AUTH_METHOD=approle")
        role = fields["SENTINEL_VAULT_KUBERNETES_ROLE"]
        if not role:
            raise KeyringError(
                "SENTINEL_VAULT_AUTH_METHOD=kubernetes needs SENTINEL_VAULT_KUBERNETES_ROLE"
            )
        jwt = _read_secret_file(
            self.vault_kubernetes_token_file, "the Kubernetes service account token"
        )
        if not jwt:
            raise KeyringError(
                f"the Kubernetes service account token {self.vault_kubernetes_token_file} is empty"
            )
        return VaultLogin("kubernetes", role, jwt, mount)

    def aws_kms(self, client: Any = None) -> AwsKms | None:
        """The AWS KMS client that wraps the keyring, or None if it isn't configured.
        Raises KeyringError when it is half-configured. Nothing is sent until the first
        request; credentials are looked up then."""
        from script_sentinel.aws_kms import AwsKms, AwsKmsConfig
        from script_sentinel.sealing import KeyringError

        # Empty strings count as unset (Compose passes ${VAR:-} through).
        key_id = (self.aws_kms_key_id or "").strip()
        region = (self.aws_region or "").strip()
        endpoint = (self.aws_kms_endpoint or "").strip()
        if not key_id:
            if region or endpoint:
                raise KeyringError(
                    "SENTINEL_AWS_REGION and SENTINEL_AWS_KMS_ENDPOINT need SENTINEL_AWS_KMS_KEY_ID"
                )
            return None
        config = AwsKmsConfig(
            key_id=key_id,
            region=region or None,
            endpoint=endpoint or None,
            timeout=self.aws_kms_timeout_seconds,
        )
        return AwsKms(config, client)

    def key_service(self, transport: httpx.BaseTransport | None = None) -> KeyService | None:
        """The key service that wraps the keyring (Vault Transit or AWS KMS), or None.
        Raises KeyringError when one is half-configured, or both are."""
        from script_sentinel.sealing import KeyringError

        aws = self.aws_kms()
        try:
            vault = self.vault_transit(transport)
        except KeyringError:
            if aws is not None:
                aws.close()
            raise
        if aws is not None and vault is not None:
            aws.close()
            vault.close()
            raise KeyringError(
                "both Vault Transit (SENTINEL_VAULT_ADDR) and AWS KMS (SENTINEL_AWS_KMS_KEY_ID) "
                "are configured: the keyring is wrapped by one key service, so unset the other"
            )
        return aws if aws is not None else vault

    def webhook_keyring(
        self,
        transport: httpx.BaseTransport | None = None,
        *,
        key_service: KeyService | None = None,
    ) -> Keyring | None:
        """The keyring that seals webhook URLs and secrets, or None to store them as is.
        Wrapped entries are unwrapped with the key service (Vault Transit or AWS KMS) here,
        once. Raises KeyringError when the keys can't be read, parsed or unwrapped, so a
        misconfigured keyring fails at startup. (Checked here rather than when the settings
        load, so an error never echoes the keys.) A ``key_service`` passed in is used, and
        left open, instead of a new one: a caller with more requests to make logs in once."""
        from script_sentinel.sealing import Keyring

        text = self.webhook_keys_text()
        if text is None:
            return None
        if key_service is not None:
            return self._open_keyring(text, key_service)
        # Built even when nothing is wrapped, so a half-configured service fails here too.
        service = self.key_service(transport)
        if service is None:
            return Keyring.parse(text)  # raises if an entry is wrapped
        with service:
            return self._open_keyring(text, service)

    @staticmethod
    def _open_keyring(text: str, service: KeyService) -> Keyring:
        from script_sentinel.kms import KmsError
        from script_sentinel.sealing import Keyring, is_wrapped_entry, parse_entries

        entries = parse_entries(text)
        # Only a keyring with wrapped entries asks the service (and logs in) at all.
        if not any(is_wrapped_entry(value) for _, value in entries):
            return Keyring.parse(text)
        for kid, value in entries:
            if is_wrapped_entry(value) and not service.owns(value):
                raise KmsError(
                    f"key {kid!r} is wrapped as {value.split(':', 1)[0]}:…, but the keyring's "
                    f"key service is {service.name}"
                )
        return Keyring.parse(text, service.unwrap)

    def oidc_config(self) -> OidcConfig | None:
        """How to check people's tokens, or None to accept API keys only. Raises
        OidcConfigError, so a half-configured issuer fails at startup."""
        from script_sentinel.oidc import OidcConfig, OidcConfigError, parse_role_map, split_list

        # Empty counts as unset, so Compose can pass ${SENTINEL_OIDC_ISSUER:-} through.
        if not self.oidc_issuer:
            if self.oidc_audience or self.oidc_role_map:
                raise OidcConfigError(
                    "SENTINEL_OIDC_AUDIENCE and SENTINEL_OIDC_ROLE_MAP need SENTINEL_OIDC_ISSUER"
                )
            return None
        if self.auth_mode == "off":
            raise OidcConfigError(
                "SENTINEL_OIDC_ISSUER has no effect with SENTINEL_AUTH_MODE=off, which lets "
                "everyone in; use api_key"
            )
        return OidcConfig(
            issuer=self.oidc_issuer,
            audiences=split_list(self.oidc_audience),
            grants=parse_role_map(self.oidc_role_map),
            role_claim=self.oidc_role_claim,
            actor_claim=self.oidc_actor_claim,
            jwks_url=self.oidc_jwks_url or None,
        )

    def triage_login_config(self, oidc: OidcConfig | None) -> LoginConfig | None:
        """How the triage page signs people in, or None for pasted keys and tokens only.
        Raises OidcConfigError when the settings can't work together."""
        from script_sentinel.oidc import OidcConfigError
        from script_sentinel.oidc_login import LoginConfig

        if not self.triage_oidc_client_id:
            return None
        if oidc is None:
            raise OidcConfigError("SENTINEL_TRIAGE_OIDC_CLIENT_ID needs SENTINEL_OIDC_ISSUER")
        if not self.triage_ui_enabled:
            raise OidcConfigError(
                "SENTINEL_TRIAGE_OIDC_CLIENT_ID has no effect with SENTINEL_TRIAGE_UI_ENABLED=false"
            )
        secret = self.triage_oidc_client_secret
        config = LoginConfig(
            client_id=self.triage_oidc_client_id,
            scope=" ".join(self.triage_oidc_scopes.split()),
            token=self.triage_oidc_token,
            client_secret=secret.get_secret_value() if secret else None,
            redirect_url=self.triage_oidc_redirect_url or None,
        )
        config.check(oidc)
        return config

    def triage_session_config(self, login: LoginConfig | None) -> SessionConfig | None:
        """How long triage sign-ins are kept, or None when they aren't. Raises
        OidcConfigError when sessions are asked for without a sign-in to keep."""
        from script_sentinel.oidc import OidcConfigError
        from script_sentinel.triage_sessions import SessionConfig

        if not self.triage_session_hours:
            return None
        if login is None:
            raise OidcConfigError(
                "SENTINEL_TRIAGE_SESSION_HOURS needs SENTINEL_TRIAGE_OIDC_CLIENT_ID: a session "
                "keeps a sign-in through the identity provider"
            )
        return SessionConfig(
            max_age=timedelta(hours=self.triage_session_hours),
            idle=timedelta(minutes=self.triage_session_idle_minutes),
        )

    def fetch_limits(self) -> FetchLimits:
        from script_sentinel.fetch import FetchLimits

        return FetchLimits(
            timeout_seconds=self.fetch_timeout_seconds,
            max_page_bytes=self.max_page_bytes,
            max_redirects=self.max_redirects,
            user_agent=self.user_agent,
            max_script_bytes=self.max_script_bytes,
        )

    def address_guard(self) -> AddressGuard | None:
        """The guard for outbound script and webhook connections, or None when it's off."""
        if not self.block_private_addresses:
            return None
        from script_sentinel.netguard import AddressGuard, parse_networks

        return AddressGuard(allowed=parse_networks(self.private_address_allowlist.split(",")))


def _read_secret_file(name: str, what: str) -> str:
    """The stripped contents of a mounted secret; raises KeyringError (naming the file,
    never its contents) when it can't be read."""
    from pathlib import Path

    from script_sentinel.sealing import KeyringError

    path = Path(name).expanduser()
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise KeyringError(f"cannot read {what} {path}: {exc}") from None


def _vault_token(token: str, token_file: str) -> str:
    """The token for token authentication, from the setting or its file."""
    from script_sentinel.sealing import KeyringError

    if token and token_file:
        raise KeyringError("set SENTINEL_VAULT_TOKEN or SENTINEL_VAULT_TOKEN_FILE, not both")
    if token_file:
        token = _read_secret_file(token_file, "the Vault token file")
    if not token:
        raise KeyringError(
            "SENTINEL_VAULT_ADDR needs a token: SENTINEL_VAULT_TOKEN or "
            "SENTINEL_VAULT_TOKEN_FILE, or a login (SENTINEL_VAULT_AUTH_METHOD=approle or "
            "kubernetes)"
        )
    return token
