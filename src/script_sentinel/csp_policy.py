"""Content-Security-Policy as data: parsing, serializing and deciding what a policy allows.

This is the part of CSP Level 3 needed to answer two questions about the inventory and the
reports a site already has:

* Would this policy let *this* ``<script>`` run on *this* page? External scripts go
  through the ``script-src-elem`` pre-request check (nonce, then integrity against hash
  sources, then ``'strict-dynamic'``, then the URL); inline blocks through the inline check
  (``'unsafe-inline'`` unless a nonce or hash disables it, then the nonce, then the hash).
* Would this policy block *this* reported resource? A URL, a scheme or a keyword such as
  ``inline`` or ``eval``, under the directive the report names and its fallbacks.

What can't be decided from stored data comes back as :attr:`Outcome.UNKNOWN` rather than a
guess: an inline block reported by a browser carries no body to hash, and a nonce is only
kept as a short digest (see ``inventory.ParsedScript.nonce_digest``), which this module
compares against the digests of the policy's nonces.

Everything here is pure: no database, no I/O.
"""

from __future__ import annotations

import base64
import binascii
import enum
import hashlib
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

# --- The grammar --------------------------------------------------------------------------------

KEYWORDS = frozenset(
    {
        "'self'",
        "'none'",
        "'unsafe-inline'",
        "'unsafe-eval'",
        "'strict-dynamic'",
        "'unsafe-hashes'",
        "'report-sample'",
        "'unsafe-allow-redirects'",
        "'wasm-unsafe-eval'",
        "'inline-speculation-rules'",
    }
)
HASH_ALGORITHMS = ("sha256", "sha384", "sha512")
# Written into suggested policies where the server must put a fresh nonce per response.
# When a policy is evaluated it stands for "the nonce this page's scripts carry".
NONCE_PLACEHOLDER = "'nonce-{nonce}'"
_PLACEHOLDER_VALUE = "{nonce}"

# Directives whose value is a source list. Anything else (report-uri, sandbox, …) is kept
# as written but never matched against.
FETCH_DIRECTIVES = frozenset(
    {
        "default-src",
        "child-src",
        "connect-src",
        "font-src",
        "frame-src",
        "img-src",
        "manifest-src",
        "media-src",
        "object-src",
        "script-src",
        "script-src-elem",
        "script-src-attr",
        "style-src",
        "style-src-elem",
        "style-src-attr",
        "worker-src",
    }
)
NAVIGATION_DIRECTIVES = frozenset({"base-uri", "form-action", "frame-ancestors"})
SOURCE_LIST_DIRECTIVES = FETCH_DIRECTIVES | NAVIGATION_DIRECTIVES
OTHER_DIRECTIVES = frozenset(
    {
        "report-uri",
        "report-to",
        "sandbox",
        "upgrade-insecure-requests",
        "block-all-mixed-content",
        "require-trusted-types-for",
        "trusted-types",
        "webrtc",
    }
)
KNOWN_DIRECTIVES = SOURCE_LIST_DIRECTIVES | OTHER_DIRECTIVES

# The order directives are written in when a policy is serialized; unknown ones go last.
_ORDER = (
    "default-src",
    "script-src",
    "script-src-elem",
    "script-src-attr",
    "style-src",
    "style-src-elem",
    "style-src-attr",
    "img-src",
    "font-src",
    "connect-src",
    "media-src",
    "frame-src",
    "child-src",
    "worker-src",
    "manifest-src",
    "object-src",
    "base-uri",
    "form-action",
    "frame-ancestors",
    "upgrade-insecure-requests",
    "block-all-mixed-content",
    "require-trusted-types-for",
    "trusted-types",
    "sandbox",
    "webrtc",
    "report-uri",
    "report-to",
)

_DIRECTIVE_NAME = re.compile(r"[a-z0-9-]+")
_SCHEME = r"[a-z][a-z0-9+.-]*"
_SCHEME_SOURCE = re.compile(rf"({_SCHEME}):")
_HOST_SOURCE = re.compile(
    rf"(?:(?P<scheme>{_SCHEME})://)?"
    r"(?P<host>\*|(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*)"
    r"(?::(?P<port>[0-9]+|\*))?"
    r"(?P<path>/[^;,]*)?"
)
_NONCE = re.compile(r"'nonce-([A-Za-z0-9+/_=-]+)'")
_HASH = re.compile(r"'(sha256|sha384|sha512)-([A-Za-z0-9+/_=-]+)'")
_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21}
_NETWORK_SCHEMES = frozenset({"http", "https", "ws", "wss"})


def fallback_list(directive: str) -> tuple[str, ...]:
    """The directives that govern ``directive``, most specific first (CSP3 §6.8.3)."""
    name = directive.lower()
    if name in ("script-src-elem", "script-src-attr"):
        return (name, "script-src", "default-src")
    if name in ("style-src-elem", "style-src-attr"):
        return (name, "style-src", "default-src")
    if name == "worker-src":
        return ("worker-src", "child-src", "script-src", "default-src")
    if name == "frame-src":
        return ("frame-src", "child-src", "default-src")
    if name in FETCH_DIRECTIVES and name != "default-src":
        return (name, "default-src")
    return (name,)


# --- Source expressions ------------------------------------------------------------------------


class SourceKind(enum.StrEnum):
    KEYWORD = "keyword"
    NONCE = "nonce"
    HASH = "hash"
    SCHEME = "scheme"
    HOST = "host"
    WILDCARD = "wildcard"  # a lone *


@dataclass(frozen=True, slots=True)
class Source:
    """One source expression of a source list, classified."""

    text: str  # as written, keywords lowercased
    kind: SourceKind
    scheme: str | None = None  # scheme and host sources
    host: str | None = None  # host sources, lowercased; may start with "*."
    port: str | None = None  # host sources: digits or "*"
    path: str | None = None  # host sources
    value: str | None = None  # the nonce, or the hash's base64 value
    algorithm: str | None = None  # hash sources


def parse_source(text: str) -> Source | None:
    """Classify a source expression, or None if it isn't a valid one."""
    lowered = text.lower()
    if lowered in KEYWORDS:
        return Source(lowered, SourceKind.KEYWORD)
    if text == "*":
        return Source("*", SourceKind.WILDCARD)
    if lowered == NONCE_PLACEHOLDER:
        return Source(NONCE_PLACEHOLDER, SourceKind.NONCE, value=_PLACEHOLDER_VALUE)
    match = _NONCE.fullmatch(text)
    if match is None and lowered.startswith("'nonce-"):
        match = _NONCE.fullmatch("'nonce-" + text[7:])
    if match:
        return Source(text, SourceKind.NONCE, value=match.group(1))
    match = _HASH.fullmatch(text[:1] + lowered[1:7] + text[7:]) if len(text) > 8 else None
    if match:
        return Source(text, SourceKind.HASH, algorithm=match.group(1), value=match.group(2))
    match = _SCHEME_SOURCE.fullmatch(lowered)
    if match:
        return Source(lowered, SourceKind.SCHEME, scheme=match.group(1))
    match = _HOST_SOURCE.fullmatch(_lower_authority(text))
    if match and not text.startswith("'"):
        return Source(
            text,
            SourceKind.HOST,
            scheme=match.group("scheme").lower() if match.group("scheme") else None,
            host=match.group("host").lower(),
            port=match.group("port"),
            path=match.group("path") or None,
        )
    return None


def _lower_authority(text: str) -> str:
    """Lowercase the scheme and host of a host source, but not its path."""
    rest_start = text.find("://")
    authority_start = 0 if rest_start < 0 else rest_start + 3
    slash = text.find("/", authority_start)
    if slash < 0:
        return text.lower()
    return text[:slash].lower() + text[slash:]


# --- Policies -----------------------------------------------------------------------------------


@dataclass(slots=True)
class Policy:
    """One serialized policy: its directives in the order written, first occurrence wins."""

    directives: dict[str, list[str]] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def get(self, name: str) -> list[str] | None:
        return self.directives.get(name)

    def sources(self, name: str) -> list[Source]:
        return [s for s in (parse_source(t) for t in self.directives.get(name, [])) if s]

    def governing(self, directive: str) -> str | None:
        """The directive in this policy that applies to ``directive`` (with fallback)."""
        return next((d for d in fallback_list(directive) if d in self.directives), None)

    def serialize(self) -> str:
        return serialize(self.directives)


def parse_policy(text: str) -> Policy:
    """Parse one serialized policy (CSP3 §2.2.1).

    Directive names are lowercased; a repeated directive is ignored (browsers keep the
    first) and noted in ``warnings``, as are unknown directives and sources that aren't
    valid expressions (which browsers ignore too).
    """
    policy = Policy()
    for token in text.split(";"):
        token = token.strip()
        if not token:
            continue
        name, *values = token.split()
        name = name.lower()
        if not _DIRECTIVE_NAME.fullmatch(name):
            policy.warnings.append(f"ignored a directive with an invalid name: {name[:40]}")
            continue
        if name in policy.directives:
            policy.warnings.append(f"{name} appears more than once; browsers use the first")
            continue
        if name not in KNOWN_DIRECTIVES:
            policy.warnings.append(f"unknown directive {name}")
        if name in SOURCE_LIST_DIRECTIVES:
            kept: list[str] = []
            for value in values:
                source = parse_source(value)
                if source is None:
                    policy.warnings.append(f"{name}: {value[:80]} is not a valid source")
                    continue
                kept.append(source.text)
            values = kept
        policy.directives[name] = values
    return policy


def parse_header(value: str) -> list[Policy]:
    """A header value can carry several policies separated by commas; each is enforced."""
    return [parse_policy(part) for part in value.split(",") if part.strip()]


def serialize(directives: Mapping[str, Sequence[str]]) -> str:
    """``default-src 'self'; script-src …`` with directives in a conventional order."""
    rank = {name: i for i, name in enumerate(_ORDER)}
    names = sorted(directives, key=lambda n: (rank.get(n, len(rank)), n))
    return "; ".join(" ".join([name, *directives[name]]) for name in names)


# --- Matching -----------------------------------------------------------------------------------


class Outcome(enum.StrEnum):
    ALLOWED = "allowed"
    BLOCKED = "blocked"
    UNKNOWN = "unknown"  # depends on something the stored data doesn't have


@dataclass(frozen=True, slots=True)
class Url:
    scheme: str
    host: str
    port: int | None
    path: str

    @property
    def effective_port(self) -> int | None:
        return self.port if self.port is not None else _DEFAULT_PORTS.get(self.scheme)


def default_port(scheme: str) -> int | None:
    return _DEFAULT_PORTS.get(scheme)


def parse_url(value: str) -> Url | None:
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return None
    if not parts.scheme or not parts.hostname:
        return None
    return Url(parts.scheme.lower(), parts.hostname.lower(), port, parts.path or "/")


def _scheme_part_matches(expression: str, url_scheme: str) -> bool:
    """CSP3 §6.7.2.8: http: also matches https:, ws: matches wss:, http: and https:."""
    return (
        expression == url_scheme
        or (expression == "http" and url_scheme == "https")
        or (expression == "ws" and url_scheme in ("wss", "http", "https"))
        or (expression == "wss" and url_scheme == "https")
    )


def _host_part_matches(expression: str, host: str) -> bool:
    if expression == "*":
        return True
    if expression.startswith("*."):
        return host.endswith(expression[1:])
    return expression == host


def _port_part_matches(source: Source, url: Url) -> bool:
    if source.port == "*":
        return True
    url_port = url.effective_port
    if source.port is None:
        return url_port == _DEFAULT_PORTS.get(url.scheme)
    port = int(source.port)
    if port == url_port:
        return True
    # A source naming port 80 still matches the upgraded port 443.
    return port == 80 and url_port == 443 and url.scheme in ("https", "wss")


def _path_part_matches(expression: str | None, path: str) -> bool:
    if not expression or expression == "/":
        return True
    wanted = unquote(expression)
    actual = unquote(path)
    if wanted.endswith("/"):
        return actual.startswith(wanted)
    return actual == wanted


def url_matches(source: Source, url: Url, self_origin: Url | None) -> bool:
    """CSP3 §6.7.2.6 "Does url match expression in origin", without redirects."""
    if source.kind is SourceKind.WILDCARD:
        return url.scheme in _NETWORK_SCHEMES or (
            self_origin is not None and url.scheme == self_origin.scheme
        )
    if source.kind is SourceKind.SCHEME:
        assert source.scheme is not None
        return _scheme_part_matches(source.scheme, url.scheme)
    if source.kind is SourceKind.HOST:
        assert source.host is not None
        if source.scheme is not None:
            if not _scheme_part_matches(source.scheme, url.scheme):
                return False
        elif self_origin is None or not _scheme_part_matches(self_origin.scheme, url.scheme):
            return False
        return (
            _host_part_matches(source.host, url.host)
            and _port_part_matches(source, url)
            and _path_part_matches(source.path, url.path)
        )
    if source.text == "'self'" and self_origin is not None:
        if url.host != self_origin.host:
            return False
        if url.scheme == self_origin.scheme and url.effective_port == self_origin.effective_port:
            return True
        # An upgrade to the secure scheme on the default port still counts as 'self'.
        return (
            (self_origin.scheme, url.scheme) in (("http", "https"), ("ws", "wss"))
            and self_origin.effective_port == _DEFAULT_PORTS[self_origin.scheme]
            and url.effective_port == _DEFAULT_PORTS[url.scheme]
        )
    return False


def list_matches_url(sources: Iterable[Source], url: Url, self_origin: Url | None) -> bool:
    # 'none' matches nothing, so a list of just 'none' blocks everything.
    return any(url_matches(s, url, self_origin) for s in sources)


def nonce_digest(nonce: str) -> str:
    """The same short digest the scanner stores for a ``nonce`` attribute."""
    return hashlib.sha256(nonce.encode("utf-8")).hexdigest()[:16]


def _b64(value: str) -> bytes | None:
    # Base64 and base64url, with or without padding.
    value = value.replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(value + "=" * (-len(value) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def body_digests(body: str) -> dict[str, bytes]:
    """The digests a hash source can name, for an inline body (UTF-8, as CSP hashes it)."""
    data = body.encode("utf-8")
    return {alg: hashlib.new(alg, data).digest() for alg in HASH_ALGORITHMS}


def hash_source(algorithm: str, digest: bytes) -> str:
    return f"'{algorithm}-{base64.b64encode(digest).decode('ascii')}'"


def integrity_items(integrity: str | None) -> list[tuple[str, bytes]]:
    """``(algorithm, digest)`` for each usable item of an ``integrity`` attribute."""
    items: list[tuple[str, bytes]] = []
    for token in (integrity or "").split():
        algorithm, _, rest = token.partition("-")
        digest = _b64(rest.split("?", 1)[0])
        if algorithm.lower() in HASH_ALGORITHMS and digest:
            items.append((algorithm.lower(), digest))
    return items


@dataclass(frozen=True, slots=True)
class ScriptElement:
    """A ``<script>`` element as the scanner saw it, reduced to what CSP looks at.

    ``digests`` holds the body's digests by algorithm for inline blocks. At least SHA-384 is
    known for every inline block; SHA-256 and SHA-512 only when the body was kept.
    """

    inline: bool
    url: str | None = None  # external scripts
    nonce_digest: str | None = None
    integrity: str | None = None
    digests: Mapping[str, bytes] = field(default_factory=dict)
    # False for scripts other scripts inserted at runtime and for module imports, which
    # 'strict-dynamic' trusts (CSP3 §6.7.1.1: their parser metadata is not-parser-inserted).
    parser_inserted: bool = True
    # A module import: fetched with the importing script's nonce, which isn't recorded.
    module_import: bool = False


@dataclass(frozen=True, slots=True)
class Check:
    outcome: Outcome
    directive: str | None  # the directive that decided, None when nothing applies
    reason: str


def _hash_matches(source: Source, digests: Mapping[str, bytes]) -> bool | None:
    """Whether a hash source names the body; None when that digest isn't known."""
    assert source.algorithm is not None
    assert source.value is not None
    known = digests.get(source.algorithm)
    if known is None:
        return None
    return _b64(source.value) == known


def check_script(policy: Policy, element: ScriptElement, page: Url | None) -> Check:
    """Whether one policy lets a ``<script>`` run (CSP3 §6.7.1.1, §6.7.3.3)."""
    directive = policy.governing("script-src-elem")
    if directive is None:
        return Check(Outcome.ALLOWED, None, "no script-src-elem, script-src or default-src")
    sources = policy.sources(directive)
    nonces = [s for s in sources if s.kind is SourceKind.NONCE]
    hashes = [s for s in sources if s.kind is SourceKind.HASH]
    strict_dynamic = any(s.text == "'strict-dynamic'" for s in sources)
    if element.nonce_digest is not None and any(
        s.value == _PLACEHOLDER_VALUE or nonce_digest(s.value or "") == element.nonce_digest
        for s in nonces
    ):
        return Check(Outcome.ALLOWED, directive, "its nonce matches")
    if strict_dynamic and not element.parser_inserted:
        return Check(
            Outcome.ALLOWED,
            directive,
            "'strict-dynamic' trusts scripts that allowed scripts load (if what loaded it runs)",
        )
    if not element.inline:
        check = _check_external(directive, sources, hashes, strict_dynamic, element, page)
        if check.outcome is Outcome.BLOCKED and element.module_import and nonces:
            return Check(
                Outcome.UNKNOWN,
                directive,
                "module imports carry the importing script's nonce, which isn't recorded",
            )
        return check
    # The inline check: 'unsafe-inline' counts only without nonces, hashes or strict-dynamic.
    if (
        any(s.text == "'unsafe-inline'" for s in sources)
        and not nonces
        and not hashes
        and not strict_dynamic
    ):
        return Check(Outcome.ALLOWED, directive, "'unsafe-inline' allows every inline script")
    unknown = False
    for source in hashes:
        matched = _hash_matches(source, element.digests)
        if matched:
            return Check(Outcome.ALLOWED, directive, f"its {source.algorithm} hash is listed")
        unknown = unknown or matched is None
    if unknown:
        return Check(
            Outcome.UNKNOWN, directive, "a listed hash uses an algorithm whose digest isn't kept"
        )
    if nonces and element.nonce_digest is None:
        return Check(Outcome.BLOCKED, directive, "it has no nonce and its hash isn't listed")
    if nonces:
        return Check(Outcome.BLOCKED, directive, "its nonce doesn't match and no hash is listed")
    return Check(Outcome.BLOCKED, directive, "inline scripts need a nonce or a listed hash")


def _check_external(
    directive: str,
    sources: list[Source],
    hashes: list[Source],
    strict_dynamic: bool,
    element: ScriptElement,
    page: Url | None,
) -> Check:
    items = integrity_items(element.integrity)
    listed = {(s.algorithm, _b64(s.value or "")) for s in hashes}
    if items and all(item in listed for item in items):
        return Check(Outcome.ALLOWED, directive, "its integrity hashes are listed")
    if strict_dynamic:
        return Check(
            Outcome.BLOCKED,
            directive,
            "'strict-dynamic' ignores host sources; it needs a nonce or listed integrity",
        )
    url = parse_url(element.url or "")
    if url is None:
        return Check(Outcome.BLOCKED, directive, "its URL can't be matched")
    if list_matches_url(sources, url, page):
        return Check(Outcome.ALLOWED, directive, "its URL matches a source")
    return Check(Outcome.BLOCKED, directive, "its URL matches no source")


def check_scripts(policies: Sequence[Policy], element: ScriptElement, page: Url | None) -> Check:
    """Several policies are all enforced: the first that blocks decides."""
    worst = Check(Outcome.ALLOWED, None, "no policy")
    for policy in policies:
        check = check_script(policy, element, page)
        if check.outcome is Outcome.BLOCKED:
            return check
        if check.outcome is Outcome.UNKNOWN or worst.directive is None:
            worst = check
    return worst


def check_resource(
    policy: Policy, directive: str, blocked: str, kind: str, page: Url | None
) -> Check:
    """Whether a policy blocks a reported resource.

    ``kind`` and ``blocked`` are as stored for a violation group (``csp_reports``): a URL,
    a scheme such as ``data:``, or a keyword such as ``inline`` or ``eval``.
    """
    governing = policy.governing(directive)
    if governing is None:
        return Check(Outcome.ALLOWED, None, f"nothing governs {directive}")
    sources = policy.sources(governing)
    texts = {s.text for s in sources}
    if kind == "url":
        url = parse_url(blocked)
        if url is None:
            return Check(Outcome.UNKNOWN, governing, "the reported URL can't be matched")
        if any(s.text == "'strict-dynamic'" for s in sources) and directive.startswith("script"):
            return Check(Outcome.UNKNOWN, governing, "'strict-dynamic' depends on what loaded it")
        if list_matches_url(sources, url, page):
            return Check(Outcome.ALLOWED, governing, "the URL matches a source")
        if any(s.kind is SourceKind.NONCE for s in sources):
            return Check(Outcome.UNKNOWN, governing, "no source matches; a nonce might")
        return Check(Outcome.BLOCKED, governing, "the URL matches no source")
    if kind == "scheme":
        scheme = blocked.rstrip(":")
        if any(s.kind is SourceKind.SCHEME and s.scheme == scheme for s in sources):
            return Check(Outcome.ALLOWED, governing, f"{scheme}: is listed")
        return Check(Outcome.BLOCKED, governing, f"{scheme}: isn't listed")
    if kind == "keyword" and blocked == "inline":
        nonce_or_hash = any(s.kind in (SourceKind.NONCE, SourceKind.HASH) for s in sources)
        if "'unsafe-inline'" in texts and not nonce_or_hash and "'strict-dynamic'" not in texts:
            return Check(Outcome.ALLOWED, governing, "'unsafe-inline' is listed")
        if nonce_or_hash:
            return Check(Outcome.UNKNOWN, governing, "depends on the block's nonce or hash")
        return Check(Outcome.BLOCKED, governing, "inline code isn't allowed")
    if kind == "keyword" and blocked in ("eval", "wasm-eval"):
        allowing = {"'unsafe-eval'"} | ({"'wasm-unsafe-eval'"} if blocked == "wasm-eval" else set())
        if texts & allowing:
            return Check(Outcome.ALLOWED, governing, f"{sorted(texts & allowing)[0]} is listed")
        return Check(Outcome.BLOCKED, governing, f"{blocked} isn't allowed")
    return Check(Outcome.UNKNOWN, governing, f"can't evaluate a {kind} report")


def check_resources(
    policies: Sequence[Policy], directive: str, blocked: str, kind: str, page: Url | None
) -> Check:
    worst = Check(Outcome.ALLOWED, None, "no policy")
    for policy in policies:
        check = check_resource(policy, directive, blocked, kind, page)
        if check.outcome is Outcome.BLOCKED:
            return check
        if check.outcome is Outcome.UNKNOWN or worst.directive is None:
            worst = check
    return worst


# --- Comparing policies -------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DirectiveDiff:
    directive: str
    only_in_a: list[str]
    only_in_b: list[str]
    missing_in: str | None  # "a" or "b" when the directive is absent from one side

    def to_dict(self) -> dict[str, object]:
        return {
            "directive": self.directive,
            "only_in_a": self.only_in_a,
            "only_in_b": self.only_in_b,
            "missing_in": self.missing_in,
        }


def diff(a: Policy, b: Policy) -> list[DirectiveDiff]:
    """Directive by directive, the sources one policy has and the other doesn't.

    Nonces are compared as "a nonce" (their values change per response).
    """

    def norm(values: list[str]) -> list[str]:
        out: list[str] = []
        for value in values:
            source = parse_source(value)
            text = "'nonce-…'" if source and source.kind is SourceKind.NONCE else value
            if text not in out:
                out.append(text)
        return out

    rank = {name: i for i, name in enumerate(_ORDER)}
    names = sorted(set(a.directives) | set(b.directives), key=lambda n: (rank.get(n, 99), n))
    out: list[DirectiveDiff] = []
    for name in names:
        left, right = a.directives.get(name), b.directives.get(name)
        if left is not None and right is not None:
            la, rb = norm(left), norm(right)
            only_a = [v for v in la if v not in rb]
            only_b = [v for v in rb if v not in la]
            if only_a or only_b:
                out.append(DirectiveDiff(name, only_a, only_b, None))
        elif left is None:
            out.append(DirectiveDiff(name, [], norm(right or []), "a"))
        else:
            out.append(DirectiveDiff(name, norm(left), [], "b"))
    return out


def weaknesses(policy: Policy) -> list[str]:
    """What makes a policy weaker than it looks, in plain words."""
    found: list[str] = []
    script = policy.governing("script-src-elem")
    if script is None:
        found.append("no script-src or default-src: scripts are not restricted")
    else:
        sources = policy.sources(script)
        texts = {s.text for s in sources}
        nonce_or_hash = any(s.kind in (SourceKind.NONCE, SourceKind.HASH) for s in sources)
        if "'unsafe-inline'" in texts and not nonce_or_hash and "'strict-dynamic'" not in texts:
            found.append(f"{script} allows 'unsafe-inline': any injected inline script runs")
        if "'unsafe-eval'" in texts:
            found.append(f"{script} allows 'unsafe-eval'")
        if any(s.kind is SourceKind.WILDCARD for s in sources):
            found.append(f"{script} allows * (any host)")
        broad = sorted(
            s.text
            for s in sources
            if (s.kind is SourceKind.SCHEME and s.scheme in ("https", "http", "data", "blob"))
            or (s.kind is SourceKind.HOST and s.host == "*")
        )
        if broad and "'strict-dynamic'" not in texts:
            found.append(f"{script} allows {', '.join(broad)}: far wider than an allowlist")
    objects = policy.governing("object-src")
    if objects is None or {s.text for s in policy.sources(objects)} != {"'none'"}:
        found.append("object-src is not 'none': plugins can load script-capable content")
    if "base-uri" not in policy.directives:
        found.append("no base-uri: an injected <base> can redirect relative script URLs")
    if "report-uri" not in policy.directives and "report-to" not in policy.directives:
        found.append("no report-uri or report-to: violations go unseen")
    return found
