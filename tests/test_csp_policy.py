"""Parsing, serializing and evaluating Content-Security-Policy (CSP Level 3 semantics)."""

from __future__ import annotations

import base64
import hashlib

import pytest

from script_sentinel import csp_policy
from script_sentinel.csp_policy import (
    NONCE_PLACEHOLDER,
    Outcome,
    Policy,
    ScriptElement,
    SourceKind,
    body_digests,
    check_resource,
    check_resources,
    check_script,
    check_scripts,
    diff,
    fallback_list,
    hash_source,
    integrity_items,
    list_matches_url,
    nonce_digest,
    parse_header,
    parse_policy,
    parse_source,
    parse_url,
    serialize,
    url_matches,
    weaknesses,
)

PAGE = parse_url("https://shop.test/checkout")
BODY = "window.cfg = {a: 1};"


def _sri(alg: str, body: str) -> str:
    return f"{alg}-" + base64.b64encode(hashlib.new(alg, body.encode()).digest()).decode()


def _inline(
    body: str = BODY, *, nonce: str | None = None, all_digests: bool = True
) -> ScriptElement:
    digests = body_digests(body)
    if not all_digests:
        digests = {"sha384": digests["sha384"]}
    return ScriptElement(
        inline=True, nonce_digest=nonce_digest(nonce) if nonce else None, digests=digests
    )


def _external(url: str, *, nonce: str | None = None, integrity: str | None = None) -> ScriptElement:
    return ScriptElement(
        inline=False,
        url=url,
        nonce_digest=nonce_digest(nonce) if nonce else None,
        integrity=integrity,
    )


# --- Parsing ---------------------------------------------------------------------------------


def test_parse_policy_keeps_the_first_directive_and_notes_problems() -> None:
    policy = parse_policy(
        "Script-Src 'SELF' https://CDN.Vendor.test/Path/a.js 'nonce-abc' bogus^; "
        "script-src https://other.test; ;  x-custom foo; img-src data: *; "
        "report-uri /csp; inv@lid a"
    )
    assert policy.directives == {
        "script-src": ["'self'", "https://CDN.Vendor.test/Path/a.js", "'nonce-abc'"],
        "x-custom": ["foo"],
        "img-src": ["data:", "*"],
        "report-uri": ["/csp"],
    }
    assert policy.warnings == [
        "script-src: bogus^ is not a valid source",
        "script-src appears more than once; browsers use the first",
        "unknown directive x-custom",
        "ignored a directive with an invalid name: inv@lid",
    ]
    assert policy.get("img-src") == ["data:", "*"]
    assert policy.get("font-src") is None


def test_parse_header_splits_policies_on_commas() -> None:
    policies = parse_header("script-src 'self', object-src 'none' ,")
    assert [p.directives for p in policies] == [
        {"script-src": ["'self'"]},
        {"object-src": ["'none'"]},
    ]


@pytest.mark.parametrize(
    ("text", "kind", "fields"),
    [
        ("'self'", SourceKind.KEYWORD, {}),
        ("'UNSAFE-INLINE'", SourceKind.KEYWORD, {}),
        ("*", SourceKind.WILDCARD, {}),
        ("'nonce-abc+/=_-'", SourceKind.NONCE, {"value": "abc+/=_-"}),
        ("'NONCE-abc'", SourceKind.NONCE, {"value": "abc"}),
        (NONCE_PLACEHOLDER, SourceKind.NONCE, {"value": "{nonce}"}),
        ("'sha256-AbC='", SourceKind.HASH, {"algorithm": "sha256", "value": "AbC="}),
        ("'SHA512-xyz'", SourceKind.HASH, {"algorithm": "sha512", "value": "xyz"}),
        ("https:", SourceKind.SCHEME, {"scheme": "https"}),
        ("Data:", SourceKind.SCHEME, {"scheme": "data"}),
        ("cdn.test", SourceKind.HOST, {"host": "cdn.test", "scheme": None}),
        (
            "HTTPS://*.Vendor.test:8443/Lib/",
            SourceKind.HOST,
            {"scheme": "https", "host": "*.vendor.test", "port": "8443", "path": "/Lib/"},
        ),
        ("https://cdn.test:*", SourceKind.HOST, {"port": "*"}),
        ("127.0.0.1:8001", SourceKind.HOST, {"host": "127.0.0.1", "port": "8001"}),
    ],
)
def test_parse_source_classifies(text: str, kind: SourceKind, fields: dict[str, str]) -> None:
    source = parse_source(text)
    assert source is not None
    assert source.kind is kind
    for key, value in fields.items():
        assert getattr(source, key) == value


@pytest.mark.parametrize(
    "text", ["'unknown'", "'nonce-'", "'sha1-abc'", "https://[::1]", "a b", "'sha256-'", "/p"]
)
def test_parse_source_rejects(text: str) -> None:
    assert parse_source(text) is None


def test_serialize_orders_directives_conventionally() -> None:
    text = serialize(
        {"report-uri": ["/r"], "zz-custom": [], "script-src": ["'self'"], "default-src": ["'none'"]}
    )
    assert text == "default-src 'none'; script-src 'self'; report-uri /r; zz-custom"
    assert Policy({"img-src": ["*"]}).serialize() == "img-src *"


@pytest.mark.parametrize(
    ("directive", "chain"),
    [
        ("script-src-elem", ("script-src-elem", "script-src", "default-src")),
        ("style-src-attr", ("style-src-attr", "style-src", "default-src")),
        ("worker-src", ("worker-src", "child-src", "script-src", "default-src")),
        ("frame-src", ("frame-src", "child-src", "default-src")),
        ("img-src", ("img-src", "default-src")),
        ("default-src", ("default-src",)),
        ("form-action", ("form-action",)),
        ("Base-URI", ("base-uri",)),
    ],
)
def test_fallback_list(directive: str, chain: tuple[str, ...]) -> None:
    assert fallback_list(directive) == chain


# --- URL matching ----------------------------------------------------------------------------


def _matches(source: str, url: str, page: str | None = "https://shop.test/") -> bool:
    parsed = parse_source(source)
    target = parse_url(url)
    assert parsed is not None
    assert target is not None
    return url_matches(parsed, target, parse_url(page) if page else None)


@pytest.mark.parametrize(
    ("source", "url", "expected"),
    [
        ("*", "https://any.test/x", True),
        ("*", "wss://any.test/x", True),
        ("*", "ftp://any.test/x", False),
        ("https:", "https://any.test/", True),
        ("http:", "https://any.test/", True),
        ("https:", "http://any.test/", False),
        ("ws:", "https://any.test/", True),
        ("wss:", "https://any.test/", True),
        ("cdn.test", "https://cdn.test/a.js", True),
        ("cdn.test", "http://cdn.test/a.js", False),  # the page is https
        ("http://cdn.test", "https://cdn.test/a.js", True),  # upgrade
        ("https://cdn.test", "http://cdn.test/a.js", False),
        ("https://*.cdn.test", "https://a.b.cdn.test/x", True),
        ("https://*.cdn.test", "https://cdn.test/x", False),
        ("https://*", "https://anything.test/x", True),
        ("https://cdn.test", "https://cdn.test:8443/x", False),
        ("https://cdn.test:8443", "https://cdn.test:8443/x", True),
        ("https://cdn.test:*", "https://cdn.test:9/x", True),
        ("http://cdn.test:80", "https://cdn.test/x", True),  # port upgrade with the scheme
        ("https://cdn.test/lib/", "https://cdn.test/lib/a.js", True),
        ("https://cdn.test/lib/", "https://cdn.test/other/a.js", False),
        ("https://cdn.test/lib/a.js", "https://cdn.test/lib/a.js", True),
        ("https://cdn.test/lib/a.js", "https://cdn.test/lib/a.jsx", False),
        ("https://cdn.test/a%20b.js", "https://cdn.test/a b.js", True),
        ("https://cdn.test/", "https://cdn.test/anything", True),
        ("'self'", "https://shop.test/js/app.js", True),
        ("'self'", "https://shop.test:444/js/app.js", False),
        ("'self'", "https://other.test/", False),
        ("'none'", "https://shop.test/", False),
        ("'unsafe-inline'", "https://shop.test/", False),
    ],
)
def test_url_matches(source: str, url: str, expected: bool) -> None:
    assert _matches(source, url) is expected


def test_self_upgrades_from_http_on_default_ports_only() -> None:
    assert _matches("'self'", "https://shop.test/a.js", page="http://shop.test/")
    assert not _matches("'self'", "https://shop.test/a.js", page="http://shop.test:8080/")
    assert not _matches("'self'", "https://shop.test/a.js", page=None)
    assert _matches("*", "blob://x.test/", page="blob://x.test/")


def test_scheme_less_host_sources_need_a_page() -> None:
    assert not _matches("cdn.test", "https://cdn.test/", page=None)
    assert _matches("cdn.test", "https://cdn.test/", page="http://shop.test/")


def test_list_matches_url_and_parse_url() -> None:
    url = parse_url("https://cdn.test/a.js")
    assert url is not None
    assert url.effective_port == 443
    assert not list_matches_url([parse_source("'none'")], url, PAGE)  # type: ignore[list-item]
    assert parse_url("not a url") is None
    assert parse_url("https://bad:port/") is None
    assert csp_policy.default_port("wss") == 443


# --- Scripts ---------------------------------------------------------------------------------


def test_no_governing_directive_allows_everything() -> None:
    check = check_script(parse_policy("img-src 'none'"), _inline(), PAGE)
    assert check.outcome is Outcome.ALLOWED
    assert check.directive is None


def test_external_scripts_by_url_with_fallback_to_default_src() -> None:
    policy = parse_policy("default-src 'self' https://cdn.test")
    assert check_script(policy, _external("https://cdn.test/a.js"), PAGE).directive == "default-src"
    blocked = check_script(policy, _external("https://evil.test/a.js"), PAGE)
    assert (blocked.outcome, blocked.reason) == (Outcome.BLOCKED, "its URL matches no source")
    assert check_script(policy, _external("::nonsense"), PAGE).reason == "its URL can't be matched"


def test_nonces_are_compared_by_digest() -> None:
    policy = parse_policy("script-src 'nonce-r4nd0m'")
    assert check_script(policy, _inline(nonce="r4nd0m"), PAGE).reason == "its nonce matches"
    wrong = check_script(policy, _inline(nonce="other"), PAGE)
    assert wrong.outcome is Outcome.BLOCKED
    assert wrong.reason == "its nonce doesn't match and no hash is listed"
    missing = check_script(policy, _inline(), PAGE)
    assert missing.reason == "it has no nonce and its hash isn't listed"
    external = check_script(policy, _external("https://x.test/a.js", nonce="r4nd0m"), PAGE)
    assert external.outcome is Outcome.ALLOWED


def test_the_nonce_placeholder_matches_any_nonce() -> None:
    policy = parse_policy(f"script-src {NONCE_PLACEHOLDER}")
    assert check_script(policy, _inline(nonce="anything"), PAGE).outcome is Outcome.ALLOWED
    assert check_script(policy, _inline(), PAGE).outcome is Outcome.BLOCKED


def test_unsafe_inline_is_ignored_next_to_a_nonce_hash_or_strict_dynamic() -> None:
    assert (
        check_script(parse_policy("script-src 'unsafe-inline'"), _inline(), PAGE).outcome
        is Outcome.ALLOWED
    )
    for extra in ("'nonce-abc'", "'sha256-AAAA'", "'strict-dynamic'"):
        policy = parse_policy(f"script-src 'unsafe-inline' {extra}")
        assert check_script(policy, _inline(), PAGE).outcome is not Outcome.ALLOWED


def test_inline_hashes() -> None:
    for alg in ("sha256", "sha384", "sha512"):
        policy = parse_policy(f"script-src '{_sri(alg, BODY)}'")
        check = check_script(policy, _inline(), PAGE)
        assert (check.outcome, check.reason) == (Outcome.ALLOWED, f"its {alg} hash is listed")
    other = parse_policy(f"script-src '{_sri('sha384', 'other();')}'")
    assert check_script(other, _inline(), PAGE).reason == (
        "inline scripts need a nonce or a listed hash"
    )
    # Only the SHA-384 of a body is known when its content wasn't kept.
    sha256 = parse_policy(f"script-src '{_sri('sha256', BODY)}'")
    unknown = check_script(sha256, _inline(all_digests=False), PAGE)
    assert unknown.outcome is Outcome.UNKNOWN
    both = parse_policy(f"script-src '{_sri('sha256', BODY)}' '{_sri('sha384', BODY)}'")
    assert check_script(both, _inline(all_digests=False), PAGE).outcome is Outcome.ALLOWED
    # base64url hashes are the same hash.
    url_safe = _sri("sha384", BODY).replace("+", "-").replace("/", "_").rstrip("=")
    assert check_script(parse_policy(f"script-src '{url_safe}'"), _inline(), PAGE).outcome is (
        Outcome.ALLOWED
    )
    broken = parse_policy("script-src 'sha384-!!!!'")
    assert broken.directives == {"script-src": []}


def test_strict_dynamic_ignores_hosts_but_honours_integrity() -> None:
    policy = parse_policy(f"script-src 'strict-dynamic' https://cdn.test '{_sri('sha384', 'x')}'")
    blocked = check_script(policy, _external("https://cdn.test/a.js"), PAGE)
    assert blocked.outcome is Outcome.BLOCKED
    assert "'strict-dynamic'" in blocked.reason
    pinned = _external("https://cdn.test/a.js", integrity=_sri("sha384", "x"))
    assert check_script(policy, pinned, PAGE).reason == "its integrity hashes are listed"
    # Every integrity item has to be listed.
    partly = _external(
        "https://cdn.test/a.js", integrity=f"{_sri('sha384', 'x')} {_sri('sha512', 'x')}"
    )
    assert check_script(policy, partly, PAGE).outcome is Outcome.BLOCKED


def test_check_scripts_needs_every_policy_to_allow() -> None:
    loose = parse_policy("script-src *")
    strict = parse_policy("script-src 'self'")
    hashed = parse_policy(f"script-src '{_sri('sha256', BODY)}'")
    element = _external("https://cdn.test/a.js")
    assert check_scripts([loose], element, PAGE).outcome is Outcome.ALLOWED
    assert check_scripts([loose, strict], element, PAGE).outcome is Outcome.BLOCKED
    assert check_scripts([], element, PAGE).reason == "no policy"
    # '*' never allows inline code.
    assert check_scripts([loose], _inline(), PAGE).outcome is Outcome.BLOCKED
    inline_ok = parse_policy("script-src 'unsafe-inline'")
    unknown = check_scripts([inline_ok, hashed, inline_ok], _inline(all_digests=False), PAGE)
    assert unknown.outcome is Outcome.UNKNOWN
    both = check_scripts([loose, parse_policy("default-src https:")], element, PAGE)
    assert (both.outcome, both.directive) == (Outcome.ALLOWED, "script-src")


def test_integrity_items() -> None:
    good = _sri("sha384", "x")
    assert integrity_items(f"{good}?opt md5-abc sha256-!!! {good.upper()[:6]}") == [
        ("sha384", base64.b64decode(good[7:]))
    ]
    assert integrity_items(None) == []
    assert hash_source("sha256", b"\x00") == "'sha256-AA=='"


# --- Reported resources ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("policy", "directive", "blocked", "kind", "outcome"),
    [
        ("img-src https://img.test", "img-src", "https://img.test/a.png", "url", Outcome.ALLOWED),
        ("default-src 'self'", "img-src", "https://img.test/a.png", "url", Outcome.BLOCKED),
        ("default-src 'self'", "img-src", "::bad", "url", Outcome.UNKNOWN),
        ("script-src 'nonce-a'", "script-src-elem", "https://x.test/a.js", "url", Outcome.UNKNOWN),
        (
            "script-src 'sha256-AA=='",
            "script-src-elem",
            "https://x.test/a.js",
            "url",
            Outcome.BLOCKED,
        ),
        (
            "script-src 'strict-dynamic'",
            "script-src-elem",
            "https://x.test/a.js",
            "url",
            Outcome.UNKNOWN,
        ),
        ("img-src data:", "img-src", "data:", "scheme", Outcome.ALLOWED),
        ("img-src *", "img-src", "data:", "scheme", Outcome.BLOCKED),
        ("style-src 'unsafe-inline'", "style-src-elem", "inline", "keyword", Outcome.ALLOWED),
        ("style-src 'self'", "style-src-elem", "inline", "keyword", Outcome.BLOCKED),
        ("script-src 'nonce-a'", "script-src-elem", "inline", "keyword", Outcome.UNKNOWN),
        ("script-src 'unsafe-eval'", "script-src", "eval", "keyword", Outcome.ALLOWED),
        ("script-src 'self'", "script-src", "eval", "keyword", Outcome.BLOCKED),
        ("script-src 'wasm-unsafe-eval'", "script-src", "wasm-eval", "keyword", Outcome.ALLOWED),
        ("script-src 'wasm-unsafe-eval'", "script-src", "eval", "keyword", Outcome.BLOCKED),
        ("script-src 'self'", "script-src", "trusted-types-sink", "keyword", Outcome.UNKNOWN),
        ("img-src 'self'", "connect-src", "https://x.test/", "url", Outcome.ALLOWED),
    ],
)
def test_check_resource(
    policy: str, directive: str, blocked: str, kind: str, outcome: Outcome
) -> None:
    assert check_resource(parse_policy(policy), directive, blocked, kind, PAGE).outcome is outcome


def test_check_resources_needs_every_policy_to_allow() -> None:
    a, b = parse_policy("img-src *"), parse_policy("img-src 'self'")
    url = "https://img.test/a.png"
    assert check_resources([a], "img-src", url, "url", PAGE).outcome is Outcome.ALLOWED
    assert check_resources([a, a], "img-src", url, "url", PAGE).outcome is Outcome.ALLOWED
    assert check_resources([a, b], "img-src", url, "url", PAGE).outcome is Outcome.BLOCKED
    unknown = check_resources([a, parse_policy("img-src 'self'")], "img-src", "::", "url", PAGE)
    assert unknown.outcome is Outcome.UNKNOWN
    assert check_resources([], "img-src", url, "url", PAGE).outcome is Outcome.ALLOWED


# --- Comparing and weaknesses ----------------------------------------------------------------


def test_diff_compares_directive_by_directive() -> None:
    report_only = parse_policy(
        "script-src 'self' 'nonce-one' https://cdn.test; img-src *; base-uri 'self'"
    )
    enforced = parse_policy(
        "script-src 'self' 'nonce-two' 'nonce-three'; object-src 'none'; img-src *"
    )
    assert [d.to_dict() for d in diff(report_only, enforced)] == [
        {
            "directive": "script-src",
            "only_in_a": ["https://cdn.test"],
            "only_in_b": [],
            "missing_in": None,
        },
        {"directive": "object-src", "only_in_a": [], "only_in_b": ["'none'"], "missing_in": "a"},
        {"directive": "base-uri", "only_in_a": ["'self'"], "only_in_b": [], "missing_in": "b"},
    ]
    assert diff(Policy(), Policy()) == []


def test_weaknesses() -> None:
    assert weaknesses(parse_policy("img-src *")) == [
        "no script-src or default-src: scripts are not restricted",
        "object-src is not 'none': plugins can load script-capable content",
        "no base-uri: an injected <base> can redirect relative script URLs",
        "no report-uri or report-to: violations go unseen",
    ]
    loose = parse_policy(
        "script-src 'unsafe-inline' 'unsafe-eval' * https: data:; object-src 'none'; "
        "base-uri 'none'; report-to csp"
    )
    assert weaknesses(loose) == [
        "script-src allows 'unsafe-inline': any injected inline script runs",
        "script-src allows 'unsafe-eval'",
        "script-src allows * (any host)",
        "script-src allows data:, https:: far wider than an allowlist",
    ]
    strict = parse_policy(
        "default-src 'none'; script-src 'strict-dynamic' 'nonce-a' 'unsafe-inline' https:; "
        "base-uri 'none'; report-uri /r"
    )
    assert weaknesses(strict) == []
