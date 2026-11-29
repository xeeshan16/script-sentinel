"""`sentinel csp suggest | compare | checklist`."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from script_sentinel.cli import EXIT_NOT_READY, app
from tests.conftest import FixtureSite

runner = CliRunner()


def _invoke(*args: str, env: dict[str, str] | None = None) -> tuple[int, str]:
    result = runner.invoke(app, list(args), env=env)
    return result.exit_code, result.output


@pytest.fixture
def shop(sqlite_url: str, fixture_site: FixtureSite, cdn: FixtureSite) -> list[str]:
    """A scanned shop: an approved vendor script and inline block, and a pending tag."""
    url = ["--url", sqlite_url]
    vendor, tags = cdn.url("/sdk/pay.js"), cdn.url("/tags/t.js")
    cdn.set("/sdk/pay.js", "pay();", content_type="text/javascript")
    cdn.set("/tags/t.js", "track();", content_type="text/javascript")
    fixture_site.set(
        "/checkout",
        f'<script src="{vendor}"></script><script src="{tags}"></script>'
        '<script nonce="same">init();</script>',
        content_security_policy_report_only=f"script-src {cdn.origin} 'nonce-same'",
    )
    for args in (
        ("sites", "add", "shop", "-o", fixture_site.origin),
        ("pages", "add", "shop", fixture_site.url("/checkout"), "--payment"),
        ("scan", "run", "shop"),
        ("scripts", "approve", "shop", vendor, "-j", "PSP", "--actor", "t"),
        ("scripts", "approve", "shop", fixture_site.url("/checkout#inline-1"), "-j", "cfg"),
        ("scan", "run", "shop"),
    ):
        code, out = _invoke(*args, *url, env={"SENTINEL_ACTOR": "t"})
        assert code in (0, 4), out  # 0, or 4 for the unapproved-script warning path
    return url


def test_suggest_text_json_and_header(shop: list[str], cdn: FixtureSite) -> None:
    code, out = _invoke("csp", "suggest", "shop", *shop)
    assert code == 0, out
    assert "Suggested policy for site shop (reports from the last 168h)" in out
    assert (
        f"Content-Security-Policy-Report-Only: default-src 'self'; script-src {cdn.origin}" in out
    )
    assert f"    {cdn.origin:<58}  inventory  approved: {cdn.url('/sdk/pay.js')}" in out
    assert "Left out (blocked once enforced):" in out
    assert f"  pending   {cdn.url('/tags/t.js')} (payment page)" in out
    assert "Pinned but not integrity-checked by the browser; add:" in out
    assert "warning: report-uri is a path on the page's own origin" in out
    assert f"warning: {cdn.url('/tags/t.js')} is pending but script-src still allows it" in out
    code, out = _invoke(
        "csp", "suggest", "shop", "--header", "--report-uri", "https://r.test/c", *shop
    )
    assert code == 0
    assert out.startswith("default-src 'self'; script-src ")
    assert out.count("\n") == 1
    code, out = _invoke("csp", "suggest", "shop", "--json", "--granularity", "url", *shop)
    body = json.loads(out)
    assert body["granularity"] == "url"
    assert cdn.url("/sdk/pay.js") in body["policy"]
    code, out = _invoke("csp", "suggest", "shop", "--report-uri", "nope", *shop)
    assert code == 2
    assert "report_uri must be an absolute http(s) URL" in out


def test_suggest_lists_candidates_from_reports(shop: list[str], fixture_site: FixtureSite) -> None:
    report = {
        "type": "csp-violation",
        "body": {
            "documentURL": fixture_site.url("/checkout"),
            "effectiveDirective": "connect-src",
            "blockedURL": "https://api.vendor.test/e",
            "disposition": "report",
        },
    }
    code, out = (
        runner.invoke(
            app,
            ["csp", "ingest", "shop", "-", *shop],
            input=json.dumps([report] * 3).encode(),
        ).exit_code,
        "",
    )
    assert code == 0
    code, out = _invoke("csp", "suggest", "shop", *shop)
    assert "Asked for by reports, not included:" in out
    assert "connect-src  https://api.vendor.test" in out
    assert "3 reports  connect-src can carry data out" in out


def test_compare(shop: list[str], cdn: FixtureSite, fixture_site: FixtureSite) -> None:
    code, out = _invoke(
        "csp", "compare", "shop", "--candidate", "script-src 'self'; nonsense-d x", *shop
    )
    assert code == 0, out
    checkout = fixture_site.url("/checkout")
    assert f"{checkout} (scanned " in out
    assert ", payment page)" in out
    assert "  enforced:    (none)" in out
    assert f"  report-only: script-src {cdn.origin} 'nonce-same'" in out
    assert "  ! report-only: no base-uri" in out
    assert "warning: candidate: unknown directive nonsense-d" in out
    row = next(line for line in out.splitlines() if "/tags/t.js" in line)
    assert row.split()[0] == "pending"
    # The suggestion names the CDN by origin, which lets the pending tag in too.
    assert row.split()[-3:] == ["allowed", "allowed", "BLOCKED"]
    assert "  report-only  0 approved blocked, 1 unapproved allowed, 0 unknown" in out
    assert "  suggested    0 approved blocked, 1 unapproved allowed, 0 unknown" in out
    assert "  candidate    2 approved blocked, 0 unapproved allowed, 0 unknown" in out
    assert "Reports in the last 168h against the candidate policy: 0 allowed" in out
    code, out = _invoke("csp", "compare", "shop", "--json", "--granularity", "url", *shop)
    body = json.loads(out)
    assert body["candidate"] is None
    assert body["summary"]["suggested"]["unapproved_allowed"] == []
    assert set(body["summary"]) == {"enforced", "report_only", "suggested"}


def test_compare_lists_blocked_reports(shop: list[str], fixture_site: FixtureSite) -> None:
    report = {
        "type": "csp-violation",
        "body": {
            "documentURL": fixture_site.url("/checkout"),
            "effectiveDirective": "img-src",
            "blockedURL": "https://img.test/a.png",
            "disposition": "report",
        },
    }
    result = runner.invoke(
        app, ["csp", "ingest", "shop", "-", *shop], input=json.dumps([report]).encode()
    )
    assert result.exit_code == 0
    _, out = _invoke("csp", "compare", "shop", *shop)
    assert "Reports in the last 168h against the suggested policy: 0 allowed, 1 blocked" in out
    assert "        1  img-src          https://img.test/a.png" in out


def test_checklist(shop: list[str]) -> None:
    code, out = _invoke("csp", "checklist", "shop", *shop)
    assert code == 0, out
    assert out.startswith("shop: not ready to enforce (")
    assert (
        "[FAIL] Every script is approved or rejected (PCI DSS 6.4.3)  (inventory.authorized)" in out
    )
    assert "[FAIL] Nonces change on every response  (inline.nonces_rotate)" in out
    assert "[TODO] Enforce the policy  (enforce)" in out
    assert "         - " in out
    code, out = _invoke("csp", "checklist", "shop", "--fail-if-not-ready", *shop)
    assert code == EXIT_NOT_READY
    code, out = _invoke("csp", "checklist", "shop", "--json", *shop)
    assert code == 0
    body = json.loads(out)
    assert body["ready_to_enforce"] is False
    assert body["counts"]["fail"] >= 2


def test_checklist_ready(sqlite_url: str) -> None:
    url = ["--url", sqlite_url]
    assert _invoke("sites", "add", "blog", "-o", "https://blog.test", *url)[0] == 0
    code, out = _invoke("csp", "checklist", "blog", "--fail-if-not-ready", *url)
    # No pages at all: nothing to build from, which fails the first step.
    assert code == EXIT_NOT_READY
    assert "The site has no pages registered." in out
    code, out = _invoke("csp", "checklist", "nope", *url)
    assert code == 1
    # A page that was never scanned: nothing left out, nothing to pin, no scripts to show.
    assert _invoke("pages", "add", "blog", "https://blog.test/", *url)[0] == 0
    code, out = _invoke("csp", "suggest", "blog", *url)
    assert code == 0
    assert "script-src 'none'" in out
    assert "Left out" not in out
    assert "Pinned" not in out
    code, out = _invoke("csp", "compare", "blog", *url)
    assert code == 0
    assert "https://blog.test/ (never scanned)" in out
    assert "status" not in out
