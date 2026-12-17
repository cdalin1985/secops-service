"""Unit tests for header/redirect analysis, CLI input handling and the report."""

import json
import unittest

from snapshot.__main__ import normalize_domain
from snapshot.findings import Finding
from snapshot.report import LIMITS, to_json, to_markdown
from snapshot.web_checks import analyze_headers, analyze_redirect

GOOD = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Server", "nginx"),
]


def checks(findings):
    return {f.check: f.priority for f in findings}


class HeaderTests(unittest.TestCase):
    def test_good_headers_ok(self):
        self.assertEqual(checks(analyze_headers(GOOD, "https://x.com/")), {"headers": "ok"})

    def test_empty_headers(self):
        got = checks(analyze_headers([], "https://x.com/"))
        self.assertEqual(got["hsts"], "medium")
        for key in ("csp", "nosniff", "framing"):
            self.assertEqual(got[key], "low")
        self.assertEqual(got["referrer"], "info")

    def test_short_hsts_and_version_banner(self):
        hdrs = [h for h in GOOD if h[0] not in ("Strict-Transport-Security", "Server")]
        hdrs += [("strict-transport-security", "max-age=300"), ("server", "Apache/2.4.41 (Ubuntu)")]
        got = checks(analyze_headers(hdrs, "https://x.com/"))
        self.assertEqual(got, {"hsts": "low", "banner-server": "low"})

    def test_insecure_cookie(self):
        hdrs = GOOD + [("Set-Cookie", "sid=abc; HttpOnly"), ("Set-Cookie", "ok=1; Secure")]
        f = [x for x in analyze_headers(hdrs, "https://x.com/") if x.check == "cookies"]
        self.assertEqual(len(f), 1)
        self.assertIn("sid", f[0].seen)
        self.assertNotIn("ok", f[0].seen.split(": ", 1)[1])


class RedirectTests(unittest.TestCase):
    def test_https_redirect_ok(self):
        self.assertEqual(analyze_redirect(301, [("Location", "https://x.com/")])[0].priority, "ok")

    def test_plain_200_medium(self):
        self.assertEqual(analyze_redirect(200, [])[0].priority, "medium")

    def test_redirect_to_http_low(self):
        self.assertEqual(analyze_redirect(302, [("location", "http://www.x.com/")])[0].priority, "low")


class CliTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_domain("https://Example.COM/path?q=1"), "example.com")
        self.assertEqual(normalize_domain("example.com."), "example.com")

    def test_rejects_garbage(self):
        for bad in ("", "localhost", "1.2.3.4", "exa mple.com", "a..b.com"):
            with self.assertRaises(ValueError):
                normalize_domain(bad)


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.findings = [
            Finding("spf", "email", "ok", "SPF fine", "one record"),
            Finding("dmarc", "email", "high", "No DMARC record", "nothing", why="w", fix="f"),
        ]

    def test_markdown_has_limits_and_orders_high_first(self):
        md = to_markdown("x.com", "2026-12-03 10:00", self.findings)
        self.assertIn(LIMITS, md)
        self.assertLess(md.index("No DMARC record"), md.index("SPF fine"))
        self.assertNotIn("### Looks good", md)

    def test_never_claims_compliance(self):
        md = to_markdown("x.com", "2026-12-03 10:00", self.findings).lower()
        self.assertNotIn("you are compliant", md)
        self.assertNotIn("asv", md)

    def test_json_roundtrip(self):
        data = json.loads(to_json("x.com", "t", self.findings))
        self.assertEqual(data["findings"][0]["check"], "dmarc")

    def test_bad_priority_rejected(self):
        with self.assertRaises(ValueError):
            Finding("x", "web", "critical", "t", "s")


if __name__ == "__main__":
    unittest.main()
