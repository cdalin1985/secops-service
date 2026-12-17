"""Unit tests for email checks, using an in-memory fake resolver (no network)."""

import unittest

from snapshot.email_checks import (
    check_dkim,
    check_dmarc,
    check_mx,
    check_spf,
    count_spf_lookups,
    identify_mx,
    parse_dmarc,
)
from snapshot.resolver import LookupFailed, _parse_caa, _unquote_txt


class FakeResolver:
    """Answers from dicts; a name mapped to LookupFailed raises it."""

    def __init__(self, txt=None, mx=None, caa=None):
        self._txt, self._mx, self._caa = txt or {}, mx or {}, caa or {}

    def _get(self, table, name):
        value = table.get(name, [])
        if value is LookupFailed:
            raise LookupFailed(name)
        return value

    def txt(self, name):
        return self._get(self._txt, name)

    def mx(self, name):
        return self._get(self._mx, name)

    def caa(self, name):
        return self._get(self._caa, name)


def priorities(findings):
    return {f.check: f.priority for f in findings}


class SpfTests(unittest.TestCase):
    def test_missing(self):
        self.assertEqual(priorities(check_spf("x.com", FakeResolver()))["spf"], "medium")

    def test_two_records_is_high(self):
        r = FakeResolver(txt={"x.com": ["v=spf1 -all", "v=spf1 mx -all"]})
        self.assertEqual(priorities(check_spf("x.com", r))["spf"], "high")

    def test_plus_all_is_high(self):
        r = FakeResolver(txt={"x.com": ["v=spf1 +all"]})
        self.assertEqual(priorities(check_spf("x.com", r))["spf-all"], "high")

    def test_softfail_and_hardfail_ok(self):
        for rec in ("v=spf1 mx ~all", "v=spf1 mx -all"):
            r = FakeResolver(txt={"x.com": [rec]})
            self.assertEqual(priorities(check_spf("x.com", r)), {"spf": "ok"})

    def test_no_all_is_medium(self):
        r = FakeResolver(txt={"x.com": ["v=spf1 mx"]})
        self.assertEqual(priorities(check_spf("x.com", r))["spf-all"], "medium")

    def test_redirect_counts_as_ending(self):
        r = FakeResolver(txt={"x.com": ["v=spf1 redirect=_spf.x.com"], "_spf.x.com": ["v=spf1 -all"]})
        self.assertNotIn("spf-all", priorities(check_spf("x.com", r)))

    def test_not_spf_lookalike(self):
        r = FakeResolver(txt={"x.com": ["v=spf10 nonsense", "google-site-verification=abc"]})
        self.assertEqual(priorities(check_spf("x.com", r))["spf"], "medium")

    def test_lookup_count_follows_includes(self):
        r = FakeResolver(txt={
            "a.test": ["v=spf1 include:b.test include:c.test -all"],
            "b.test": ["v=spf1 a mx -all"],
            "c.test": ["v=spf1 ip4:192.0.2.0/24 -all"],
        })
        count, problems = count_spf_lookups(r.txt("a.test")[0], r)
        self.assertEqual(count, 4)  # include b, a, mx, include c
        self.assertEqual(problems, [])

    def test_over_ten_lookups_is_high(self):
        record = "v=spf1 " + " ".join(f"a:h{i}.test" for i in range(11)) + " -all"
        r = FakeResolver(txt={"x.com": [record]})
        self.assertEqual(priorities(check_spf("x.com", r))["spf-lookups"], "high")

    def test_include_loop_reported(self):
        r = FakeResolver(txt={"a.test": ["v=spf1 include:b.test -all"],
                              "b.test": ["v=spf1 include:a.test -all"]})
        _, problems = count_spf_lookups(r.txt("a.test")[0], r, seen={"a.test"})
        self.assertTrue(any("loop" in p for p in problems))

    def test_lookup_failure_is_not_checked(self):
        r = FakeResolver(txt={"x.com": LookupFailed})
        self.assertEqual(priorities(check_spf("x.com", r))["spf"], "not-checked")


class DmarcTests(unittest.TestCase):
    def test_missing_is_high(self):
        self.assertEqual(priorities(check_dmarc("x.com", FakeResolver()))["dmarc"], "high")

    def test_p_none_is_medium(self):
        r = FakeResolver(txt={"_dmarc.x.com": ["v=DMARC1; p=none; rua=mailto:d@x.com"]})
        self.assertEqual(priorities(check_dmarc("x.com", r)), {"dmarc-policy": "medium"})

    def test_reject_with_rua_ok(self):
        r = FakeResolver(txt={"_dmarc.x.com": ["v=DMARC1; p=reject; rua=mailto:d@x.com"]})
        self.assertEqual(priorities(check_dmarc("x.com", r)), {"dmarc": "ok"})

    def test_no_rua_and_partial_pct(self):
        r = FakeResolver(txt={"_dmarc.x.com": ["v=DMARC1; p=quarantine; pct=50"]})
        self.assertEqual(priorities(check_dmarc("x.com", r)), {"dmarc-pct": "low", "dmarc-rua": "low"})

    def test_two_records_is_high(self):
        r = FakeResolver(txt={"_dmarc.x.com": ["v=DMARC1; p=none", "v=DMARC1; p=reject"]})
        self.assertEqual(priorities(check_dmarc("x.com", r))["dmarc"], "high")

    def test_invalid_policy_is_high(self):
        r = FakeResolver(txt={"_dmarc.x.com": ["v=DMARC1; rua=mailto:d@x.com"]})
        self.assertEqual(priorities(check_dmarc("x.com", r))["dmarc"], "high")

    def test_parse_tags(self):
        self.assertEqual(parse_dmarc("v=DMARC1; P=Reject ;rua=mailto:a@b.c")["p"], "Reject")


class MxDkimTests(unittest.TestCase):
    def test_identify(self):
        self.assertEqual(identify_mx("x-com.mail.protection.outlook.com"), ("Microsoft 365", False))
        self.assertEqual(identify_mx("mx0a-001.pphosted.com"), ("Proofpoint", True))
        self.assertEqual(identify_mx("notgoogle.com"), (None, False))

    def test_gateway_wording(self):
        r = FakeResolver(mx={"x.com": [(10, "mx1.pphosted.com")]})
        self.assertIn("separate email-filtering service", check_mx("x.com", r)[0].seen)

    def test_null_mx(self):
        r = FakeResolver(mx={"x.com": [(0, "")]})
        finding = check_mx("x.com", r)[0]
        self.assertIn("Null MX", finding.title)
        self.assertEqual(finding.evidence, ["MX 0 ."])

    def test_dkim_without_selector_not_checked(self):
        self.assertEqual(check_dkim("x.com", FakeResolver())[0].priority, "not-checked")

    def test_dkim_selector(self):
        r = FakeResolver(txt={"s1._domainkey.x.com": ["v=DKIM1; k=rsa; p=MIIB"],
                              "s2._domainkey.x.com": ["v=DKIM1; p="]})
        got = [f.priority for f in check_dkim("x.com", r, ["s1", "s2", "s3"])]
        self.assertEqual(got, ["ok", "medium", "medium"])


class ResolverParsingTests(unittest.TestCase):
    def test_unquote(self):
        self.assertEqual(_unquote_txt('"v=spf1 " "-all"'), "v=spf1 -all")
        self.assertEqual(_unquote_txt('"a\\"b"'), 'a"b')

    def test_caa_text_and_hex(self):
        self.assertEqual(_parse_caa('0 issue "letsencrypt.org"'), (0, "issue", "letsencrypt.org"))
        raw = bytes([0, 5]) + b"issue" + b"pki.goog"
        self.assertEqual(_parse_caa(f"\\# {len(raw)} {raw.hex()}"), (0, "issue", "pki.goog"))


if __name__ == "__main__":
    unittest.main()
