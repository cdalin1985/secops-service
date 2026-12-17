"""Email-authentication checks from public DNS: MX, SPF, DMARC, DKIM, MTA-STS.

Rule references: SPF is RFC 7208, DMARC is RFC 7489. Every check reads DNS
only; nothing here connects to a mail server.
"""

from .findings import Finding
from .resolver import LookupFailed

# MX host suffix -> (provider name, is a separate filtering gateway).
# Pattern-based identification: an INFERENCE from the host name only. It
# says where mail is routed, never which filtering features are switched on.
MX_PROVIDERS = (
    ("mail.protection.outlook.com", "Microsoft 365", False),
    ("google.com", "Google Workspace", False),
    ("googlemail.com", "Google Workspace", False),
    ("pphosted.com", "Proofpoint", True),
    ("ppe-hosted.com", "Proofpoint Essentials", True),
    ("mimecast.com", "Mimecast", True),
    ("barracudanetworks.com", "Barracuda", True),
    ("iphmx.com", "Cisco Secure Email", True),
    ("messagelabs.com", "Broadcom (Symantec) Email Security", True),
    ("sophos.com", "Sophos Email", True),
    ("trendmicro.com", "Trend Micro Email Security", True),
    ("spamexperts.com", "SpamExperts / N-able Mail Assure", True),
    ("appriver.com", "AppRiver", True),
    ("secureserver.net", "GoDaddy email", False),
    ("emailsrvr.com", "Rackspace Email", False),
    ("zoho.com", "Zoho Mail", False),
)

SPF_LOOKUP_LIMIT = 10  # RFC 7208 section 4.6.4
SPF_LOOKUP_TERMS = ("include", "a", "mx", "ptr", "exists", "redirect")


def _not_checked(check, area, title, exc):
    return Finding(check, area, "not-checked", title, f"The DNS lookup failed: {exc}")


def identify_mx(host):
    """Return (provider, is_gateway) for an MX host, or (None, False)."""
    for suffix, name, gateway in MX_PROVIDERS:
        if host == suffix or host.endswith("." + suffix):
            return name, gateway
    return None, False


def check_mx(domain, resolver):
    """Report where the domain's inbound mail is routed."""
    try:
        records = resolver.mx(domain)
    except LookupFailed as exc:
        return [_not_checked("mx", "email", "Mail routing (MX)", exc)]
    if not records:
        return [Finding("mx", "email", "info", "No MX records",
                        "The domain publishes no MX records, so it probably does not receive email.",
                        why="A domain that sends no mail can still be spoofed.",
                        fix="If the domain never sends mail, publish 'v=spf1 -all' and a DMARC "
                            "record with p=reject so receivers reject mail claiming to be from it.")]
    if records == [(0, "")] or records == [(0, ".")]:
        return [Finding("mx", "email", "info", "Null MX: domain declares it takes no mail",
                        "The MX record is the 'null MX' (RFC 7505).", evidence=["MX 0 ."])]
    hosts = [h for _, h in records]
    providers = {identify_mx(h) for h in hosts}
    named = sorted({p for p, _ in providers if p})
    gateway = any(g for _, g in providers)
    if gateway:
        seen = f"Inbound mail goes through {', '.join(named)}, a separate email-filtering service."
    elif named:
        seen = (f"Inbound mail goes straight to {', '.join(named)}. Its built-in filtering "
                "applies; whether extra protection is switched on cannot be seen from outside.")
    else:
        seen = "Inbound mail goes to servers this check does not recognise: " + ", ".join(hosts)
    return [Finding("mx", "email", "info", "Mail routing (MX)", seen,
                    why="Insurance applications ask what filtering protects incoming email.",
                    evidence=records)]


def spf_records(txts):
    """Return the TXT strings that are SPF records."""
    return [t for t in txts if t.lower() == "v=spf1" or t.lower().startswith("v=spf1 ")]


def _terms(record):
    """Yield (qualifier, mechanism, value) for each term after 'v=spf1'."""
    for term in record.split()[1:]:
        qualifier = term[0] if term[0] in "+-~?" else "+"
        body = term[1:] if term[0] in "+-~?" else term
        for sep in (":", "=", "/"):
            if sep in body:
                name, value = body.split(sep, 1)
                yield qualifier, name.lower(), value
                break
        else:
            yield qualifier, body.lower(), ""


def count_spf_lookups(record, resolver, depth=0, seen=None):
    """Count DNS-querying terms in an SPF record, following include/redirect.

    Returns (count, problems). Problems are strings such as loops or
    includes that publish no SPF record.
    """
    seen = set() if seen is None else seen
    count, problems = 0, []
    if depth > SPF_LOOKUP_LIMIT:
        return count, ["include chain is too deep"]
    for _, name, value in _terms(record):
        if name not in SPF_LOOKUP_TERMS:
            continue
        count += 1
        if name in ("include", "redirect") and value:
            target = value.lower().rstrip(".")
            if target in seen:
                problems.append(f"loop through {target}")
                continue
            seen.add(target)
            try:
                inner = spf_records(resolver.txt(target))
            except LookupFailed as exc:
                problems.append(f"could not read {target}: {exc}")
                continue
            if len(inner) != 1:
                problems.append(f"{target} publishes {len(inner)} SPF records")
                continue
            sub_count, sub_problems = count_spf_lookups(inner[0], resolver, depth + 1, seen)
            count += sub_count
            problems += sub_problems
    return count, problems


def check_spf(domain, resolver):
    """Check the SPF record: presence, single record, 'all' policy, lookup limit."""
    try:
        records = spf_records(resolver.txt(domain))
    except LookupFailed as exc:
        return [_not_checked("spf", "email", "SPF", exc)]
    if not records:
        return [Finding("spf", "email", "medium", "No SPF record",
                        "The domain publishes no SPF record.",
                        why="Receiving servers cannot check which servers may send mail for "
                            "this domain, and DMARC has one fewer way to pass.",
                        fix="Publish one SPF record listing the services that send your mail "
                            "(for example your email provider), ending in '-all' or '~all'.")]
    if len(records) > 1:
        return [Finding("spf", "email", "high", "More than one SPF record",
                        f"The domain publishes {len(records)} SPF records.",
                        why="RFC 7208 treats this as a permanent error: SPF then fails for all mail.",
                        fix="Merge them into a single SPF record.", evidence=records)]
    record = records[0]
    out = []
    all_terms = [q for q, name, _ in _terms(record) if name == "all"]
    has_redirect = any(name == "redirect" for _, name, _ in _terms(record))
    if not all_terms and not has_redirect:
        out.append(Finding("spf-all", "email", "medium", "SPF record has no 'all' ending",
                           "The SPF record does not say what to do with unlisted senders.",
                           why="Without '-all' or '~all', mail from any server is treated as neutral.",
                           fix="End the record with '-all' (or '~all' while testing).",
                           evidence=[record]))
    elif all_terms and all_terms[-1] in "+?":
        label = "+all" if all_terms[-1] == "+" else "?all"
        out.append(Finding("spf-all", "email", "high" if label == "+all" else "medium",
                           f"SPF record ends in '{label}'",
                           f"The record ends in '{label}', which does not reject unlisted senders.",
                           why="'+all' authorises every server on the internet; '?all' gives no verdict.",
                           fix="Change the ending to '-all' (or '~all' while testing).",
                           evidence=[record]))
    count, problems = count_spf_lookups(record, resolver)
    if count > SPF_LOOKUP_LIMIT:
        out.append(Finding("spf-lookups", "email", "high", "SPF needs too many DNS lookups",
                           f"Evaluating the record needs {count} DNS lookups; the limit is 10.",
                           why="Over the limit, RFC 7208 says SPF returns a permanent error.",
                           fix="Remove unused include: entries or ask your provider for a flattened include.",
                           evidence=[record]))
    if any(name == "ptr" for _, name, _ in _terms(record)):
        out.append(Finding("spf-ptr", "email", "low", "SPF uses the 'ptr' mechanism",
                           "The record contains 'ptr'.",
                           why="RFC 7208 says 'ptr' should not be used: it is slow and unreliable.",
                           fix="Replace 'ptr' with explicit ip4:/include: entries.", evidence=[record]))
    if problems:
        out.append(Finding("spf-includes", "email", "low", "Problems inside SPF includes",
                           "; ".join(problems), fix="Check each include: target is correct.",
                           evidence=[record]))
    if not out:
        out.append(Finding("spf", "email", "ok", "SPF record looks correct",
                           f"One SPF record, {count} DNS lookups, ending in a rejecting policy.",
                           evidence=[record]))
    return out


def parse_dmarc(record):
    """Return a dict of DMARC tags (lower-case keys) from a record string."""
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip()
    return tags


def check_dmarc(domain, resolver):
    """Check the DMARC record at _dmarc.<domain>: presence, policy, reporting."""
    name = f"_dmarc.{domain}"
    try:
        records = [t for t in resolver.txt(name) if t.lower().startswith("v=dmarc1")]
    except LookupFailed as exc:
        return [_not_checked("dmarc", "email", "DMARC", exc)]
    if not records:
        return [Finding("dmarc", "email", "high", "No DMARC record",
                        f"Nothing is published at {name}.",
                        why="Receivers get no instruction for mail that fails SPF/DKIM, so mail "
                            "forging your exact domain is more likely to reach inboxes. Google and "
                            "Microsoft also require DMARC from bulk senders.",
                        fix="Publish 'v=DMARC1; p=none; rua=mailto:<reports address>', read the "
                            "reports for a few weeks, then move to p=quarantine and p=reject.")]
    if len(records) > 1:
        return [Finding("dmarc", "email", "high", "More than one DMARC record",
                        f"{name} has {len(records)} DMARC records.",
                        why="RFC 7489 says receivers then ignore DMARC entirely.",
                        fix="Keep exactly one DMARC record.", evidence=records)]
    tags = parse_dmarc(records[0])
    policy = tags.get("p", "").lower()
    out = []
    if policy not in ("none", "quarantine", "reject"):
        out.append(Finding("dmarc", "email", "high", "DMARC record has no valid policy",
                           f"The p= tag is {policy or 'missing'}.",
                           why="Without a valid p= tag the record is not usable.",
                           fix="Set p=none, p=quarantine or p=reject.", evidence=records))
        return out
    if policy == "none":
        out.append(Finding("dmarc-policy", "email", "medium", "DMARC is in monitoring mode (p=none)",
                           "The policy is p=none: failing mail is reported but still delivered.",
                           why="Monitoring alone does not stop forged mail.",
                           fix="Once reports show all real senders pass, move to p=quarantine, "
                               "then p=reject.",
                           evidence=records))
    pct = tags.get("pct", "100")
    if policy != "none" and pct != "100":
        out.append(Finding("dmarc-pct", "email", "low", f"DMARC applies to only {pct}% of mail",
                           f"pct={pct} with p={policy}.",
                           fix="Raise pct to 100 once you are confident.", evidence=records))
    if "rua" not in tags:
        out.append(Finding("dmarc-rua", "email", "low", "DMARC sends no reports",
                           "The record has no rua= address.",
                           why="Without aggregate reports you cannot see who sends mail as you.",
                           fix="Add rua=mailto:<an address or a DMARC reporting service>.",
                           evidence=records))
    if not out:
        out.append(Finding("dmarc", "email", "ok", f"DMARC is enforced (p={policy}) with reporting",
                           f"p={policy}, pct={pct}, reports to {tags['rua']}.", evidence=records))
    return out


def check_dkim(domain, resolver, selectors=()):
    """Check DKIM keys for known selectors; without selectors, say so plainly."""
    if not selectors:
        return [Finding("dkim", "email", "not-checked", "DKIM not checked",
                        "DKIM keys live under a name (selector) chosen by the mail provider, "
                        "and the selector is not public. This check needs it from the firm.",
                        fix="Ask the firm's mail provider or IT person for the DKIM selector.")]
    out = []
    for sel in selectors:
        name = f"{sel}._domainkey.{domain}"
        try:
            keys = [t for t in resolver.txt(name) if "p=" in t]
        except LookupFailed as exc:
            out.append(_not_checked("dkim", "email", f"DKIM selector {sel}", exc))
            continue
        if not keys:
            out.append(Finding("dkim", "email", "medium", f"No DKIM key for selector '{sel}'",
                               f"Nothing usable is published at {name}.",
                               fix="Turn on DKIM signing in the mail provider and publish its key."))
        elif any("p=;" in k.replace(" ", "") or k.replace(" ", "").endswith("p=") for k in keys):
            out.append(Finding("dkim", "email", "medium", f"DKIM key for '{sel}' is revoked",
                               f"The key at {name} is empty (p=).", evidence=keys))
        else:
            out.append(Finding("dkim", "email", "ok", f"DKIM key published for '{sel}'",
                               f"A key is published at {name}."))
    return out


def check_mta_sts(domain, resolver):
    """Report whether MTA-STS and TLS reporting are published (both optional)."""
    try:
        sts = [t for t in resolver.txt(f"_mta-sts.{domain}") if t.startswith("v=STSv1")]
        rpt = [t for t in resolver.txt(f"_smtp._tls.{domain}") if t.startswith("v=TLSRPTv1")]
    except LookupFailed as exc:
        return [_not_checked("mta-sts", "email", "MTA-STS", exc)]
    if sts and rpt:
        return [Finding("mta-sts", "email", "ok", "MTA-STS and TLS reporting published",
                        "Both records are present.", evidence=sts + rpt)]
    missing = [n for n, r in (("MTA-STS", sts), ("TLS-RPT", rpt)) if not r]
    return [Finding("mta-sts", "email", "info", "Optional mail-encryption records not published",
                    f"Missing: {', '.join(missing)}.",
                    why="These make other servers insist on encryption when sending you mail. "
                        "Useful, but lower priority than SPF and DMARC.",
                    fix="Consider them after DMARC is enforced.")]


def run_email_checks(domain, resolver, dkim_selectors=()):
    """Run every email check and return the combined findings."""
    findings = []
    findings += check_mx(domain, resolver)
    findings += check_spf(domain, resolver)
    findings += check_dmarc(domain, resolver)
    findings += check_dkim(domain, resolver, dkim_selectors)
    findings += check_mta_sts(domain, resolver)
    return findings
