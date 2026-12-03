"""Render findings as a plain-English Markdown report and as JSON."""

import json
from collections import Counter

from . import __version__
from .findings import PRIORITIES, sort_findings

SCOPE = (
    "This is a **passive** check. It read public DNS records and visited the "
    "website once, the same way a browser does. It did not scan ports, try to "
    "log in, or test for vulnerabilities."
)
LIMITS = (
    "This snapshot is **not** a penetration test or a vulnerability assessment, "
    "and it does **not** certify compliance with the FTC Safeguards Rule, PCI DSS, "
    "HIPAA or any other standard. It shows what was visible from the internet at "
    "the time of the check; settings can change at any time."
)
LABELS = {
    "high": "Fix first",
    "medium": "Fix soon",
    "low": "Worth fixing",
    "info": "For information",
    "ok": "Looks good",
    "not-checked": "Not checked",
}


def to_json(domain, checked_at, findings):
    """Return the findings as a JSON string."""
    return json.dumps({
        "domain": domain,
        "checked_at_utc": checked_at,
        "tool_version": __version__,
        "findings": [f.to_dict() for f in sort_findings(findings)],
    }, indent=2)


def _evidence(f):
    if not f.evidence:
        return []
    lines = ["", "Records seen:", ""]
    lines += [f"    {e}" for e in f.evidence]
    return lines


def to_markdown(domain, checked_at, findings):
    """Return the full report as Markdown text."""
    ordered = sort_findings(findings)
    counts = Counter(f.priority for f in ordered)
    lines = [
        f"# Passive security snapshot: {domain}",
        "",
        f"Checked: {checked_at} (UTC). Tool version {__version__}.",
        "",
        "## What this is",
        "",
        SCOPE,
        "",
        LIMITS,
        "",
        "## Summary",
        "",
        "| Priority | Count |",
        "|---|---|",
    ]
    lines += [f"| {LABELS[p]} | {counts[p]} |" for p in PRIORITIES if counts[p]]
    lines += ["", "| Priority | Area | Item |", "|---|---|---|"]
    lines += [f"| {LABELS[f.priority]} | {f.area} | {f.title} |" for f in ordered]
    lines += ["", "## Details"]
    for f in ordered:
        if f.priority == "ok":
            continue
        lines += ["", f"### {LABELS[f.priority]}: {f.title}", "", f"**What we saw:** {f.seen}"]
        if f.why:
            lines += ["", f"**Why it matters:** {f.why}"]
        if f.fix:
            lines += ["", f"**How to fix:** {f.fix}"]
        lines += _evidence(f)
    return "\n".join(lines) + "\n"
