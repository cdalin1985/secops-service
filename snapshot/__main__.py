"""Command line: python -m snapshot DOMAIN [options].

Prints the Markdown report to stdout unless --md is given. Run it only
against domains whose owner agreed to the check, or reserved test domains.
"""

import argparse
import re
import sys
from datetime import datetime, timezone

from .email_checks import run_email_checks
from .report import to_json, to_markdown
from .resolver import DohResolver, SystemResolver
from .web_checks import run_web_checks

HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def normalize_domain(raw):
    """Turn 'https://Example.com/path' into 'example.com'; reject non-hostnames."""
    d = raw.strip().lower()
    d = re.sub(r"^[a-z]+://", "", d).split("/", 1)[0].split(":", 1)[0].rstrip(".")
    if not HOSTNAME.match(d):
        raise ValueError(f"not a valid domain name: {raw!r}")
    return d


def main(argv=None):
    """Parse arguments, run the checks, write the report. Returns an exit code."""
    p = argparse.ArgumentParser(prog="snapshot", description=__doc__.splitlines()[0])
    p.add_argument("domain")
    p.add_argument("--doh", nargs="?", const="https://cloudflare-dns.com/dns-query",
                   help="resolve DNS over HTTPS (for testing where plain DNS is filtered)")
    p.add_argument("--dkim-selector", action="append", default=[],
                   help="DKIM selector to check; may repeat")
    p.add_argument("--skip-web", action="store_true", help="DNS checks only")
    p.add_argument("--json", help="also write JSON to this path")
    p.add_argument("--md", help="write the Markdown report to this path instead of stdout")
    args = p.parse_args(argv)
    try:
        domain = normalize_domain(args.domain)
    except ValueError as exc:
        p.error(str(exc))
    resolver = DohResolver(args.doh) if args.doh else SystemResolver()
    checked_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
    findings = run_email_checks(domain, resolver, args.dkim_selector)
    if not args.skip_web:
        findings += run_web_checks(domain, resolver)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(to_json(domain, checked_at, findings))
    report = to_markdown(domain, checked_at, findings)
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(report)
    else:
        sys.stdout.write(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
