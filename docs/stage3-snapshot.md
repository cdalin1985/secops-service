# Stage 3: passive snapshot tool

Code: `snapshot/` (Python 3, one dependency: dnspython 2.9.2, ISC licence per
its package metadata). Tests: `tests/` (38 unit tests, no network).

## What it checks (public data only)

| Area | Check | Source of data |
|---|---|---|
| Email | MX routing and filtering provider (from host name only) | DNS |
| Email | SPF: present, single record, 'all' ending, 10-lookup limit, 'ptr' | DNS |
| Email | DMARC: present, single record, policy, pct, reporting address | DNS |
| Email | DKIM: only for selectors the firm supplies; otherwise "not checked" | DNS |
| Email | MTA-STS and TLS-RPT (optional extras) | DNS |
| Web | CAA records | DNS |
| Web | Certificate validity, issuer, expiry, negotiated TLS version | one TLS handshake per host |
| Web | HTTP to HTTPS redirect | one plain-HTTP page load |
| Web | Security headers, version banners, cookie Secure flag | one HTTPS page load |

Not included, on purpose: port scans, old-protocol probing, login pages,
vulnerability tests, breach lookups. Those need signed authorization
(Stage 5) or are excluded by the project's red lines.

## Run it

    cd /home/user/secops-service
    pip install -r requirements.txt
    python -m snapshot example.com --md report.md --json report.json

Options: `--dkim-selector NAME` (repeatable), `--skip-web`, and `--doh`
(DNS over HTTPS, only for test machines whose plain DNS is filtered).

Use it only on domains whose owner agreed, or on reserved test domains
(example.com, example.org, example.net).

## Where it must run

Not in the Claude Code container: its TLS is intercepted and plain DNS
drops TXT answers (facts table rows 20–21). The tool detects the
interception and marks certificate results "not checked", but header and
redirect results there also pass through the proxy.

Planned runner: one Render cron job, run by hand. Blocked until the code
is on GitHub (push currently fails with 403).

| Setting | Value |
|---|---|
| Workspace | My Workspace |
| Name | secops-snapshot |
| Runtime | python |
| Repo / branch | https://github.com/cdalin1985/secops-service, `claude/security-service-income-3cekei` |
| Build command | `pip install -r requirements.txt` |
| Start command | `python -m snapshot example.com` |
| Schedule | `0 0 1 1 *` (once a year; runs are triggered by hand) |
| Plan / region | starter / oregon |
| Auto-deploy | no |

Cost (Render pricing page, read 2026-12-01; VENDOR): $1/month minimum per
cron job service, $0.00016/minute on the smallest instance.

## Test log

- 2026-12-03, container, `--doh`, example.com: ran to completion. Null MX,
  SPF and DMARC p=reject read correctly; both certificates correctly
  marked "not checked" (interception detected). Header and redirect results
  went through the container proxy, so they are a format preview only.

## Decisions

- 2026-12-03: owner approved the report format (priority summary, then What we saw / Why it matters / How to fix per item, with the not-a-pentest and no-compliance statement). The real sample still has to run on Render before Stage 3 closes.
