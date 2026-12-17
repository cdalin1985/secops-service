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

Runner: one Render cron job, run by hand. Created 2026-12-17 as service
`crn-dchjp2pksfps739dc940` (https://dashboard.render.com/cron/crn-dchjp2pksfps739dc940).
Render cloned the public repo by URL; no Git provider connection was needed.
The owner chose on 2026-12-17 to make the repo private. After that, a
redeploy needs Render connected to GitHub: Render's deploy docs say
"Auto-deploys require a connected Git provider" and that services using "a
public Git repository URL must be deployed manually"
(https://render.com/docs/deploys, read 2026-12-17). The docs do not say
whether runs of an already-built cron job keep working once the repo turns
private (UNVERIFIED); check with one manual run after the change.
Python is pinned to 3.13 by `.python-version` (Render's default for new
services is 3.14.10 per https://render.com/docs/python-version, read 2026-12-17).

| Setting | Value |
|---|---|
| Workspace | My Workspace |
| Name | secops-snapshot |
| Runtime | python |
| Repo / branch | https://github.com/cdalin1985/secops-service, `claude/security-service-income-3cekei` |
| Build command | `pip install -r requirements.txt` |
| Start command | `python -m snapshot example.com` |
| Schedule | `0 0 1 1 *` (once a year; runs are triggered by hand) |
| Plan / region | 0.5c-512mb (smallest) / oregon |
| Auto-deploy | no |

Cost (VENDOR, re-read 2026-12-17): $0.00016/minute on the smallest instance
(plan ID 0.5c-512mb, https://render.com/pricing.md), "prorated by the second";
"a minimum monthly charge of $1 per cron job service"
(https://render.com/docs/cronjobs).

## Test log

- 2026-12-03, container, `--doh`, example.com: ran to completion. Null MX,
  SPF and DMARC p=reject read correctly; both certificates correctly
  marked "not checked" (interception detected). Header and redirect results
  went through the container proxy, so they are a format preview only.
- 2026-12-17, Render cron job (run crn-dchjp2pksfps739dc940-1797471401),
  example.com: "Cron job run finished successfully" in about 13 seconds.
  System DNS worked; both certificates verified as valid. Findings matched
  the container run except the certificate items. Fixed afterwards: the null
  MX evidence printed as a Python tuple; it now reads "MX 0 .".

## Decisions

- 2026-12-03: owner approved the report format (priority summary, then What we saw / Why it matters / How to fix per item, with the not-a-pentest and no-compliance statement). The real sample still has to run on Render before Stage 3 closes.
- 2026-12-17: real sample run on Render and sent to the owner. The GitHub
  repo is to be made private by the owner (the session's GitHub proxy refuses
  repository settings changes).
