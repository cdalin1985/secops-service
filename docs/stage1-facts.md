# Stage 1 — FACTS re-verification (2026-11-30)

Labels:
- **VERIFIED**: a primary source was read in this session.
- **VENDOR**: a vendor's own page or marketing figure.
- **UNVERIFIED**: not confirmed.

"Via search" means the figure came from a search-result summary, not a page we
opened ourselves.

## Regulation

| # | Claim | Status | Source | Notes |
|---|---|---|---|---|
| 1 | 16 CFR 314.4(d)(2): continuous monitoring, OR annual penetration testing plus vulnerability assessments at least every six months | **VERIFIED** | https://www.ecfr.gov/api/renderer/v1/content/enhanced/current/title-16?part=314 | Text adds "and whenever there are material changes to your operations or business arrangements." Pentest: "Annual … determined each given year". Assessments: "at least every six months". |
| 2 | 314.6: firms with fewer than 5,000 consumers exempt from the testing requirement | **VERIFIED** | same | Exempts 314.4(b)(1), (d)(2), (h) and (i), for institutions "that maintain customer information concerning fewer than five thousand consumers." |
| 3 | Tax preparers / CPA firms are covered | **VERIFIED** (regulation text) | same | 314.2(h)(2)(viii) example: "An accountant or other tax preparation service that is in the business of completing income tax returns". 314.1(b) names "tax preparation firms". How it applies to a specific firm is still for counsel. |
| 4 | Auto dealers are covered | **VERIFIED** | https://www.ftc.gov/node/88472 | FTC FAQ: "Automobile dealers who finance (or facilitate the financing of) automobiles for consumers are financial institutions". |
| 5 | NEW: FTC breach notification | **VERIFIED** | eCFR (above) | 314.4(j): notify the FTC if an event "involves the information of at least 500 consumers", within 30 days of discovery. Effective May 13, 2024 (314.5). |
| 6 | HIPAA Security Rule overhaul delayed to about July 2027 | **VERIFIED** | https://www.reginfo.gov/public/do/eAgendaViewRule?pubId=202510&RIN=0945-AA22 | Agenda shows "Final Action 07/00/2027", stage "Long-Term Actions". The Fierce Healthcare article itself returned HTTP 403 and was not read. Not built on. |
| 7 | PCI external scans are done by an Approved Scanning Vendor; we are not one | **VERIFIED** (role) | https://www.pcisecuritystandards.org/approved_companies_providers/approved_scanning_vendors | An ASV is approved "to conduct external vulnerability scanning services to validate adherence with the external scanning requirements of PCI DSS Requirement 11.3.2." The "must" wording is in PCI DSS itself, which was not read. |

## Tool licences

| # | Claim | Status | Source | Notes |
|---|---|---|---|---|
| 8 | SSL Labs API needs Qualys's permission for commercial use | **VERIFIED** | Qualys SSL Labs Terms of Use PDF, linked from https://www.ssllabs.com/about/terms.html | "You are not allowed, without our express permission, to: (i) use the API for commercial purposes". The API may be used "only to inspect only sites and servers whose owners have given you permission". |
| 9 | nmap inside a paid scan service: allowed? | **LEANS ALLOWED, confirm** | https://nmap.org/npsl/npsl-annotated.html ; https://nmap.org/oem/ | Annotated NPSL s.6: if you "Externally Deploy" (use "to provide any services to anyone other than You"), the system must "prominently display a notice stating that the system uses the Nmap Security Scanner". OEM licence is for products that "redistribute or use Nmap within the products they distribute". Annotation is not the licence; confirm by email to sales@nmap.com (draft 5). Stages 0-3 still avoid nmap. |
| 9a | testssl.sh licence | **VERIFIED** | LICENSE file in github.com/drwetter/testssl.sh (shallow clone 2026-12-01) | GPLv2: "You can use it under the terms of GPLv2". GPLv2 has no network-use clause, so running it in a service without distributing it is the standard reading (INFERENCE; counsel confirms). |
| 9b | dnstwist licence | **VERIFIED** | LICENSE file in github.com/elceef/dnstwist | Apache License 2.0, which permits commercial use. |

## Email authentication

| # | Claim | Status | Source | Notes |
|---|---|---|---|---|
| 10 | 52.1% of top 1.8M domains have valid DMARC | **VENDOR, page read** | https://easydmarc.com/blog/dmarc-adoption-report-2026/ | "52.1% of the top 1.8 million domains had valid DMARC records in early 2026". No publish date shown. |
| 11 | "8.9% enforce with reporting" | **CORRECTED** (VENDOR, page read) | same | The 8.9% is narrower: "Only 8.9% … combined a p=reject policy with RUA aggregate reporting". Enforcement at quarantine or reject is 22.9%. 29.2% sit at p=none. |
| 11a | NEW: CAN-SPAM content rules and address harvesting | **VERIFIED** | https://www.law.cornell.edu/uscode/text/15/7704 | 7704(a)(5)(A): identify the message as an advertisement or solicitation, give an opt-out notice, include "a valid physical postal address". 7704(b)(1) makes it an aggravated violation when addresses were harvested by automated means from a site whose operator posted a no-transfer notice, or generated by dictionary permutation. Applies to a message that already breaks 7704(a). |
| 12 | Bulk-sender rules start at about 5,000 messages/day | **VERIFIED** (Google, Microsoft); Yahoo states no number | https://support.google.com/a/answer/81126 ; https://techcommunity.microsoft.com/blog/microsoftdefenderforoffice365blog/strengthening-email-ecosystem-outlook%E2%80%99s-new-requirements-for-high%E2%80%90volume-senders/4399730 ; https://senders.yahooinc.com/best-practices/ | Google: "more than 5,000 messages per day to Gmail accounts". Microsoft: "more than 5,000 emails per day" to Outlook.com consumer. All three require DMARC at least p=none. |

## Price anchors

| # | Claim | Status | Source | Notes |
|---|---|---|---|---|
| 13 | External pentest about $5k–$10k for 1–25 IPs | **VENDOR, page read** | https://www.compassitc.com/blog/how-much-does-penetration-testing-cost | "Small business (1–25 IPs): $5,000 – $10,000." Byline June 3, 2025. Other vendor ranges via search: $3k–$15k (Petronella), $4k–$12k (Synack), $5k–$20k (Bright Defense). |
| 14 | External vulnerability assessment (≤10 IPs) about $1,000–$3,100 | VENDOR (via search) | https://deepstrike.io/blog/vulnerability-assessment-pricing-2025 | Clone Systems automated starter: $595/yr for 10 targets (via search). |
| 15 | PCI ASV scans about $80–$200/yr per IP | VENDOR (via search) | https://www.thesslstore.com/resources/1664how-much-does-a-pci-asv-scan-cost/ ; https://secureframe.com/hub/pci-dss/pci-compliance-costs | Sectigo HackerGuardian $81.90/yr for up to 5 IPs; Evervault $95/yr per extra target; $100–$200/IP/yr quoted ranges. |
| 16 | HostedScan $39/mo | **VENDOR, page read** | https://hostedscan.com/pricing | Basic: $39/mo billed annually ($468/yr), 5 targets. Page also shows $708/yr, probably the monthly-billing price (INFERENCE). |
| 17 | Attaxion $129/mo | **VENDOR, page read** | https://attaxion.com/pricing | Starter $129/mo or $1,290/yr, up to 40 assets. |
| 18 | Halo from $399/mo | **UNVERIFIED** | https://www.halosecurity.com/pricing returned 404 | Drop this anchor until re-found. |
| 19 | vCISO $3k–$8k/mo | VENDOR (via search) | https://www.compassitc.com/blog/how-much-does-a-virtual-ciso-vciso-cost-in-2026 ; https://sidechannel.com/blog/the-ultimate-guide-to-vciso-pricing-everything-you-need-to-know | Small-business figures mostly $3k–$7k/mo; full range $1.6k–$25k. |

## Environment and runner

| # | Claim | Status | Source | Notes |
|---|---|---|---|---|
| 20 | Container TLS goes through an egress proxy | **VERIFIED** | `openssl s_client` run in container | Chain issued by "Egress Gateway SDS Issuing CA (production)", O=Anthropic. |
| 21 | NEW: container raw DNS drops TXT answers | **VERIFIED** | raw UDP queries vs DNS-over-HTTPS | example.com TXT: 0 answers over UDP to 1.1.1.1 / 8.8.8.8; 2 answers via DoH. SPF/DMARC checks must not run here. |
| 22 | Render AUP and scanning | **VERIFIED** | https://render.com/acceptable-use (rendered in headless browser; "Last Modified: August 22, 2025") | No clause on scanning third-party systems. Prohibits "unlawful or harmful activities" and using the Service "to bypass network restrictions or access non-public services". Passive public checks fit; get Render's written OK before Stage 5 scans. |
| 23 | Render pentest policy | **VERIFIED** | https://render.com/docs/penetration-testing | Covers testing of Render-hosted services only; DoS testing prohibited. |
| 24 | Render cron cost | **VENDOR, page read** | https://render.com/pricing.md ; https://render.com/docs/cronjobs | Smallest: $0.00016/minute. "There is a minimum monthly charge of $1 per cron job service." Hobby workspace ($0 + compute) includes cron jobs. |
| 25 | Other runner hosts | **VERIFIED** (policy text) | GitHub Actions terms; Hetzner Cloud policy; DigitalOcean AUP | GitHub-hosted runners: no "activity unrelated to the production, testing, deployment, or publication of the software project". Hetzner Cloud bans "scanning of foreign networks or foreign IP addresses". DigitalOcean needs prior written consent for "security or malware research". |

## Not re-researched (unverified by design)

Conversion rates, referral fees, and small-firm security budgets. No
independent data; any such number stays UNVERIFIED.
