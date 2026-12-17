# Insurer application questions vs. what we can check (2026-12-03)

Purpose: find out which security questions small-firm cyber insurance
applications actually ask, and which of those an outside check can inform.
This shapes the Stage 3 snapshot and the broker pitch.

## Sources read (VERIFIED: text extracted from the PDFs this session)

| Carrier | Form | Edition shown on form | Source |
|---|---|---|---|
| Beazley | Cyber Insurance Application, "For Applicants with revenues lower than $250M" | F00863, "042023 ed." | https://www.beazley.com/globalassets/product-documents/application/beazley_cyber_insurance_application_below_250m.pdf |
| Corvus | Smart Cyber Insurance Application | "Version 3.2, September 2024" | https://help.corvusinsurance.com/hubfs/Corvus%20Smart%20Cyber%20Application.pdf |
| At-Bay | Ed. 09.2023 | not read: download returned HTML | https://www.at-bay.com/wp-content/uploads/2023/09/AB-CYB-APP-_-Cyber-Insurance-Application-_-Ed.09.2023.pdf |

Two forms are a small sample. Carriers may also use supplemental
questionnaires that were not read.

## Categories

- **PASSIVE**: public data only, allowed before any authorization (DNS, the
  certificate and headers of a normal web visit).
- **AUTH-SCAN**: needs the firm's signed written authorization (port or
  vulnerability scan).
- **INTERNAL**: only the firm can answer; no outside check can confirm it.

## Mapping

| Topic | Beazley Q | Corvus Q | Category | What an outside check can and cannot say |
|---|---|---|---|---|
| Inbound email filtering / secure email gateway | 7 | 9, 9b | PASSIVE (partial) | MX records can show a filtering vendor in front of the mailbox. They cannot show which features are on. |
| Critical patches on internet-facing systems | 11 | — | AUTH-SCAN | Needs an authorized vulnerability scan. A plain web visit shows only the certificate and TLS settings. |
| MFA for remote access / VPN | 5 | 11a | AUTH-SCAN (exposure only), INTERNAL (MFA) | An authorized scan can find exposed remote-access services such as RDP or a VPN portal. It cannot confirm MFA is enforced. |
| MFA for webmail | 6 | 11c | INTERNAL | Not checkable from outside without logging in, which we never do. |
| Annual penetration test | — | 17 | Referred pentest (Stage 7) | Done and contracted by the partner firm, not by us. Referral only, no resale (decision 2026-12-17). |
| Endpoint protection / EDR / MDR | 9, 14 | 13 | INTERNAL | — |
| Backups (frequency, offline, immutable, syncing service) | 10, 16 | 10, 10b | INTERNAL | — |
| Phishing / anti-fraud training | 8, 20 | 18 | INTERNAL | — |
| Macros disabled, hardened baseline | 13, 15 | — | INTERNAL | Beazley 12–13 apply only above $35M revenue. |
| Incident response / BCP / DR plan | 17 | 15 | INTERNAL | — |
| Privileged accounts, least privilege, segmentation, encryption, logging, IDS/IPS | — | 12, 14, 16 | INTERNAL | — |
| Out-of-band check of vendor bank-detail changes | 21 | — | INTERNAL | — |

## Findings that change the plan

1. **Neither form asks about SPF, DKIM or DMARC.** A search of both
   extracted texts found no "SPF", "DKIM" or "DMARC". Draft (ii) to brokers
   says the service checks "outside-facing items cyber insurers tend to ask
   about, such as email authentication". These two forms do not support that
   wording, so it must be reworded before draft (ii) is sent. Email
   authentication is still worth checking: it matters for business email
   compromise, and for Google/Microsoft bulk-sender rules (facts table,
   row 12). It should not be sold as an insurance-application item.
2. **Corvus scans the applicant's website itself.** Footnote 1: "Corvus runs
   a scan on the Applicant's primary corporate website and any affiliated
   sites in order to create our Dynamic Loss Prevention report." So
   insurers do look from the outside. A fair pitch is "see roughly what an
   insurer's outside scan may see, before they do". We have not seen what
   Corvus's scan checks (UNVERIFIED), so the snapshot must not claim to
   match it.
3. **Most questions are INTERNAL.** An outside check cannot answer them. The
   service's honest value on applications is a plain-English worksheet that
   helps the firm answer those questions accurately. That would be a
   separate, non-technical deliverable, and is not yet in the plan.

## Effect on the Stage 3 snapshot (passive only)

Keep: MX and email-filter vendor, SPF, DMARC, CAA, certificate issuer and
expiry, TLS protocol of the main website, HTTP security headers.
Report DKIM as "not checked" unless a selector is known.
Exposed remote-access services wait for Stage 5 (authorized scan only).
