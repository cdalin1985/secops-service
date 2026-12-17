# Stage 2 drafts — for approval only

Status of every message below: **WORDING APPROVED 2026-12-01.** Sends are tracked in the send log at the end of this file. Nothing here is sent until the
owner approves the exact text of that message. Recipients are chosen and
verified only after approval of the wording.

Placeholders: `[YOUR NAME]`, `[CITY]`, `[RECIPIENT]`. No personal data
is stored in this file.

---

## (i) Lawyer — fixed-fee quote request

**Send to:** 1–3 business or technology lawyers at remote-friendly US firms (to be picked; owner chose remote over in-state on 2026-11-30).

**Subject:** Fixed-fee quote: client authorization form, services agreement and liability terms for a small security-checking business

> Hello `[RECIPIENT]`,
>
> I'm starting a small business in Montana that checks the internet-facing
> security of small accounting and tax-preparation firms: email authentication
> (SPF/DMARC), website certificates and security settings, and later
> authorized vulnerability scans. Before I take any paid work, I'd like a fixed-fee
> or capped quote for:
>
> 1. A client authorization form, signed before any testing. It would cover
>    scope (domains and IP addresses), testing windows, who may authorize, and
>    an emergency stop contact.
> 2. A short master services agreement plus a statement-of-work template.
> 3. Limitation-of-liability, disclaimer and indemnity terms, including that I
>    do not certify compliance and that a vulnerability assessment is not a
>    penetration test.
> 4. A subcontractor agreement for reselling penetration tests that a certified,
>    insured firm performs and signs.
> 5. Your reading of how the FTC Safeguards Rule (16 CFR 314.4(d)(2) and 314.6)
>    applies to my clients, and any state computer-crime-law issues with
>    authorized scanning.
> 6. Whether I should operate under my own name or form an LLC first.
>
> Could you tell me your fee and turnaround time? I'm happy to start with a
> short call.
>
> Thank you,
> `[YOUR NAME]`

---

## (ii) Cyber-insurance broker — ask for a blank application and 15 minutes

**Send to:** 3–5 US agencies or brokers, remote-friendly, that sell cyber insurance to
small professional firms (to be picked).

**Subject:** 15 minutes? Which security questions do insurers ask small accounting firms?

> Hello `[RECIPIENT]`,
>
> I'm building a small service for accounting and tax firms that checks what
> can be seen of a firm from the internet (email settings, website certificates
> and security settings, and, with the firm's written permission, exposed
> services) and gives the firm plain-English fixes.
>
> To make sure I check what underwriters actually ask, would you share a
> blank cyber application or supplemental questionnaire you use for small
> professional-services firms? Could you also spare 15 minutes to tell me which
> questions trip small firms up most?
>
> I'm not asking for client names or referrals.
>
> Thank you,
> `[YOUR NAME]`

Note: no referral fee is offered. Paying insurance producers for referrals can
be regulated by state insurance law, so that stays out unless a lawyer clears it.

---

## (iii-a) Tech E&O insurance — questions for a broker

**Send to:** a broker who writes technology errors & omissions / cyber liability
(to be picked; may be the same agency as (ii)).

**Subject:** Quote request: tech E&O + cyber liability for a one-person security-assessment business

> Hello `[RECIPIENT]`,
>
> I'm a sole proprietor in Montana starting a small business that offers
> (1) free passive checks of public email/web settings, (2) paid, client-authorized
> external vulnerability assessments and monthly monitoring, and (3) later,
> penetration tests performed by a certified, insured subcontractor that I
> resell and project-manage. Expected first-year revenue is small.
>
> Could you quote technology E&O plus cyber liability, and answer:
>
> 1. What limits do you recommend, and what limits do small-business clients
>    typically ask vendors to carry?
> 2. Does the policy cover security-testing and vulnerability-assessment work
>    specifically? Are there exclusions for this kind of work?
> 3. Is a subcontractor's work covered under my policy, or must the subcontractor
>    carry its own coverage and name me as additional insured?
> 4. Can I add clients as additional insureds if a contract requires it?
> 5. What written authorization or contract terms does the underwriter expect
>    me to have in place before any testing?
> 6. Annual premium, deductible and retroactive date.
>
> Thank you,
> `[YOUR NAME]`

---

## (iii-b) Penetration-test firms — wholesale / subcontract terms

**Send to:** 2–3 firms whose testers hold recognized certifications (to be
picked and checked before sending).

**Subject:** Partner question: external pentests for small accounting firms

> Hello `[RECIPIENT]`,
>
> I run a small security-assessment service for accounting and tax firms. Some
> of my clients will need an annual external penetration test, which I won't
> perform myself. I'd like a certified, insured firm to perform and sign the
> test while I handle scoping, scheduling and client communication.
>
> 1. Do you work with resellers or subcontract partners? On what terms (wholesale
>    price, referral arrangement, or client contracts you directly)?
> 2. Typical price for an external network pentest of 1–25 IP addresses at a
>    small firm, and is one retest included?
> 3. Which certifications do the testers who would do the work hold?
> 4. What insurance do you carry (E&O / cyber limits)? Can you name my business
>    as additional insured?
> 5. What authorization and rules-of-engagement paperwork do you require from
>    the client?
> 6. How do you handle client data, given these firms hold taxpayer
>    information?
> 7. Turnaround time from signed scope to report.
>
> Thank you,
> `[YOUR NAME]`

---

## (iv) Tool licence questions — to each tool's owner

**Contact channel for each:** to be confirmed from the project's own official
site before sending. Not yet verified.

**Common body (tool name swapped in):**

> Hello,
>
> I'm starting a small paid service that runs security checks for small
> businesses that have signed a written authorization. The checks run on servers I
> control; clients receive a written report, never the software itself.
>
> Does using `[TOOL]` this way require a commercial or OEM licence or a paid
> plan? If so, what does it cost, and who should I contact?
>
> Thank you,
> `[YOUR NAME]`

**Tool-specific questions to add:**

- **Nmap (NPSL):** Is running Nmap on my own servers, for scans whose results go
  into reports for paying clients, allowed without an Nmap OEM licence?
- **testssl.sh:** Any restriction on using it inside a paid service where the
  software is not distributed?
- **dnstwist:** Same question. Also, is reporting lookalike domains it finds
  for a client within the licence?
- **Shodan:** Which plan permits using Shodan data in reports for paying
  clients?
- **Have I Been Pwned:** Which API plan permits a paid service to run the domain
  search for a client that has verified ownership of its domain? (This lists
  breach membership only. No passwords are looked up, per the project's
  red lines.)

---

## Send log

| Date (UTC) | Draft | Recipient | Channel | Status |
|---|---|---|---|---|
| 2026-12-03 09:36 | (iii-b) pentest partner | Secure Ideas, info@secureideas.com | Gmail | SENT |
| 2026-12-03 09:36 | (iii-b) pentest partner | Packetlabs, info@packetlabs.net | Gmail | SENT |
| 2026-12-03 09:36 | (iv) Nmap licence | Nmap, sales@nmap.com | Gmail | SENT |
| — | (iii-b) pentest partner | DeepStrike | web form only | REPLACED (no email) |
| 2026-12-03 | (iii-b) pentest partner | Triaxiom Security, info@triaxiomsecurity.com (shown on rendered contact page) | Gmail | SENT |
| — | (iii-a) tech E&O quote | Insureon | quote form or phone | PENDING: no emailable tech E&O broker found |
| — | (i) lawyer quote | State Bar of Montana referral (licensedlawyer.org/mt) | web form | REPLACED (no email) |
| — | (i) lawyer quote | ContractsCounsel | project post (account) | REPLACED (no email) |
| 2026-12-03 | (i) lawyer quote | Aaron Neilson, Neilson, Smith, Dietrich PLLC (Missoula), aaron@nsdlawfirm.com (nsdlawfirm.com/aaron-neilson) | Gmail | SENT |
| 2026-12-03 | (ii) broker: blank application + 15 min | Wexford Insurance, info@wexfordins.com (wexfordins.com footer) | Gmail | SENT |
| 2026-12-17 | (i) lawyer quote (replaces Neilson) | Samuel J. Frederick, Partner, Crowley Fleck PLLP (Bozeman), sfrederick@crowleyfleck.com (crowleyfleck.com/biography/samuel-j-frederick/: technology transactions, software licensing, SaaS; listed in the firm's Information Privacy, Cybersecurity group) | Gmail | SENT, signed with the owner's name |

Candidates checked and dropped: PurpleSec (pentest page now redirects to AI
security products; contact is sales@purplesec.ai); Raxis (form only; has a
partner program, phone 678.421.4544); Red Siege (site unreadable); Cromwell
Law (directory 403, no firm site found); Leavitt Great West (form only).
Wexford Insurance (info@wexfordins.com) sells E&O and cyber to Montana
accounting firms: a fit for draft (ii), not for tech E&O. Draft (ii) sent.

Second lawyer (2026-12-17): none sent. Checked and dropped: Worden Thane
(Missoula; Martin Rogers lists software and IP, but the site offers a contact
form only); Traverse Legal and Revision Legal (remote tech-law firms, form
only); Dorsey & Whitney Missoula (site blocks automated reading); Garlington
Lohn & Robinson and Datsopoulos MacDonald & Lind (no attorney emails shown on
the pages read); Moulton Bellingham (the IP-page attorney practises estate
planning and tax); Holland & Hart technology group (no Montana attorneys
listed); Montana Venture Law (site unreachable); Brown, Dinwiddie & Mazurek
(no firm site found).

Decision 2026-12-17: the pentest rung is **referral only**. No resale and no
markup; firms that need a pentest are referred to the partner firm for a
referral fee, under a written referral agreement with a no-bypass clause.
Item 4 of draft (i) still says "reselling"; it was sent unchanged because the
wording is approved. Raise the change with the lawyer on the first call.

### Replies (checked 2026-12-17)

| Recipient | Reply | Summary |
|---|---|---|
| Nmap (Gordon Lyon) | 2026-12-15 | Free licence "generally suffices for SaaS deployments like you described"; OEM licence only if redistributing for internal scans. |
| Aaron Neilson | 2026-12-03 | Declined: no capacity for new clients. Draft (i) sent to Samuel Frederick (Crowley Fleck) on 2026-12-17 instead. |
| Secure Ideas (Britiney Tackett, CRO) | 2026-12-03, 2026-12-07 | Small external pentest 3-5 days, $10K-$15K; $340/hour; testers hold OSCP, GIAC, CEH, CISSP; E&O $5M (Lloyd's); client signs their SOW + MSA; referral fee likely. Sent a mutual NDA template. Owner replied 2026-12-07 and 2026-12-12 asking for referral terms in writing and a no-bypass clause; no answer yet. |
| Packetlabs, Triaxiom, Wexford | none | No reply as of 2026-12-17. |

Note: all six sent messages end at "Thank you," with no name in the body; the
Gmail signature was requested but not appended. The From header carries the
sender's display name.
