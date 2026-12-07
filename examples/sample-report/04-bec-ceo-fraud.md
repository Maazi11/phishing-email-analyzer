# Phishing analysis: Confidential – quick favour

**Verdict: MALICIOUS** (score 68/100)

| Field | Value |
|---|---|
| From | `Olivia Weber <olivia.weber.office@gmail.com>` |
| Reply-To | `olivia.weber.ceo@proton.me` |
| Return-Path | `olivia.weber.office@gmail.com` |
| Date | Tue, 01 Dec 2026 16:58:40 +0000 |

## Authentication

- SPF: **pass** for `gmail.com` (aligned with From: True)
- DKIM: **pass** for `gmail.com` (aligned: True)
- DMARC computed: **pass** (receiver reported: pass)

## Findings

| Points | Finding | Evidence | Why it matters | ATT&CK |
|---|---|---|---|---|
| +30 | Executive name sent from a free webmail account | 'Olivia Weber' <olivia.weber.office@gmail.com> | Typical of CEO fraud / business email compromise; authentication passes because the attacker owns the freemail account. | T1656, T1585.002 |
| +15 | Reply-To differs from From domain | From olivia.weber.office@gmail.com / Reply-To olivia.weber.ceo@proton.me | Replies would go to a different organisation, a classic way to harvest responses or run BEC. |  |
| +15 | Payment request from an unverified sender | wire transfer, bank details | Requests to move money must be verified out of band (phone the known contact). |  |
| +8 | Urgency or pressure language | urgent, confidential | Pressure reduces the chance the recipient stops to verify. |  |

## Received path (newest first)

1. from `mail-sor-f41.google.com` [192.0.2.41] by `mx.northwindtraders.com` at 2026-12-01T16:58:40+00:00

## Indicators (defanged)

- **sender_addresses**: `olivia[.]weber[.]ceo@proton[.]me`, `olivia[.]weber[.]office@gmail[.]com`
- **domains**: `gmail[.]com`
- **relay_ips**: `192.0.2.41`

## MITRE ATT&CK

- T1585.002 Establish Accounts: Email Accounts
- T1656 Impersonation

## Recommended actions

- Quarantine the message and search for the same sender, subject, URLs and attachment hashes across all mailboxes.
- Block the sender domain and URL domains at the mail gateway and web proxy.
- Ask recipients whether they clicked or replied; if so, reset credentials / isolate the endpoint.

_Generated 2026-12-07 19:39 UTC by phishing-email-analyzer v0.1.0. Links were analysed statically and never opened._
