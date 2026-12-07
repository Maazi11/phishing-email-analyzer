# Phishing analysis: Urgent: your Contoso password expires today

**Verdict: MALICIOUS** (score 100/100)

| Field | Value |
|---|---|
| From | `Contoso IT Support <it-support@c0ntoso.com>` |
| Reply-To | `helpdesk-reset@mail-collector.example` |
| Return-Path | `bounce@bulk-mailer.xyz` |
| Date | Tue, 01 Dec 2026 09:41:52 +0000 |

## Authentication

- SPF: **fail** for `bulk-mailer.xyz` (aligned with From: False)
- DKIM: **none** for `None` (aligned: False)
- DMARC computed: **fail** (receiver reported: fail)

## Findings

| Points | Finding | Evidence | Why it matters | ATT&CK |
|---|---|---|---|---|
| +30 | Sender domain imitates contoso.com | c0ntoso.com vs contoso.com | Lookalike domains are registered to impersonate a trusted organisation. | T1566, T1656, T1583.001 |
| +25 | Link points to a lookalike of a protected domain | hxxp[://]contoso[.]com[.]account-verify[.]xyz/login?user=a[.]weber [contoso.com] | Static link analysis (the link was not opened). | T1566.002 |
| +25 | Link text shows a different domain than the real target | hxxp[://]contoso[.]com[.]account-verify[.]xyz/login?user=a[.]weber [portal.contoso.com] | Static link analysis (the link was not opened). | T1566.002 |
| +20 | DMARC fails (no aligned SPF or DKIM pass) | From domain c0ntoso.com; SPF domain bulk-mailer.xyz (fail); DKIM domain None (none); receiver reported dmarc=fail | Nothing authenticates the visible From domain, which is exactly what spoofing exploits. | T1566, T1656 |
| +15 | SPF fail | spf=fail smtp.mailfrom=bulk-mailer.xyz | The sending server is not authorised to send for the envelope domain. | T1566 |
| +15 | Reply-To differs from From domain | From it-support@c0ntoso.com / Reply-To helpdesk-reset@mail-collector.example | Replies would go to a different organisation, a classic way to harvest responses or run BEC. |  |
| +10 | Urgency or pressure language | urgent, immediately, within 24 hours, expires today, verify your account, password expires, action required | Pressure reduces the chance the recipient stops to verify. |  |
| +10 | Asks the user to verify, reset or enter credentials | credential-related wording | Credential harvesting is the most common phishing goal. | T1566.002, T1598.003 |
| +8 | DKIM none | dkim=none | No valid cryptographic signature proves the message came from the claimed domain unmodified. |  |
| +8 | Domain on a frequently abused TLD | hxxp[://]contoso[.]com[.]account-verify[.]xyz/login?user=a[.]weber | Static link analysis (the link was not opened). | T1566.002 |
| +8 | URL shortener hides the destination | hxxps[://]bit[.]ly/3xPwReset | Static link analysis (the link was not opened). | T1566.002 |
| +5 | Return-Path domain differs from From domain | Return-Path bounce@bulk-mailer.xyz | Common with legitimate bulk mailers too, so it adds little on its own. |  |
| +4 | Link uses plain HTTP | hxxp[://]contoso[.]com[.]account-verify[.]xyz/login?user=a[.]weber | Static link analysis (the link was not opened). | T1566.002 |

## Received path (newest first)

1. from `mx.contoso.com` [10.0.0.25] by `mailstore.contoso.com` at 2026-12-01T09:41:52+00:00
2. from `smtp.bulk-mailer.xyz` [203.0.113.66] by `mx.contoso.com` at 2026-12-01T09:41:50+00:00

## Indicators (defanged)

- **sender_addresses**: `bounce@bulk-mailer[.]xyz`, `helpdesk-reset@mail-collector[.]example`, `it-support@c0ntoso[.]com`
- **domains**: `bit[.]ly`, `c0ntoso[.]com`, `contoso[.]com[.]account-verify[.]xyz`
- **urls_defanged**: `hxxp[://]contoso[.]com[.]account-verify[.]xyz/login?user=a[.]weber`, `hxxps[://]bit[.]ly/3xPwReset`
- **relay_ips**: `10.0.0.25`, `203.0.113.66`

## MITRE ATT&CK

- T1566 Phishing
- T1566.002 Spearphishing Link
- T1583.001 Acquire Infrastructure: Domains
- T1598.003 Phishing for Information: Spearphishing Link
- T1656 Impersonation

## Recommended actions

- Quarantine the message and search for the same sender, subject, URLs and attachment hashes across all mailboxes.
- Block the sender domain and URL domains at the mail gateway and web proxy.
- Ask recipients whether they clicked or replied; if so, reset credentials / isolate the endpoint.

_Generated 2026-12-07 19:39 UTC by phishing-email-analyzer v0.1.0. Links were analysed statically and never opened._
