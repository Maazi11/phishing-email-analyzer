# Phishing analysis: Contoso Security Bulletin – December 2026

**Verdict: LOW RISK** (score 0/100)

| Field | Value |
|---|---|
| From | `Contoso Security Team <security-news@contoso.com>` |
| Reply-To | `-` |
| Return-Path | `bounce-7731@bounces.contoso.com` |
| Date | Tue, 01 Dec 2026 08:02:11 +0000 |

## Authentication

- SPF: **pass** for `bounces.contoso.com` (aligned with From: True)
- DKIM: **pass** for `contoso.com` (aligned: True)
- DMARC computed: **pass** (receiver reported: pass)

## Findings

| Points | Finding | Evidence | Why it matters | ATT&CK |
|---|---|---|---|---|
| 0 | No suspicious indicators | - | - | - |

## Received path (newest first)

1. from `mail-out3.contoso.com` [10.20.30.40] by `mx.northwindtraders.com` at 2026-12-01T08:02:11+00:00

## Indicators (defanged)

- **sender_addresses**: `bounce-7731@bounces[.]contoso[.]com`, `security-news@contoso[.]com`
- **domains**: `contoso[.]com`, `www[.]contoso[.]com`
- **urls_defanged**: `hxxps[://]www[.]contoso[.]com/security/bulletins/2026-12`
- **relay_ips**: `10.20.30.40`

## Recommended actions

- No action needed; release to the user if quarantined.

_Generated 2026-12-07 19:39 UTC by phishing-email-analyzer v0.1.0. Links were analysed statically and never opened._
