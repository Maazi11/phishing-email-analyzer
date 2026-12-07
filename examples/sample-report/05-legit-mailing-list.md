# Phishing analysis: Team lunch Friday

**Verdict: LOW RISK** (score 13/100)

| Field | Value |
|---|---|
| From | `Daniel Brandt <d.brandt@northwindtraders.com>` |
| Reply-To | `-` |
| Return-Path | `bounces@lists.northwindtraders-events.org` |
| Date | Wed, 02 Dec 2026 07:30:00 +0000 |

## Authentication

- SPF: **softfail** for `lists.northwindtraders-events.org` (aligned with From: False)
- DKIM: **pass** for `northwindtraders.com` (aligned: True)
- DMARC computed: **pass** (receiver reported: pass)

## Findings

| Points | Finding | Evidence | Why it matters | ATT&CK |
|---|---|---|---|---|
| +8 | SPF softfail | spf=softfail smtp.mailfrom=lists.northwindtraders-events.org | The sending server is not authorised to send for the envelope domain. | T1566 |
| +5 | Return-Path domain differs from From domain | Return-Path bounces@lists.northwindtraders-events.org | Common with legitimate bulk mailers too, so it adds little on its own. |  |

## Received path (newest first)

1. from `lists.northwindtraders-events.org` [10.8.0.12] by `mx.northwindtraders.com` at 2026-12-02T07:30:00+00:00

## Indicators (defanged)

- **sender_addresses**: `bounces@lists[.]northwindtraders-events[.]org`, `d[.]brandt@northwindtraders[.]com`
- **domains**: `intranet[.]northwindtraders[.]com`, `northwindtraders[.]com`
- **urls_defanged**: `hxxps[://]intranet[.]northwindtraders[.]com/canteen`
- **relay_ips**: `10.8.0.12`

## MITRE ATT&CK

- T1566 Phishing

## Recommended actions

- No action needed; release to the user if quarantined.

_Generated 2026-12-07 19:39 UTC by phishing-email-analyzer v0.1.0. Links were analysed statically and never opened._
