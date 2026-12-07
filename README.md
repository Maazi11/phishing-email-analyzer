# phishing-email-analyzer

[![CI](https://github.com/Maazi11/phishing-email-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/Maazi11/phishing-email-analyzer/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

Static, **explainable** triage of suspicious emails (`.eml`) for SOC analysts. It
parses headers and the Received path, re-checks **SPF / DKIM / DMARC alignment**,
detects **lookalike domains**, **deceptive links** and **risky attachments**,
extracts IOCs, and writes an investigation report in which every point of the
risk score is tied to evidence.

Links are analysed as text only. Nothing is opened, resolved or downloaded.

![Report overview](screenshots/overview.png)

## Why this project
Phishing is the most common initial-access vector, and "report phishing" mailboxes
are a daily SOC queue. Good triage means answering quickly and defensibly:
*Is the sender who they claim to be? Where do the links really go? Is the
attachment dangerous?* A score is only useful if you can show **why**, so this tool
explains each finding instead of returning a black-box number.

## What it checks
| Area | Checks | ATT&CK |
|---|---|---|
| Authentication | SPF result, DKIM result, **DMARC recomputed from alignment** (relaxed, organisational domain) vs what the receiver reported | T1566, T1656 |
| Sender identity | Lookalike sender domain (homoglyphs, typos, brand+word, brand as subdomain), Reply-To / Return-Path mismatch, brand or foreign address in display name, executive name from freemail (BEC) | T1656, T1583.001, T1585.002 |
| Content | Urgency / pressure wording, payment requests from unverified senders, credential-verification wording | T1566.002, T1598.003 |
| Links | Text-vs-target mismatch, lookalike domains, IP-literal hosts, `user@host` tricks, punycode, shorteners, abused TLDs, plain HTTP, deep subdomains | T1566.002 |
| Attachments | Executables/scripts, **double extensions**, macro-enabled Office files, archives, SHA-256/MD5 for hunting | T1566.001, T1204.002 |
| Path | Received hops, first-hop (originating) IP, timestamps | — |

**Verdict:** score ≥ 60 *malicious*, 30–59 *suspicious*, < 30 *low risk*.
Weights live in `src/phishscan/checks.py` and are deliberately simple to read.

## Architecture
```mermaid
flowchart LR
    E[.eml file] --> P[parser.py<br/>headers · Received · auth results · bodies · attachments]
    P --> C[checks.py<br/>authentication · sender · content · attachments]
    P --> U[urls.py<br/>extract + static link analysis]
    U --> C
    D[domains.py<br/>org domain · lookalike · alignment] --> C
    D --> U
    CFG[config/settings.yaml<br/>protected domains · executives] --> C
    C --> R[report.py<br/>HTML · Markdown · JSON + IOCs]
```

## Quick start
```bash
git clone https://github.com/Maazi11/phishing-email-analyzer.git
cd phishing-email-analyzer
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
python -m phishscan analyze samples/*.eml --out reports/
```
Wildcards like `samples/*.eml` work on Windows too (the tool expands them itself).

Open `reports/report.html`. Each email also gets a Markdown report
(`reports/<name>.md`) that can be pasted into a ticket, and `results.json` holds
everything for a SOAR/SIEM pipeline. `--fail-on suspicious|malicious` sets exit
code 2 for automation.

To analyse a real message, save it as `.eml` from your mail client ("Save as" /
"Download original"). Add your organisation's domains and executives to
`config/settings.yaml`.

## Results on the sample set
Five **synthetic** emails ([`scripts/make_samples.py`](scripts/make_samples.py);
fictitious companies, RFC 5737 IPs, harmless placeholder attachments):

| Sample | Scenario | Verdict | Score | Top reasons |
|---|---|---|---|---|
| 01 | Legitimate vendor newsletter | low risk | 0 | SPF+DKIM aligned, DMARC pass |
| 02 | Credential phish (lookalike `c0ntoso.com`) | **malicious** | 100 | lookalike sender, link text ≠ target, DMARC fail, Reply-To to another domain |
| 03 | Invoice with `Invoice_7781.pdf.exe` + `.docm` | **malicious** | 100 | double-extension executable, macro document, lookalike sender |
| 04 | CEO fraud from Gmail | **malicious** | 68 | executive name from freemail, Reply-To elsewhere, payment request (**DMARC passes**) |
| 05 | Internal mailing list (SPF softfail) | low risk | 13 | DKIM-aligned pass keeps DMARC passing |

Samples 04 and 05 are the interesting ones. **Passing authentication does not mean
safe** (BEC from a real Gmail account), and **an SPF softfail is not proof of
spoofing** (forwarding via a list, rescued by aligned DKIM). Full output:
[`examples/`](examples/).

![Credential phish findings](screenshots/credential-phish-findings.png)

## Testing
```bash
pytest -v
```
35 tests: domain logic (organisational domain, lookalikes and non-lookalikes,
alignment), header and Authentication-Results parsing, link flags, the five
scenarios end-to-end, CLI behaviour, and an **HTML-injection test** proving that
hostile email content is escaped in the report. CI runs on Python 3.10 and 3.12.

## Skills demonstrated
Email authentication (SPF, DKIM, DMARC alignment) · phishing and BEC triage ·
header and Received-chain analysis · IOC extraction and defanging · MITRE ATT&CK
(Initial Access, Resource Development) · secure report generation · Python testing and CI.

## Limitations
- Trusts the receiver's `Authentication-Results`; it does not re-verify DKIM signatures cryptographically or query SPF/DMARC DNS records.
- Organisational domain uses a short built-in suffix list, not the full Public Suffix List.
- Attachment analysis is name/type based; no sandboxing or content inspection.
- Keyword lists are English-only (German phishing wording is a planned addition).
- Weights were tuned on the synthetic set; expect to tune them on real reported mail.

## Roadmap
- [ ] DKIM signature verification and DNS lookups (opt-in, `dnspython`)
- [ ] Public Suffix List support
- [ ] German-language indicators (*Ihr Konto wird gesperrt*, *Zahlung*, …)
- [ ] Optional reputation look-ups via the [ioc-enrichment-dashboard](https://github.com/Maazi11/ioc-enrichment-dashboard)
- [ ] `.msg` (Outlook) input

## References
- RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC), RFC 8601 (Authentication-Results)
- MITRE ATT&CK T1566 Phishing: https://attack.mitre.org/techniques/T1566/
- Inspired by phishing-analysis resources listed in [awesome-cyber-security](https://github.com/okhosting/awesome-cyber-security) and the SOC playbooks of LetsDefend / Blue Team Labs Online. No code copied.

Parts of this project were developed with AI assistance.

## License
MIT
