"""Explainable checks. Every finding says what was seen, why it matters and how
many points it adds; the verdict is just the sum, so an analyst can follow it."""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

from .domains import FREEMAIL, aligned, lookalike_of, org_domain
from .parser import ParsedEmail
from .urls import UrlAnalysis, analyze, extract_links

RISKY_EXTENSIONS = {".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".bat", ".cmd", ".ps1",
                    ".lnk", ".iso", ".img", ".msi", ".jar", ".com", ".pif", ".cpl", ".one", ".xll"}
MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xlam"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".ace"}
URGENCY = ["urgent", "immediately", "within 24 hours", "expires today", "account will be suspended", "verify your account",
           "unusual sign-in", "password expires", "final notice", "action required", "confidential", "asap"]
PAYMENT = ["wire transfer", "bank details", "change of bank", "gift card", "payment", "invoice", "iban", "remittance"]

VERDICTS = [(60, "malicious"), (30, "suspicious"), (0, "low risk")]


@dataclass
class Finding:
    id: str
    title: str
    points: int
    evidence: str
    why: str
    mitre: list[str] = field(default_factory=list)


@dataclass
class Analysis:
    email: ParsedEmail
    findings: list[Finding]
    urls: list[UrlAnalysis]
    dmarc_alignment: dict[str, Any]

    @property
    def score(self) -> int:
        return min(100, sum(f.points for f in self.findings))

    @property
    def verdict(self) -> str:
        return next(label for floor, label in VERDICTS if self.score >= floor)

    def iocs(self) -> dict[str, list[str]]:
        return {
            "sender_addresses": sorted({a for a in [self.email.from_address, self.email.return_path, *self.email.reply_to] if a}),
            "domains": sorted({u.host for u in self.urls} | {self.email.from_domain}),
            "urls_defanged": [u.defanged for u in self.urls],
            "relay_ips": [h.from_ip for h in self.email.hops if h.from_ip],
            "attachment_sha256": [a.sha256 for a in self.email.attachments],
        }

    def to_dict(self) -> dict[str, Any]:
        e = self.email
        return {
            "file": e.path,
            "subject": e.subject,
            "from": f"{e.from_display} <{e.from_address}>" if e.from_display else e.from_address,
            "reply_to": e.reply_to,
            "return_path": e.return_path,
            "date": e.date,
            "originating_ip": next((h.from_ip for h in reversed(e.hops) if h.from_ip), None),
            "score": self.score,
            "verdict": self.verdict,
            "authentication": {**asdict(e.auth), "dkim_signature_domains": e.dkim_signature_domains},
            "dmarc_alignment": self.dmarc_alignment,
            "received_hops": [asdict(h) for h in e.hops],
            "findings": [asdict(f) for f in self.findings],
            "urls": [asdict(u) for u in self.urls],
            "attachments": [asdict(a) for a in e.attachments],
            "iocs": self.iocs(),
        }


def _contains_any(text: str, words: list[str]) -> list[str]:
    low = text.lower()
    return [w for w in words if w in low]


def evaluate_alignment(e: ParsedEmail) -> dict[str, Any]:
    """Re-derive DMARC alignment from the receiver's SPF/DKIM results."""
    spf_domain = e.auth.spf_domain or (e.return_path.rpartition("@")[2] if e.return_path else None)
    dkim_domain = e.auth.dkim_domain or (e.dkim_signature_domains[0] if e.dkim_signature_domains else None)
    spf_ok = e.auth.spf == "pass" and aligned(spf_domain, e.from_domain)
    dkim_ok = e.auth.dkim == "pass" and aligned(dkim_domain, e.from_domain)
    return {
        "from_domain": e.from_domain,
        "spf_result": e.auth.spf, "spf_domain": spf_domain, "spf_aligned": aligned(spf_domain, e.from_domain),
        "dkim_result": e.auth.dkim, "dkim_domain": dkim_domain, "dkim_aligned": aligned(dkim_domain, e.from_domain),
        "computed_dmarc": "pass" if (spf_ok or dkim_ok) else "fail",
        "reported_dmarc": e.auth.dmarc,
    }


def run(e: ParsedEmail, config: dict[str, Any]) -> Analysis:
    protected: list[str] = [d.lower() for d in config.get("protected_domains", [])]
    executives: list[str] = [n.lower() for n in config.get("executive_names", [])]
    findings: list[Finding] = []
    add = findings.append
    alignment = evaluate_alignment(e)

    # -- sender authentication --------------------------------------------------
    if e.auth.spf in ("fail", "softfail"):
        add(Finding("AUTH-SPF", f"SPF {e.auth.spf}", 15 if e.auth.spf == "fail" else 8,
                    f"spf={e.auth.spf} smtp.mailfrom={e.auth.spf_domain}",
                    "The sending server is not authorised to send for the envelope domain.", ["T1566"]))
    if e.auth.dkim in (None, "none", "fail", "neutral", "permerror"):
        add(Finding("AUTH-DKIM", f"DKIM {e.auth.dkim or 'missing'}", 8, f"dkim={e.auth.dkim}",
                    "No valid cryptographic signature proves the message came from the claimed domain unmodified."))
    if alignment["computed_dmarc"] == "fail":
        add(Finding("AUTH-DMARC", "DMARC fails (no aligned SPF or DKIM pass)", 20,
                    f"From domain {e.from_domain}; SPF domain {alignment['spf_domain']} ({e.auth.spf}); DKIM domain {alignment['dkim_domain']} ({e.auth.dkim}); receiver reported dmarc={e.auth.dmarc}",
                    "Nothing authenticates the visible From domain, which is exactly what spoofing exploits.", ["T1566", "T1656"]))

    # -- sender identity ----------------------------------------------------------
    if e.reply_to and any(org_domain(r.rpartition("@")[2]) != org_domain(e.from_domain) for r in e.reply_to):
        add(Finding("SENDER-REPLYTO", "Reply-To differs from From domain", 15, f"From {e.from_address} / Reply-To {', '.join(e.reply_to)}",
                    "Replies would go to a different organisation, a classic way to harvest responses or run BEC."))
    if e.return_path and org_domain(e.return_path.rpartition("@")[2]) != org_domain(e.from_domain):
        add(Finding("SENDER-RETURNPATH", "Return-Path domain differs from From domain", 5, f"Return-Path {e.return_path}",
                    "Common with legitimate bulk mailers too, so it adds little on its own."))
    brand = lookalike_of(e.from_domain, protected)
    if brand:
        add(Finding("SENDER-LOOKALIKE", f"Sender domain imitates {brand}", 30, f"{e.from_domain} vs {brand}",
                    "Lookalike domains are registered to impersonate a trusted organisation.", ["T1566", "T1656", "T1583.001"]))
    display = e.from_display.lower()
    if display and "@" in display:
        shown = re.findall(r"[\w.+-]+@([\w-]+\.[\w.-]+)", display)
        if shown and org_domain(shown[0]) != org_domain(e.from_domain):
            add(Finding("SENDER-DISPLAYADDR", "Display name contains a different email address", 20, e.from_display,
                        "Mail clients show the display name first; an embedded address hides the real sender."))
    for p in protected:
        if p.split(".")[0] in display and org_domain(e.from_domain) != p and not brand:
            add(Finding("SENDER-BRAND-DISPLAY", f"Display name uses brand of {p} from another domain", 15,
                        f"'{e.from_display}' <{e.from_address}>", "Brand name in the display name, sent from an unrelated domain.", ["T1656"]))
            break
    if any(name in display for name in executives) and e.from_domain in FREEMAIL:
        add(Finding("SENDER-EXEC-FREEMAIL", "Executive name sent from a free webmail account", 30,
                    f"'{e.from_display}' <{e.from_address}>", "Typical of CEO fraud / business email compromise; authentication passes because the attacker owns the freemail account.", ["T1656", "T1585.002"]))

    # -- content ----------------------------------------------------------------
    body = f"{e.subject}\n{e.text_body}\n{re.sub(r'<[^>]+>', ' ', e.html_body)}"
    urgent = _contains_any(body, URGENCY)
    if urgent:
        add(Finding("CONTENT-URGENCY", "Urgency or pressure language", min(10, 4 * len(urgent)), ", ".join(urgent),
                    "Pressure reduces the chance the recipient stops to verify."))
    money = _contains_any(body, PAYMENT)
    if money and (e.from_domain in FREEMAIL or alignment["computed_dmarc"] == "fail" or e.reply_to):
        add(Finding("CONTENT-PAYMENT", "Payment request from an unverified sender", 15, ", ".join(money),
                    "Requests to move money must be verified out of band (phone the known contact)."))
    if re.search(r"(password|passwort|credentials|log ?in|sign ?in)", body, re.I) and re.search(r"(verify|confirm|reset|update)", body, re.I):
        add(Finding("CONTENT-CREDS", "Asks the user to verify, reset or enter credentials", 10, "credential-related wording",
                    "Credential harvesting is the most common phishing goal.", ["T1566.002", "T1598.003"]))

    # -- links --------------------------------------------------------------------
    urls = [analyze(link, protected) for link in extract_links(e.text_body, e.html_body)]
    weights = {"display_mismatch": 25, "lookalike": 25, "brand_in_subdomain": 20, "ip_literal_host": 15, "userinfo_in_url": 15,
               "punycode_domain": 15, "url_shortener": 8, "suspicious_tld": 8, "no_tls": 4, "many_subdomains": 5}
    url_points: dict[str, tuple[int, list[str]]] = {}
    for u in urls:
        for flag in u.flags:
            key = flag.split(":")[0]
            pts, examples = url_points.get(key, (weights.get(key, 5), []))
            examples.append(f"{u.defanged}" + (f" [{flag.split(':', 1)[1]}]" if ":" in flag else ""))
            url_points[key] = (pts, examples)
    titles = {
        "display_mismatch": "Link text shows a different domain than the real target",
        "lookalike": "Link points to a lookalike of a protected domain",
        "brand_in_subdomain": "Brand name used inside an unrelated domain",
        "ip_literal_host": "Link uses a raw IP address", "userinfo_in_url": "URL contains user@host trick",
        "punycode_domain": "Internationalised (punycode) domain", "url_shortener": "URL shortener hides the destination",
        "suspicious_tld": "Domain on a frequently abused TLD", "no_tls": "Link uses plain HTTP",
        "many_subdomains": "Unusually deep subdomain chain",
    }
    for key, (pts, examples) in url_points.items():
        add(Finding(f"URL-{key.upper()}", titles.get(key, key), pts, "; ".join(examples[:3]),
                    "Static link analysis (the link was not opened).", ["T1566.002"]))

    # -- attachments -----------------------------------------------------------
    for a in e.attachments:
        name = a.filename.lower()
        exts = ["." + p for p in name.split(".")[1:]]
        last = exts[-1] if exts else ""
        if last in RISKY_EXTENSIONS:
            pts = 40 if len(exts) >= 2 else 30
            add(Finding("ATT-EXECUTABLE", "Executable or script attachment" + (" with double extension" if len(exts) >= 2 else ""), pts,
                        f"{a.filename} ({a.content_type}, sha256 {a.sha256[:16]}…)",
                        "Opening it runs code on the endpoint.", ["T1566.001", "T1204.002"]))
        elif last in MACRO_EXTENSIONS:
            add(Finding("ATT-MACRO", "Macro-enabled Office attachment", 25, f"{a.filename} (sha256 {a.sha256[:16]}…)",
                        "Macros are a common initial-access payload.", ["T1566.001", "T1204.002"]))
        elif last in ARCHIVE_EXTENSIONS:
            add(Finding("ATT-ARCHIVE", "Archive attachment", 8, a.filename, "Archives are used to smuggle executables past filters.", ["T1566.001"]))

    return Analysis(e, findings, urls, alignment)
