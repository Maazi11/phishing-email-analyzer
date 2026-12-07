"""JSON, Markdown and HTML investigation reports."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from . import __version__
from .checks import Analysis

MITRE_NAMES = {
    "T1566": "Phishing", "T1566.001": "Spearphishing Attachment", "T1566.002": "Spearphishing Link",
    "T1598.003": "Phishing for Information: Spearphishing Link", "T1656": "Impersonation",
    "T1204.002": "User Execution: Malicious File", "T1583.001": "Acquire Infrastructure: Domains",
    "T1585.002": "Establish Accounts: Email Accounts",
}


def _mitre(analysis: Analysis) -> list[tuple[str, str]]:
    ids = sorted({t for f in analysis.findings for t in f.mitre})
    return [(t, MITRE_NAMES.get(t, "")) for t in ids]


def write_json(path: Path, analyses: list[Analysis]) -> None:
    path.write_text(json.dumps({"tool_version": __version__, "results": [a.to_dict() for a in analyses]}, indent=2), encoding="utf-8")


def markdown(analysis: Analysis) -> str:
    d = analysis.to_dict()
    al = d["dmarc_alignment"]
    lines = [
        f"# Phishing analysis: {d['subject']}", "",
        f"**Verdict: {d['verdict'].upper()}** (score {d['score']}/100)", "",
        "| Field | Value |", "|---|---|",
        f"| From | `{d['from']}` |", f"| Reply-To | `{', '.join(d['reply_to']) or '-'}` |",
        f"| Return-Path | `{d['return_path'] or '-'}` |", f"| Date | {d['date'] or '-'} |", "",
        "## Authentication", "",
        f"- SPF: **{al['spf_result']}** for `{al['spf_domain']}` (aligned with From: {al['spf_aligned']})",
        f"- DKIM: **{al['dkim_result']}** for `{al['dkim_domain']}` (aligned: {al['dkim_aligned']})",
        f"- DMARC computed: **{al['computed_dmarc']}** (receiver reported: {al['reported_dmarc']})", "",
        "## Findings", "", "| Points | Finding | Evidence | Why it matters | ATT&CK |", "|---|---|---|---|---|",
    ]
    for f in sorted(analysis.findings, key=lambda f: -f.points):
        lines.append(f"| +{f.points} | {f.title} | {f.evidence.replace('|', '/')} | {f.why} | {', '.join(f.mitre)} |")
    if not analysis.findings:
        lines.append("| 0 | No suspicious indicators | - | - | - |")
    lines += ["", "## Received path (newest first)", ""]
    for h in d["received_hops"]:
        lines.append(f"{h['index']}. from `{h['from_host']}` [{h['from_ip'] or '?'}] by `{h['by_host']}` at {h['timestamp'] or '?'}")
    lines += ["", "## Indicators (defanged)", ""]
    for key, values in d["iocs"].items():
        if values:
            lines.append(f"- **{key}**: " + ", ".join(f"`{v.replace('.', '[.]') if key in ('domains', 'sender_addresses') else v}`" for v in values))
    if _mitre(analysis):
        lines += ["", "## MITRE ATT&CK", ""] + [f"- {t} {n}" for t, n in _mitre(analysis)]
    lines += ["", "## Recommended actions", ""]
    if d["verdict"] == "malicious":
        lines += ["- Quarantine the message and search for the same sender, subject, URLs and attachment hashes across all mailboxes.",
                  "- Block the sender domain and URL domains at the mail gateway and web proxy.",
                  "- Ask recipients whether they clicked or replied; if so, reset credentials / isolate the endpoint."]
    elif d["verdict"] == "suspicious":
        lines += ["- Hold the message and verify with the apparent sender through a known channel.",
                  "- Do not act on payment or credential requests until verified."]
    else:
        lines += ["- No action needed; release to the user if quarantined."]
    lines += ["", f"_Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC by phishing-email-analyzer v{__version__}. Links were analysed statically and never opened._"]
    return "\n".join(lines) + "\n"


def write_html(path: Path, analyses: list[Analysis]) -> None:
    env = Environment(loader=PackageLoader("phishscan", "templates"), autoescape=select_autoescape(["html", "j2"]))
    html = env.get_template("report.html.j2").render(
        results=[(a.to_dict(), _mitre(a)) for a in analyses],
        version=__version__,
        generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    )
    path.write_text(html, encoding="utf-8")
