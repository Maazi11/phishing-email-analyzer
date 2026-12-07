"""Parse a raw RFC 5322 message (.eml) into the fields an analyst needs.

Only the Python standard library is used. Nothing in the message is executed,
rendered or fetched.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
from pathlib import Path


@dataclass
class Hop:
    """One Received: header. Hop 1 is the server closest to the recipient."""

    index: int
    from_host: str | None
    from_ip: str | None
    by_host: str | None
    timestamp: str | None
    raw: str


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    md5: str


@dataclass
class AuthResults:
    spf: str | None = None
    spf_domain: str | None = None  # smtp.mailfrom
    dkim: str | None = None
    dkim_domain: str | None = None  # header.d / header.i
    dmarc: str | None = None
    dmarc_domain: str | None = None  # header.from
    raw: str = ""


@dataclass
class ParsedEmail:
    path: str
    subject: str
    date: str | None
    message_id: str | None
    from_display: str
    from_address: str
    reply_to: list[str]
    return_path: str | None
    to: list[str]
    auth: AuthResults
    dkim_signature_domains: list[str]
    hops: list[Hop]
    text_body: str
    html_body: str
    attachments: list[Attachment] = field(default_factory=list)
    headers: list[tuple[str, str]] = field(default_factory=list)

    @property
    def from_domain(self) -> str:
        return self.from_address.rpartition("@")[2].lower()


_RECEIVED_FROM = re.compile(r"\bfrom\s+(\S+)", re.I)
_RECEIVED_BY = re.compile(r"\bby\s+(\S+)", re.I)
_IP_IN_BRACKETS = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+)\]")
_AUTH_PART = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-zA-Z]+)([^;]*)", re.I)
_PROP = re.compile(r"(smtp\.mailfrom|header\.from|header\.d|header\.i)\s*=\s*([^\s;]+)", re.I)


def _addr_domain(value: str) -> str:
    value = value.strip().strip("<>")
    return value.rpartition("@")[2].lower() if "@" in value else value.lower()


def parse_auth_results(values: list[str]) -> AuthResults:
    """Parse Authentication-Results headers (RFC 8601). The first header is the
    one added by the receiving server, which is the only one we should trust."""
    result = AuthResults()
    if not values:
        return result
    raw = values[0]
    result.raw = " ".join(raw.split())
    for method, verdict, rest in _AUTH_PART.findall(raw):
        method, verdict = method.lower(), verdict.lower()
        props = {k.lower(): v for k, v in _PROP.findall(rest)}
        if method == "spf" and result.spf is None:
            result.spf = verdict
            if "smtp.mailfrom" in props:
                result.spf_domain = _addr_domain(props["smtp.mailfrom"])
        elif method == "dkim" and result.dkim is None:
            result.dkim = verdict
            dom = props.get("header.d") or props.get("header.i")
            if dom:
                result.dkim_domain = _addr_domain(dom)
        elif method == "dmarc" and result.dmarc is None:
            result.dmarc = verdict
            if "header.from" in props:
                result.dmarc_domain = props["header.from"].lower()
    return result


def parse_received(values: list[str]) -> list[Hop]:
    hops = []
    for index, raw in enumerate(values, start=1):
        flat = " ".join(raw.split())
        head, _, ts = flat.rpartition(";")
        if not head:
            head, ts = flat, ""
        m_from = _RECEIVED_FROM.search(head)
        m_by = _RECEIVED_BY.search(head)
        m_ip = _IP_IN_BRACKETS.search(head.split(" by ")[0]) if m_from else None
        timestamp = None
        if ts.strip():
            try:
                timestamp = parsedate_to_datetime(ts.strip()).isoformat()
            except (TypeError, ValueError):
                timestamp = None
        hops.append(Hop(index, m_from.group(1) if m_from else None, m_ip.group(1) if m_ip else None,
                        m_by.group(1) if m_by else None, timestamp, flat))
    return hops


def parse_bytes(data: bytes, path: str = "<memory>") -> ParsedEmail:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(data)  # type: ignore[assignment]
    display, address = parseaddr(str(msg.get("From", "")))
    reply_to = [a for _, a in getaddresses([str(v) for v in msg.get_all("Reply-To", [])]) if a]
    to = [a for _, a in getaddresses([str(v) for v in msg.get_all("To", [])]) if a]
    rp = msg.get("Return-Path")
    return_path = parseaddr(str(rp))[1] if rp else None

    dkim_domains = []
    for sig in msg.get_all("DKIM-Signature", []):
        m = re.search(r"\bd=([^;\s]+)", str(sig))
        if m:
            dkim_domains.append(m.group(1).lower())

    text_parts, html_parts, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = part.get_content_disposition()
        ctype = part.get_content_type()
        filename = part.get_filename()
        if disposition == "attachment" or (filename and disposition != "inline"):
            payload = part.get_payload(decode=True) or b""
            attachments.append(Attachment(filename or "(unnamed)", ctype, len(payload),
                                          hashlib.sha256(payload).hexdigest(), hashlib.md5(payload).hexdigest()))
        elif ctype == "text/plain":
            text_parts.append(part.get_content())
        elif ctype == "text/html":
            html_parts.append(part.get_content())

    return ParsedEmail(
        path=path,
        subject=str(msg.get("Subject", "")),
        date=str(msg.get("Date")) if msg.get("Date") else None,
        message_id=str(msg.get("Message-ID")) if msg.get("Message-ID") else None,
        from_display=display,
        from_address=address.lower(),
        reply_to=[a.lower() for a in reply_to],
        return_path=return_path.lower() if return_path else None,
        to=to,
        auth=parse_auth_results([str(v) for v in msg.get_all("Authentication-Results", [])]),
        dkim_signature_domains=dkim_domains,
        hops=parse_received([str(v) for v in msg.get_all("Received", [])]),
        text_body="\n".join(text_parts),
        html_body="\n".join(html_parts),
        attachments=attachments,
        headers=[(k, str(v)) for k, v in msg.items()],
    )


def parse_file(path: str | Path) -> ParsedEmail:
    return parse_bytes(Path(path).read_bytes(), path=str(path))
