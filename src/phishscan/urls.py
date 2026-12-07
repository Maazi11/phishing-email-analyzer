"""URL extraction and static analysis. URLs are never requested or resolved."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlsplit

from .domains import lookalike_of, org_domain

URL_RE = re.compile(r"\b(?:https?|hxxps?)://[^\s<>\"')\]]+", re.I)

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at"}
# TLDs heavily abused in phishing per public abuse statistics; tune for your environment.
SUSPICIOUS_TLDS = {"xyz", "top", "zip", "mov", "click", "country", "gq", "tk", "ml", "cf", "work", "support", "rest", "cam"}


@dataclass
class Link:
    url: str
    anchor_text: str | None = None
    source: str = "text"  # text | html


@dataclass
class UrlAnalysis:
    url: str
    defanged: str
    host: str
    org_domain: str
    anchor_text: str | None
    flags: list[str] = field(default_factory=list)


def defang(url: str) -> str:
    return url.replace("http", "hxxp", 1).replace(".", "[.]").replace("://", "[://]")


class _AnchorCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            if self._href.lower().startswith(("http://", "https://")):
                self.links.append(Link(self._href.strip(), " ".join("".join(self._text).split()) or None, "html"))
            self._href = None


def extract_links(text: str, html: str) -> list[Link]:
    links: list[Link] = []
    if html:
        collector = _AnchorCollector()
        collector.feed(html)
        links.extend(collector.links)
    seen = {link.url for link in links}
    for match in URL_RE.findall(text or ""):
        url = match.rstrip(".,;")
        if url not in seen:
            links.append(Link(url, None, "text"))
            seen.add(url)
    return links


def analyze(link: Link, protected: list[str]) -> UrlAnalysis:
    parts = urlsplit(link.url)
    host = (parts.hostname or "").lower()
    result = UrlAnalysis(link.url, defang(link.url), host, org_domain(host), link.anchor_text)
    flags = result.flags

    try:
        ipaddress.ip_address(host)
        flags.append("ip_literal_host")
    except ValueError:
        pass
    if parts.scheme == "http":
        flags.append("no_tls")
    if "@" in parts.netloc:
        flags.append("userinfo_in_url")
    if host.startswith("xn--") or ".xn--" in host:
        flags.append("punycode_domain")
    if host in SHORTENERS:
        flags.append("url_shortener")
    if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
        flags.append("suspicious_tld")
    if host.count(".") >= 4:
        flags.append("many_subdomains")

    brand = lookalike_of(host, protected)
    if brand:
        flags.append(f"lookalike:{brand}")
    for p in protected:
        label = p.split(".")[0]
        if label in host and result.org_domain != p and not brand:
            flags.append(f"brand_in_subdomain:{p}")
            break

    if link.anchor_text:
        shown = URL_RE.search(link.anchor_text) or re.search(r"\b([a-z0-9-]+\.)+[a-z]{2,}\b", link.anchor_text.lower())
        if shown:
            shown_host = urlsplit(shown.group(0) if "://" in shown.group(0) else "http://" + shown.group(0)).hostname or ""
            if shown_host and org_domain(shown_host) != result.org_domain:
                flags.append(f"display_mismatch:{shown_host}")
    return result
