"""Domain helpers: organisational domain and lookalike detection."""
from __future__ import annotations

# Small built-in list of multi-label public suffixes. A production tool should
# use the full Public Suffix List (publicsuffix.org); see README limitations.
_MULTI_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "com.au", "co.jp", "com.br", "com.pk", "co.in", "com.tr"}

_HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "$": "s", "@": "a"})
FREEMAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "gmx.de",
            "gmx.net", "web.de", "proton.me", "protonmail.com", "icloud.com", "aol.com", "mail.com"}


def org_domain(host: str) -> str:
    """Return the registrable ("organisational") domain, e.g. a.b.example.co.uk -> example.co.uk."""
    labels = host.lower().strip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _normalize(label: str) -> str:
    return label.translate(_HOMOGLYPHS).replace("rn", "m").replace("vv", "w").replace("-", "")


def levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalike_of(host: str, protected: list[str]) -> str | None:
    """Return the protected domain that ``host`` imitates, if any.

    Catches homoglyph swaps (c0ntoso), small typos (contosso), and the brand
    hidden inside another registrable domain (contoso-login.com,
    contoso.com.account-verify.xyz). Exact matches and real subdomains of a
    protected domain are not lookalikes.
    """
    host = host.lower()
    org = org_domain(host)
    for real in protected:
        real = real.lower()
        if org == real:
            return None
    org_label = org.split(".")[0]
    for real in protected:
        real_label = real.split(".")[0]
        if _normalize(org_label) == _normalize(real_label):
            return real
        if len(real_label) >= 5 and levenshtein(org_label, real_label) <= 2:
            return real
        if len(real_label) >= 5 and real_label in org_label:  # contoso-login.com
            return real
        if host.startswith(real + ".") or f".{real}." in host:  # contoso.com.evil.xyz
            return real
    return None


def aligned(domain_a: str | None, domain_b: str | None) -> bool:
    """DMARC relaxed alignment: same organisational domain."""
    if not domain_a or not domain_b:
        return False
    return org_domain(domain_a) == org_domain(domain_b)
