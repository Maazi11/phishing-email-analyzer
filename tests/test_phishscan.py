import json
from pathlib import Path

import pytest

from phishscan import checks, cli, parser
from phishscan.domains import aligned, levenshtein, lookalike_of, org_domain
from phishscan.urls import Link, analyze, defang, extract_links

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"
CONFIG = cli.load_config(str(ROOT / "config" / "settings.yaml"))
PROTECTED = CONFIG["protected_domains"]


def run(name):
    return checks.run(parser.parse_file(SAMPLES / name), CONFIG)


def ids(analysis):
    return {f.id for f in analysis.findings}


# ---------------------------------------------------------------- domains
@pytest.mark.parametrize("host,expected", [
    ("www.contoso.com", "contoso.com"), ("a.b.example.co.uk", "example.co.uk"), ("contoso.com", "contoso.com"),
])
def test_org_domain(host, expected):
    assert org_domain(host) == expected


@pytest.mark.parametrize("host,brand", [
    ("c0ntoso.com", "contoso.com"),                       # homoglyph
    ("contosso.com", "contoso.com"),                      # typo
    ("contoso-login.com", "contoso.com"),                 # brand + word
    ("contoso.com.account-verify.xyz", "contoso.com"),    # brand as subdomain prefix
    ("fabrikam-invoices.top", "fabrikam.com"),
])
def test_lookalikes_detected(host, brand):
    assert lookalike_of(host, PROTECTED) == brand


@pytest.mark.parametrize("host", ["contoso.com", "www.contoso.com", "mail.fabrikam.com", "example.org", "microsoft.com"])
def test_legitimate_hosts_are_not_lookalikes(host):
    assert lookalike_of(host, PROTECTED) is None


def test_alignment_and_levenshtein():
    assert aligned("bounces.contoso.com", "contoso.com")
    assert not aligned("bulk-mailer.xyz", "contoso.com")
    assert levenshtein("contoso", "contosso") == 1


# ---------------------------------------------------------------- parser
def test_parse_headers_and_auth():
    e = parser.parse_file(SAMPLES / "02-credential-phish.eml")
    assert e.from_address == "it-support@c0ntoso.com"
    assert e.from_display == "Contoso IT Support"
    assert e.reply_to == ["helpdesk-reset@mail-collector.example"]
    assert (e.auth.spf, e.auth.spf_domain, e.auth.dkim, e.auth.dmarc) == ("fail", "bulk-mailer.xyz", "none", "fail")
    assert [h.from_ip for h in e.hops] == ["10.0.0.25", "203.0.113.66"]


def test_attachments_hashed_not_executed():
    e = parser.parse_file(SAMPLES / "03-malware-invoice.eml")
    names = [a.filename for a in e.attachments]
    assert names == ["Invoice_7781.pdf.exe", "Payment_details.docm"]
    assert all(len(a.sha256) == 64 for a in e.attachments)


def test_parse_handles_minimal_message():
    e = parser.parse_bytes(b"From: a@b.com\r\nSubject: hi\r\n\r\nbody\r\n")
    assert e.from_domain == "b.com" and e.hops == [] and e.auth.spf is None


# ---------------------------------------------------------------- urls
def test_link_text_mismatch_and_defang():
    links = extract_links("", '<a href="http://evil.example/x">https://portal.contoso.com</a>')
    a = analyze(links[0], PROTECTED)
    assert any(f.startswith("display_mismatch:portal.contoso.com") for f in a.flags)
    assert "no_tls" in a.flags
    assert defang("http://evil.example/x") == "hxxp[://]evil[.]example/x"


@pytest.mark.parametrize("url,flag", [
    ("http://198.51.100.7/login", "ip_literal_host"),
    ("https://contoso.com@198.51.100.7/", "userinfo_in_url"),
    ("https://xn--cntoso-l2a.com/", "punycode_domain"),
    ("https://bit.ly/abc", "url_shortener"),
    ("https://a.b.c.d.example.com/", "many_subdomains"),
])
def test_url_flags(url, flag):
    assert flag in analyze(Link(url), PROTECTED).flags


def test_plain_text_urls_extracted_once():
    links = extract_links("see https://www.contoso.com/a, and https://www.contoso.com/a.", "")
    assert [link.url for link in links] == ["https://www.contoso.com/a"]


# ---------------------------------------------------------------- scenarios
def test_legit_newsletter_is_low_risk():
    a = run("01-legit-newsletter.eml")
    assert a.verdict == "low risk" and a.score == 0
    assert a.dmarc_alignment["computed_dmarc"] == "pass"


def test_credential_phish():
    a = run("02-credential-phish.eml")
    assert a.verdict == "malicious"
    assert {"AUTH-DMARC", "SENDER-LOOKALIKE", "SENDER-REPLYTO", "URL-DISPLAY_MISMATCH", "URL-LOOKALIKE", "CONTENT-CREDS"} <= ids(a)


def test_malware_invoice():
    a = run("03-malware-invoice.eml")
    assert a.verdict == "malicious"
    assert {"ATT-EXECUTABLE", "ATT-MACRO", "SENDER-LOOKALIKE"} <= ids(a)


def test_bec_passes_authentication_but_is_still_flagged():
    a = run("04-bec-ceo-fraud.eml")
    assert a.dmarc_alignment["computed_dmarc"] == "pass"
    assert {"SENDER-EXEC-FREEMAIL", "SENDER-REPLYTO", "CONTENT-PAYMENT"} <= ids(a)
    assert a.verdict in ("suspicious", "malicious")


def test_dkim_aligned_mailing_list_is_not_flagged_by_dmarc():
    a = run("05-legit-mailing-list.eml")
    assert a.dmarc_alignment["computed_dmarc"] == "pass"
    assert "AUTH-DMARC" not in ids(a)
    assert a.verdict == "low risk"


def test_score_is_sum_of_points_capped():
    a = run("03-malware-invoice.eml")
    assert a.score == min(100, sum(f.points for f in a.findings))


# ---------------------------------------------------------------- cli
def test_cli_writes_reports(tmp_path, capsys):
    files = sorted(str(p) for p in SAMPLES.glob("*.eml"))
    assert cli.main(["analyze", *files, "--out", str(tmp_path)]) == 0
    data = json.loads((tmp_path / "results.json").read_text())
    assert [r["verdict"] for r in data["results"]] == ["low risk", "malicious", "malicious", "malicious", "low risk"]
    assert (tmp_path / "report.html").exists() and (tmp_path / "02-credential-phish.md").exists()
    html = (tmp_path / "report.html").read_text()
    assert "hxxp" in html and "http://contoso.com.account-verify" not in html.replace("hxxp", "")


def test_cli_fail_on(tmp_path):
    assert cli.main(["analyze", str(SAMPLES / "02-credential-phish.eml"), "--out", str(tmp_path), "--fail-on", "malicious"]) == 2


def test_cli_missing_file(tmp_path, capsys):
    assert cli.main(["analyze", str(tmp_path / "nope.eml"), "--out", str(tmp_path)]) == 1


def test_html_report_escapes_email_content(tmp_path):
    from phishscan import report
    e = parser.parse_bytes(b'From: "<script>alert(1)</script>" <x@evil.example>\r\nSubject: <img src=x onerror=alert(2)>\r\n\r\nhi\r\n')
    report.write_html(tmp_path / "r.html", [checks.run(e, CONFIG)])
    html = (tmp_path / "r.html").read_text()
    assert "<script>alert(1)" not in html and "<img src=x" not in html
    assert "&lt;script&gt;" in html


def test_cli_expands_wildcards_itself(tmp_path):
    assert cli.main(["analyze", str(SAMPLES / "*.eml"), "--out", str(tmp_path)]) == 0
    assert len(json.loads((tmp_path / "results.json").read_text())["results"]) == 5


def test_cli_survives_legacy_windows_console(tmp_path, monkeypatch):
    import io
    import sys
    (tmp_path / "u.eml").write_bytes("From: a@b.com\r\nSubject: =?utf-8?b?4oCTIOKGkiDwn5Ga?=\r\n\r\nhi\r\n".encode())
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(io.BytesIO(), encoding="cp437"))
    assert cli.main(["analyze", str(tmp_path / "u.eml"), "--out", str(tmp_path / "r")]) == 0
