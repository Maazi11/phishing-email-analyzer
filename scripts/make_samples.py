#!/usr/bin/env python3
"""Build the synthetic sample emails in samples/.

All organisations are fictitious (Contoso, Fabrikam, Northwind Traders are
Microsoft's documentation names). Attacker IPs use RFC 5737 ranges. Attachment
payloads are harmless placeholder text: the file *names* are what the analyzer
judges. The lookalike domains below were invented for this dataset and may or
may not exist on the internet; the analyzer never resolves or visits them.
"""
from __future__ import annotations

from email.message import EmailMessage
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "samples"
PLACEHOLDER = b"Harmless placeholder for a training dataset. This file contains no executable code.\n"


def received(frm, ip, by, date):
    return f"from {frm} ({frm} [{ip}]) by {by} with ESMTPS; {date}"


def base(subject, from_, to, date, auth, hops, msgid, reply_to=None, return_path=None, dkim_d=None):
    m = EmailMessage()
    for h in hops:
        m["Received"] = h
    m["Authentication-Results"] = auth
    if dkim_d:
        m["DKIM-Signature"] = f"v=1; a=rsa-sha256; c=relaxed/relaxed; d={dkim_d}; s=sel1; h=from:to:subject:date; bh=placeholder=; b=placeholder="
    if return_path:
        m["Return-Path"] = f"<{return_path}>"
    m["From"] = from_
    m["To"] = to
    if reply_to:
        m["Reply-To"] = reply_to
    m["Subject"] = subject
    m["Date"] = date
    m["Message-ID"] = msgid
    return m


def legit_newsletter():
    d = "Tue, 01 Dec 2026 08:02:11 +0000"
    m = base("Contoso Security Bulletin – December 2026", "Contoso Security Team <security-news@contoso.com>",
             "m.schmidt@northwindtraders.com", d,
             "mx.northwindtraders.com; spf=pass smtp.mailfrom=bounces.contoso.com; dkim=pass header.d=contoso.com; dmarc=pass header.from=contoso.com",
             [received("mail-out3.contoso.com", "10.20.30.40", "mx.northwindtraders.com", d)],
             "<bulletin-2026-12@contoso.com>", return_path="bounce-7731@bounces.contoso.com", dkim_d="contoso.com")
    m.set_content("Hello,\n\nThis month's patch summary is available at https://www.contoso.com/security/bulletins/2026-12\n\nContoso Security Team")
    m.add_alternative("<p>Hello,</p><p>This month's patch summary is on our "
                      "<a href=\"https://www.contoso.com/security/bulletins/2026-12\">security bulletin page</a>.</p><p>Contoso Security Team</p>", subtype="html")
    return m


def credential_phish():
    d = "Tue, 01 Dec 2026 09:41:52 +0000"
    m = base("Urgent: your Contoso password expires today", "Contoso IT Support <it-support@c0ntoso.com>",
             "a.weber@contoso.com", d,
             "mx.contoso.com; spf=fail smtp.mailfrom=bulk-mailer.xyz; dkim=none; dmarc=fail header.from=c0ntoso.com",
             [received("mx.contoso.com", "10.0.0.25", "mailstore.contoso.com", d),
              received("smtp.bulk-mailer.xyz", "203.0.113.66", "mx.contoso.com", "Tue, 01 Dec 2026 09:41:50 +0000")],
             "<20261201094150.77f1@bulk-mailer.xyz>", reply_to="helpdesk-reset@mail-collector.example",
             return_path="bounce@bulk-mailer.xyz")
    m.set_content("Your password expires today. Verify your account immediately to avoid suspension: "
                  "http://contoso.com.account-verify.xyz/login?user=a.weber\nIT Support")
    m.add_alternative(
        "<p>Dear user,</p><p>Your Contoso password <b>expires today</b>. Action required: verify your account within 24 hours "
        "or your mailbox will be suspended.</p>"
        "<p><a href=\"http://contoso.com.account-verify.xyz/login?user=a.weber\">https://portal.contoso.com/reset</a></p>"
        "<p>Alternatively use <a href=\"https://bit.ly/3xPwReset\">this short link</a>.</p><p>Contoso IT Support</p>", subtype="html")
    return m


def malware_invoice():
    d = "Tue, 01 Dec 2026 11:15:03 +0000"
    m = base("Invoice 7781 overdue – payment required", "Fabrikam Billing <billing@fabrikam-invoices.top>",
             "accounts@northwindtraders.com", d,
             "mx.northwindtraders.com; spf=softfail smtp.mailfrom=fabrikam-invoices.top; dkim=none; dmarc=fail header.from=fabrikam-invoices.top",
             [received("vps-1187.example-hosting.net", "198.51.100.140", "mx.northwindtraders.com", d)],
             "<inv7781.c91@fabrikam-invoices.top>", return_path="billing@fabrikam-invoices.top")
    m.set_content("Hello,\n\nPlease find the overdue invoice attached. Final notice: payment must be made immediately.\n\nFabrikam Accounts")
    m.add_attachment(PLACEHOLDER, maintype="application", subtype="octet-stream", filename="Invoice_7781.pdf.exe")
    m.add_attachment(PLACEHOLDER, maintype="application", subtype="vnd.ms-word.document.macroEnabled.12", filename="Payment_details.docm")
    return m


def bec_ceo_fraud():
    d = "Tue, 01 Dec 2026 16:58:40 +0000"
    m = base("Confidential – quick favour", "Olivia Weber <olivia.weber.office@gmail.com>",
             "finance@northwindtraders.com", d,
             "mx.northwindtraders.com; spf=pass smtp.mailfrom=gmail.com; dkim=pass header.d=gmail.com; dmarc=pass header.from=gmail.com",
             [received("mail-sor-f41.google.com", "192.0.2.41", "mx.northwindtraders.com", d)],
             "<CAF7x9Lq@mail.gmail.com>", reply_to="olivia.weber.ceo@proton.me", return_path="olivia.weber.office@gmail.com",
             dkim_d="gmail.com")
    m.set_content("Hi,\n\nAre you at your desk? I need you to process an urgent wire transfer to a new supplier today. "
                  "This is confidential, please don't discuss it with anyone until the deal is announced. "
                  "I'm in meetings, so reply by email only and I will send the bank details.\n\nOlivia\nSent from my phone")
    return m


def legit_forwarded():
    d = "Wed, 02 Dec 2026 07:30:00 +0000"
    m = base("Team lunch Friday", "Daniel Brandt <d.brandt@northwindtraders.com>", "team@northwindtraders.com", d,
             "mx.northwindtraders.com; spf=softfail smtp.mailfrom=lists.northwindtraders-events.org; dkim=pass header.d=northwindtraders.com; dmarc=pass header.from=northwindtraders.com",
             [received("lists.northwindtraders-events.org", "10.8.0.12", "mx.northwindtraders.com", d)],
             "<lunch-0212@northwindtraders.com>", return_path="bounces@lists.northwindtraders-events.org", dkim_d="northwindtraders.com")
    m.set_content("Hi all,\n\nLunch on Friday at 12:30 in the canteen. Menu: https://intranet.northwindtraders.com/canteen\n\nDaniel")
    return m


SAMPLES = {
    "01-legit-newsletter.eml": legit_newsletter,
    "02-credential-phish.eml": credential_phish,
    "03-malware-invoice.eml": malware_invoice,
    "04-bec-ceo-fraud.eml": bec_ceo_fraud,
    "05-legit-mailing-list.eml": legit_forwarded,
}


def main() -> None:
    OUT.mkdir(exist_ok=True)
    for name, build in SAMPLES.items():
        (OUT / name).write_bytes(bytes(build()))
    print(f"wrote {len(SAMPLES)} samples to {OUT}")


if __name__ == "__main__":
    main()
