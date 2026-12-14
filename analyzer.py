"""
Phishing Email Analyzer
-----------------------
Analyzes a saved email (.eml file) for phishing indicators and writes a
SOC-style incident report in Markdown.

Checks:
  * Sender authentication results (SPF, DKIM, DMARC)
  * From / Reply-To / Return-Path mismatches
  * Mail route (Received headers) and the sending IP addresses
  * Links: extracted, defanged, and checked for display-text mismatches,
    raw IP addresses, URL shorteners, and lookalike brand domains
  * Attachments: SHA-256 hashes and risky file types
  * Social-engineering language (urgency, threats, credential requests)

All indicators are DEFANGED (hxxps://example[.]com) so the report is safe
to share. The script never opens links or runs attachments.

Usage:
  python analyzer.py samples/sample_phish.eml
  python analyzer.py suspicious.eml --out report.md
"""

import argparse
import email
import hashlib
import re
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

BRANDS = ["paypal", "microsoft", "office365", "apple", "amazon", "netflix", "chase",
          "wellsfargo", "bankofamerica", "fedex", "ups", "usps", "dhl", "google", "docusign"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
              "rebrand.ly", "cutt.ly", "shorturl.at"}
RISKY_EXT = {".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".hta", ".iso",
             ".img", ".lnk", ".zip", ".rar", ".7z", ".html", ".htm", ".docm", ".xlsm", ".one"}
SE_PHRASES = {
    "Urgency": ["urgent", "immediately", "within 24 hours", "act now", "final notice",
                "expires today", "as soon as possible"],
    "Threat": ["suspended", "locked", "unusual activity", "unauthorized", "will be closed",
               "legal action", "restricted"],
    "Credential request": ["verify your account", "confirm your password", "login to",
                           "log in to", "update your payment", "confirm your identity",
                           "sign in to"],
    "Reward / money": ["refund", "gift card", "you have won", "invoice", "payment"],
}
URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def defang(text):
    return text.replace("http", "hxxp").replace(".", "[.]")


def root_domain(host):
    parts = host.lower().split(":")[0].split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


class LinkParser(HTMLParser):
    """Collects (href, visible_text) pairs from HTML."""
    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def get_bodies(msg):
    text, html = "", ""
    for part in msg.walk():
        if part.get_content_disposition() == "attachment":
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except Exception:
            continue
        if ctype == "text/plain":
            text += content
        elif ctype == "text/html":
            html += content
    return text, html


def analyze(path):
    with open(path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)

    findings = []   # (score, message)
    r = {"findings": findings}

    # --- Headers ---
    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    _, reply_addr = parseaddr(str(msg.get("Reply-To", "")))
    _, return_addr = parseaddr(str(msg.get("Return-Path", "")))
    from_dom = from_addr.split("@")[-1].lower() if "@" in from_addr else ""
    r.update(subject=str(msg.get("Subject", "")), date=str(msg.get("Date", "")),
             from_name=from_name, from_addr=from_addr, reply_to=reply_addr,
             return_path=return_addr, to=str(msg.get("To", "")))

    if reply_addr and root_domain(reply_addr.split("@")[-1]) != root_domain(from_dom):
        findings.append((3, f"Reply-To ({defang(reply_addr)}) goes to a different domain than From"))
    if return_addr and root_domain(return_addr.split("@")[-1]) != root_domain(from_dom):
        findings.append((2, f"Return-Path ({defang(return_addr)}) differs from the From domain"))
    for brand in BRANDS:
        if brand in from_name.lower() and brand not in from_dom:
            findings.append((3, f"Display name claims '{from_name}' but sends from {defang(from_dom)}"))
            break

    # --- Authentication ---
    auth = " ".join(str(h) for h in msg.get_all("Authentication-Results", []))
    r["auth"] = {}
    for check in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{check}=(\w+)", auth, re.I)
        result = m.group(1).lower() if m else "not found"
        r["auth"][check.upper()] = result
        if result in ("fail", "softfail", "none", "permerror"):
            findings.append((3 if check == "dmarc" else 2, f"{check.upper()} result: {result}"))

    # --- Route ---
    received = [str(h) for h in msg.get_all("Received", [])]
    r["hops"] = len(received)
    r["sender_ips"] = []
    for h in reversed(received):          # oldest hop first
        for ip in IP_RE.findall(h):
            if not ip.startswith(("10.", "192.168.", "127.")) and ip not in r["sender_ips"]:
                r["sender_ips"].append(ip)

    # --- Body & links ---
    text, html = get_bodies(msg)
    lp = LinkParser()
    lp.feed(html)
    urls = set(URL_RE.findall(text)) | {h for h, _ in lp.links if h.startswith("http")}
    r["urls"] = sorted(urls)

    for href, shown in lp.links:
        shown_url = URL_RE.search(shown)
        if shown_url and urlparse(shown_url.group()).hostname != urlparse(href).hostname:
            findings.append((3, f"Link text shows {defang(shown_url.group())} but really goes to {defang(href)}"))
    for u in urls:
        host = (urlparse(u).hostname or "").lower()
        if IP_RE.fullmatch(host):
            findings.append((3, f"Link points to a raw IP address: {defang(u)}"))
        if host in SHORTENERS:
            findings.append((2, f"URL shortener hides the real destination: {defang(u)}"))
        for brand in BRANDS:
            if brand in host and root_domain(host) not in (f"{brand}.com", f"{brand}.net"):
                findings.append((3, f"Lookalike domain using '{brand}': {defang(host)}"))
                break

    # --- Attachments ---
    r["attachments"] = []
    for part in msg.iter_attachments():
        name = part.get_filename() or "(no name)"
        data = part.get_payload(decode=True) or b""
        sha = hashlib.sha256(data).hexdigest()
        r["attachments"].append((name, len(data), sha))
        ext = "." + name.lower().rsplit(".", 1)[-1] if "." in name else ""
        if ext in RISKY_EXT:
            findings.append((3, f"Risky attachment type: {name}"))
        if name.count(".") >= 2:
            findings.append((2, f"Double file extension (disguise trick): {name}"))

    # --- Social engineering language ---
    body_lower = (text + " " + re.sub(r"<[^>]+>", " ", html)).lower() + " " + r["subject"].lower()
    for category, phrases in SE_PHRASES.items():
        hits = [p for p in phrases if p in body_lower]
        if hits:
            findings.append((1, f"{category} language: " + ", ".join(f'"{h}"' for h in hits)))

    score = sum(s for s, _ in findings)
    r["score"] = score
    r["verdict"] = ("MALICIOUS - likely phishing" if score >= 8 else
                    "SUSPICIOUS - needs review" if score >= 4 else "Likely benign")
    return r


def report(r, path):
    L = [f"# Phishing Analysis Report", "",
         f"**Verdict:** {r['verdict']}  (risk score {r['score']})", "",
         "## Email details", "",
         "| Field | Value |", "|---|---|",
         f"| Subject | {r['subject']} |",
         f"| Date | {r['date']} |",
         f"| From | {r['from_name']} <{defang(r['from_addr'])}> |",
         f"| Reply-To | {defang(r['reply_to']) or '-'} |",
         f"| Return-Path | {defang(r['return_path']) or '-'} |",
         f"| To | {r['to']} |", "",
         "## Sender authentication", "",
         "| Check | Result |", "|---|---|"]
    L += [f"| {k} | {v} |" for k, v in r["auth"].items()]
    L += ["", f"## Mail route", "", f"Received hops: {r['hops']}  ",
          "Public sending IPs (oldest first): " +
          (", ".join(defang(i) for i in r["sender_ips"]) or "none found"), "",
          "## Findings", ""]
    L += [f"- {'🔴' if s >= 3 else '🟠' if s == 2 else '🟡'} {m}"
          for s, m in sorted(r["findings"], key=lambda x: -x[0])] or ["- None"]
    L += ["", "## Indicators of compromise (defanged)", "", "**URLs**", ""]
    L += [f"- `{defang(u)}`" for u in r["urls"]] or ["- None"]
    L += ["", "**Attachments**", ""]
    L += [f"- `{n}` ({size} bytes) SHA-256 `{sha}`" for n, size, sha in r["attachments"]] or ["- None"]
    L += ["", "## Recommended actions", "",
          "- [ ] Look up URLs and hashes on VirusTotal / URLScan.io (never click them directly)",
          "- [ ] Block the sender domain and listed URLs at the email gateway",
          "- [ ] Search mailboxes for other copies and remove them",
          "- [ ] If anyone clicked or entered credentials: reset their password, revoke sessions, check MFA",
          "- [ ] Report the email to the impersonated brand / reportphishing@apwg.org", ""]
    open(path, "w", encoding="utf-8").write("\n".join(L))


def main():
    p = argparse.ArgumentParser(description="Analyze a .eml file for phishing indicators.")
    p.add_argument("eml")
    p.add_argument("--out", help="report file (default: <email name>_report.md)")
    a = p.parse_args()
    r = analyze(a.eml)
    out = a.out or a.eml.rsplit(".", 1)[0] + "_report.md"
    report(r, out)
    print(f"Verdict: {r['verdict']} (score {r['score']})")
    for s, m in sorted(r["findings"], key=lambda x: -x[0]):
        print(f"  [{'HIGH' if s >= 3 else 'MED ' if s == 2 else 'LOW '}] {m}")
    print(f"\nReport saved to {out}")


if __name__ == "__main__":
    main()
