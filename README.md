# Phishing Email Analyzer

A Python tool that analyzes a saved email (`.eml`) for phishing indicators the way a SOC analyst would. It writes a shareable incident report with every indicator **defanged**, so nothing in it can be clicked by accident.

It never opens links or runs attachments. It only reads the email file.

## What it checks

| Area | What it looks for |
|---|---|
| **Sender authentication** | SPF, DKIM, and DMARC results from the `Authentication-Results` header |
| **Header spoofing** | Display name pretending to be a brand; Reply-To or Return-Path on a different domain than From |
| **Mail route** | `Received` hops and the public IPs that sent the message |
| **Links** | Link text that shows one URL but goes to another, raw-IP links, URL shorteners, lookalike brand domains |
| **Attachments** | SHA-256 hash (for VirusTotal lookups), risky file types, double extensions like `invoice.pdf.exe` |
| **Social engineering** | Urgency, threats, credential requests, money bait |

Each finding adds to a risk score → **MALICIOUS**, **SUSPICIOUS**, or **Likely benign**.

## Quick start

```bash
python make_samples.py                       # creates a fake phishing email and a real-looking safe one
python analyzer.py samples/sample_phish.eml  # → MALICIOUS, report saved to samples/sample_phish_report.md
python analyzer.py samples/sample_legit.eml  # → Likely benign
```

## Analyzing real phishing emails

1. Find a phishing email in your **Spam/Junk** folder. **Don't click anything in it.**
2. Save it as a `.eml` file:
   - **Gmail:** open the email → **⋮** (top right) → **Download message**
   - **Outlook.com:** open the email → **⋯** → **Save as** / **Download**
   - **Outlook desktop:** **File → Save As** → type **.eml** (or drag the email into a folder)
3. Run the analyzer:
   ```bash
   python analyzer.py "your_email.eml"
   ```
4. Take the hashes and URLs from the report and look them up **without visiting them**:
   - [VirusTotal](https://www.virustotal.com): paste the URL or the SHA-256 hash
   - [URLScan.io](https://urlscan.io): safely screenshots the page for you
   - [MXToolbox Header Analyzer](https://mxtoolbox.com/EmailHeaders.aspx): paste the raw headers
5. Add what you found to the **Recommended actions** section of the report.

> **Privacy:** the reports contain your own email address in the `To` field. Replace it with `[redacted]` before you upload a report. Real `.eml` files are kept out of Git by `.gitignore`. Only the fake samples are uploaded.

## Example findings

```
Verdict: MALICIOUS - likely phishing (score 34)
  [HIGH] Display name claims 'PayPal Security' but sends from paypa1-support[.]com
  [HIGH] DMARC result: fail
  [HIGH] Link text shows hxxps://www[.]paypal[.]com/signin but really goes to hxxp://198[.]51[.]100[.]23/paypal/login[.]php
  [HIGH] Risky attachment type: Invoice_2026.pdf.exe
  [MED ] URL shortener hides the real destination: hxxp://bit[.]ly/3xPpL-verify
  [LOW ] Urgency language: "urgent", "within 24 hours"
```

## Case studies

| # | Impersonated brand | Verdict | Key indicators | Report |
|---|---|---|---|---|
| 1 | _fill in_ | | | `reports/case1.md` |
| 2 | | | | |
| 3 | | | | |

## How it maps to real SOC work

- **MITRE ATT&CK T1566**: Phishing (T1566.001 attachment, T1566.002 link)
- **SPF / DKIM / DMARC**: the email authentication checks every SOC uses in phishing triage
- **Defanging IOCs**: the standard way analysts share malicious URLs and IPs safely

## Skills demonstrated

Python, email header analysis, email authentication (SPF/DKIM/DMARC), IOC extraction, threat intel lookups, incident reporting.
