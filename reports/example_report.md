# Phishing Analysis Report

**Verdict:** MALICIOUS - likely phishing  (risk score 34)

## Email details

| Field | Value |
|---|---|
| Subject | URGENT: Your account has been suspended |
| Date | Mon, 14 Dec 2026 06:12:44 +0000 |
| From | PayPal Security <service@paypa1-support[.]com> |
| Reply-To | account-review@mailbox-help[.]ru |
| Return-Path | bounce@secure-update-center[.]xyz |
| To | njuke@example.com |

## Sender authentication

| Check | Result |
|---|---|
| SPF | softfail |
| DKIM | none |
| DMARC | fail |

## Mail route

Received hops: 2  
Public sending IPs (oldest first): 203[.]0[.]113[.]66

## Findings

- 🔴 Reply-To (account-review@mailbox-help[.]ru) goes to a different domain than From
- 🔴 Display name claims 'PayPal Security' but sends from paypa1-support[.]com
- 🔴 DMARC result: fail
- 🔴 Link text shows hxxps://www[.]paypal[.]com/signin but really goes to hxxp://198[.]51[.]100[.]23/paypal/login[.]php
- 🔴 Link points to a raw IP address: hxxp://198[.]51[.]100[.]23/paypal/login[.]php
- 🔴 Lookalike domain using 'paypal': paypal-secure[.]account-verify[.]top
- 🔴 Risky attachment type: Invoice_2026.pdf.exe
- 🟠 Return-Path (bounce@secure-update-center[.]xyz) differs from the From domain
- 🟠 SPF result: softfail
- 🟠 DKIM result: none
- 🟠 URL shortener hides the real destination: hxxp://bit[.]ly/3xPpL-verify
- 🟠 Double file extension (disguise trick): Invoice_2026.pdf.exe
- 🟡 Urgency language: "urgent", "within 24 hours"
- 🟡 Threat language: "suspended", "unusual activity", "will be closed"
- 🟡 Credential request language: "verify your account", "confirm your identity"

## Indicators of compromise (defanged)

**URLs**

- `hxxp://198[.]51[.]100[.]23/paypal/login[.]php`
- `hxxp://bit[.]ly/3xPpL-verify`
- `hxxps://paypal-secure[.]account-verify[.]top/confirm`

**Attachments**

- `Invoice_2026.pdf.exe` (41 bytes) SHA-256 `d1fa1a54e584108acbbef35a1765716f7c266d98ebe1ce75805d133aa1e66880`

## Recommended actions

- [ ] Look up URLs and hashes on VirusTotal / URLScan.io (never click them directly)
- [ ] Block the sender domain and listed URLs at the email gateway
- [ ] Search mailboxes for other copies and remove them
- [ ] If anyone clicked or entered credentials: reset their password, revoke sessions, check MFA
- [ ] Report the email to the impersonated brand / reportphishing@apwg.org
