"""Create two test emails in samples/: a fake phishing email and a normal one."""
from email.message import EmailMessage
import os

os.makedirs("samples", exist_ok=True)

# --- Phishing sample (all domains/IPs are fake or reserved for documentation) ---
m = EmailMessage()
m["Received"] = "from mail.secure-update-center.xyz (unknown [203.0.113.66]) by mx.example.com"
m["Received"] = "from localhost (localhost [127.0.0.1]) by mail.secure-update-center.xyz"
m["Authentication-Results"] = ("mx.example.com; spf=softfail smtp.mailfrom=secure-update-center.xyz; "
                               "dkim=none; dmarc=fail header.from=paypa1-support.com")
m["Return-Path"] = "<bounce@secure-update-center.xyz>"
m["From"] = "PayPal Security <service@paypa1-support.com>"
m["Reply-To"] = "account-review@mailbox-help.ru"
m["To"] = "njuke@example.com"
m["Subject"] = "URGENT: Your account has been suspended"
m["Date"] = "Mon, 14 Dec 2026 06:12:44 +0000"
m.set_content("We detected unusual activity. Verify your account within 24 hours "
              "or it will be closed: http://bit.ly/3xPpL-verify")
m.add_alternative("""<html><body>
<p>Dear Customer,</p>
<p>We detected <b>unusual activity</b> on your account and it has been <b>suspended</b>.</p>
<p>Please <a href="http://198.51.100.23/paypal/login.php">https://www.paypal.com/signin</a>
to verify your account within 24 hours or it will be closed.</p>
<p>You can also confirm your identity here:
<a href="https://paypal-secure.account-verify.top/confirm">Confirm now</a></p>
<p>PayPal Security Team</p></body></html>""", subtype="html")
m.add_attachment(b"MZ fake executable bytes for testing only", maintype="application",
                 subtype="octet-stream", filename="Invoice_2026.pdf.exe")
open("samples/sample_phish.eml", "wb").write(bytes(m))

# --- Legitimate sample ---
g = EmailMessage()
g["Received"] = "from mail-sor-f41.google.com (mail-sor-f41.google.com [209.85.220.41]) by mx.example.com"
g["Authentication-Results"] = "mx.example.com; spf=pass; dkim=pass header.d=github.com; dmarc=pass"
g["Return-Path"] = "<noreply@github.com>"
g["From"] = "GitHub <noreply@github.com>"
g["To"] = "njuke@example.com"
g["Subject"] = "Your repository was created"
g["Date"] = "Mon, 14 Dec 2026 07:01:10 +0000"
g.set_content("Your repository brute-force-login-detector is ready: https://github.com/njukethecreator")
open("samples/sample_legit.eml", "wb").write(bytes(g))
print("Wrote samples/sample_phish.eml and samples/sample_legit.eml")
