"""
header_check.py - Phishing Email Header Analyser

Reads a saved email (.eml file) and checks the headers for common signs of
phishing: failed SPF/DKIM/DMARC checks, a Reply-To or Return-Path that goes
to a different domain, a display name pretending to be a well-known brand,
pressure words in the subject and risky attachment types.

Usage:  python header_check.py <email.eml>
"""

import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr

RISKY_EXTENSIONS = (".exe", ".js", ".vbs", ".scr", ".iso", ".html", ".htm", ".zip", ".docm", ".xlsm")
PRESSURE_WORDS = ("urgent", "immediately", "suspended", "verify", "refund", "final notice", "action required")
# brands often copied by scammers, and the real domain they send from
KNOWN_BRANDS = {"hmrc": "gov.uk", "dhl": "dhl.com", "royal mail": "royalmail.com",
                "microsoft": "microsoft.com", "paypal": "paypal.com"}


def get_domain(address):
    """Return the part after @ in an email address, in lower case."""
    return parseaddr(address)[1].split("@")[-1].lower() if address else ""


def load_email(path):
    if not path.lower().endswith(".eml"):
        raise ValueError("Please give a saved email file ending in .eml")
    with open(path, "rb") as f:
        return BytesParser(policy=policy.default).parse(f)


def check_email(msg):
    """Return a list of (points, reason) findings for one email."""
    findings = []
    from_name, from_addr = parseaddr(msg.get("From", ""))
    from_domain = get_domain(from_addr)

    # 1. results of SPF / DKIM / DMARC added by the receiving mail server
    auth = msg.get("Authentication-Results", "").lower()
    for check in ("spf", "dkim", "dmarc"):
        if f"{check}=fail" in auth or f"{check}=softfail" in auth:
            findings.append((3, f"{check.upper()} check failed"))
        elif f"{check}=pass" not in auth:
            findings.append((1, f"No {check.upper()} result found"))

    # 2. replies or bounces going somewhere else
    for header in ("Reply-To", "Return-Path"):
        other = get_domain(msg.get(header, ""))
        if other and other != from_domain:
            findings.append((2, f"{header} domain ({other}) is different from sender ({from_domain})"))

    # 3. display name pretending to be a brand
    for brand, real_domain in KNOWN_BRANDS.items():
        if brand in from_name.lower() and not from_domain.endswith(real_domain):
            findings.append((3, f"Says it is from '{from_name}' but domain is {from_domain}"))

    # 4. pressure words in the subject
    subject = msg.get("Subject", "")
    used = [w for w in PRESSURE_WORDS if w in subject.lower()]
    if used:
        findings.append((1, f"Pressure words in subject: {', '.join(used)}"))

    # 5. risky attachments
    for part in msg.iter_attachments():
        name = (part.get_filename() or "").lower()
        if name.endswith(RISKY_EXTENSIONS):
            findings.append((3, f"Risky attachment: {name}"))

    return findings


def risk_level(score):
    if score >= 6:
        return "HIGH - likely phishing, do not open links or attachments"
    if score >= 3:
        return "MEDIUM - be careful, check with the sender another way"
    return "LOW - no obvious warning signs"


def main():
    if len(sys.argv) != 2:
        print("Usage: python header_check.py <email.eml>")
        sys.exit(2)
    path = sys.argv[1]
    try:
        msg = load_email(path)
    except FileNotFoundError:
        print(f"Error: file not found: {path}")
        sys.exit(1)
    except ValueError as err:
        print(f"Error: {err}")
        sys.exit(1)

    findings = check_email(msg)
    score = sum(points for points, _ in findings)
    print(f"From:    {msg.get('From', '(none)')}")
    print(f"Subject: {msg.get('Subject', '(none)')}")
    print("-" * 60)
    for points, reason in findings:
        print(f"[+{points}] {reason}")
    print("-" * 60)
    print(f"Score {score}  ->  {risk_level(score)}")
    print("Report suspicious emails to report@phishing.gov.uk (NCSC SERS)")


if __name__ == "__main__":
    main()
