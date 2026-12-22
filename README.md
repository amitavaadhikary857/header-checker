# Phishing Email Header Analyser

Reads a saved email (.eml) and checks its headers for common phishing signs:
failed SPF/DKIM/DMARC, Reply-To or Return-Path to a different domain, a display
name pretending to be a known brand, pressure words in the subject and risky
attachment types. Gives a score and a LOW / MEDIUM / HIGH risk level.

The tool never opens links or attachments.

## Run
```
python header_check.py samples\hmrc_refund.eml
```
Python 3 only - no extra libraries.

## Sample emails
The `samples` folder holds made-up test emails modelled on common scam types
(tax refund, parcel delivery, supplier invoice fraud) and one normal newsletter.
They use example domains, not real organisations' domains.

Report real phishing emails to report@phishing.gov.uk (NCSC).
