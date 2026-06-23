import re

FREEMAIL_DOMAINS = ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'aol.com', 'protonmail.com']

TRUSTED_BRANDS = {
    'paypal': 'paypal.com',
    'amazon': 'amazon.com',
    'google': 'google.com',
    'microsoft': 'microsoft.com',
    'apple': 'apple.com',
    'netflix': 'netflix.com',
}

def analyze_sender(sender, subject, body):
    findings = []
    flags = []

    email_match = re.search(r'[\w\.-]+@([\w\.-]+)', sender)
    domain = email_match.group(1).lower() if email_match else ''

    if domain in FREEMAIL_DOMAINS:
        findings.append(f"Sender uses free email domain: {domain}")
        flags.append('freemail')

    full_text = (subject + ' ' + body).lower()
    for brand, legit_domain in TRUSTED_BRANDS.items():
        if brand in full_text and domain and legit_domain not in domain:
            findings.append(f"Email claims to be from '{brand}' but sender domain is '{domain}'")
            flags.append('brand_domain_mismatch')

    if domain:
        if re.search(r'(paypa1|g00gle|amaz0n|micros0ft)', domain):
            findings.append(f"Typosquatted domain detected: {domain}")
            flags.append('typosquat')

        if domain.count('.') > 2:
            findings.append(f"Suspicious sender domain with multiple dots: {domain}")
            flags.append('suspicious_domain')

    if not email_match:
        findings.append("Could not extract a valid email address from sender field")
        flags.append('no_valid_email')

    return {
        'sender': sender,
        'domain': domain,
        'findings': findings,
        'flags': flags
    }