import re

URL_PATTERN = re.compile(r'https?://[^\s<>"]+|www\.[^\s<>"]+')

SUSPICIOUS_KEYWORDS = ['login', 'verify', 'secure', 'account', 'update', 'confirm', 'banking', 'free', 'prize']

def extract_urls(text):
    return URL_PATTERN.findall(text)

def analyze_urls(text):
    urls = extract_urls(text)
    findings = []
    flags = []
    url_details = []

    for url in urls:
        issues = []
        url_lower = url.lower()

        if re.search(r'\d{1,3}(\.\d{1,3}){3}', url):
            issues.append("IP address used instead of domain")
            flags.append('ip_url')

        if url.count('.') > 4:
            issues.append("Excessive subdomains")
            flags.append('excessive_subdomains')

        for kw in SUSPICIOUS_KEYWORDS:
            if kw in url_lower:
                issues.append(f"Suspicious keyword in URL: '{kw}'")
                flags.append('suspicious_url_keyword')
                break

        if re.search(r'%[0-9a-fA-F]{2}', url):
            issues.append("URL encoding detected (possible obfuscation)")
            flags.append('url_encoding')

        domain_match = re.search(r'https?://([^/]+)', url)
        if domain_match:
            domain = domain_match.group(1)
            if not re.search(r'\.(com|org|net|edu|gov|io|co)(\.[a-z]{2})?$', domain):
                issues.append(f"Unusual TLD in domain: {domain}")
                flags.append('unusual_tld')

        url_details.append({
            'url': url,
            'issues': issues
        })

        if issues:
            findings.append(f"URL [{url}]: {'; '.join(issues)}")

    return {
        'urls': urls,
        'url_details': url_details,
        'findings': findings,
        'flags': list(set(flags))
    }