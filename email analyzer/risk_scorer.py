WEIGHTS = {
    'keywords':               5,
    'brand_spoof':           15,
    'sensitive_request':     15,
    'urgency':                5,
    'ip_url':                15,
    'excessive_subdomains':   5,
    'suspicious_url_keyword': 5,
    'url_encoding':           5,
    'unusual_tld':            5,
    'freemail':               5,
    'brand_domain_mismatch': 20,
    'typosquat':             20,
    'suspicious_domain':      5,
    'no_valid_email':         5,
}

def calculate_risk(content_flags, url_flags, sender_flags):
    all_flags = list(set(content_flags + url_flags + sender_flags))
    score = 0

    for flag in all_flags:
        score += WEIGHTS.get(flag, 0)

    score = min(score, 100)

    if score >= 70:
        level = 'HIGH'
    elif score >= 40:
        level = 'MEDIUM'
    else:
        level = 'LOW'

    return {
        'score': score,
        'level': level,
        'flags_triggered': all_flags
    }