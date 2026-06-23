import re
import spacy

nlp = spacy.load('en_core_web_sm')

PHISHING_KEYWORDS = ['urgent', 'verify', 'account suspended', 'click here', 'confirm your', 'password', 'login', 'bank', 'prize', 'winner', 'free', 'limited time', 'act now', 'congratulations', 'update your', 'security alert']
def analyze_content(subject, body):
    findings = []
    flags = []

    full_text = (subject + ' ' + body).lower()

    matched_keywords = []
    for kw in PHISHING_KEYWORDS:
        if kw in full_text:
            matched_keywords.append(kw)
            
    if matched_keywords:
        findings.append(f"Suspicious keywords found: {', '.join(matched_keywords)}")
        flags.append("keywords")
    
    doc = nlp(body[:5000])
    entities = []
    for ent in doc.ents:
        entities.append((ent.text, ent.label_))
    
    brands = ['paypal', 'amazon', 'google', 'microsoft', 'apple', 'netflix']
    spoofed = []
    for b in brands:
        if b in full_text:
            spoofed.append(b)

    if spoofed:
        findings.append(f"Possible brand impersonation: {', '.join(spoofed)}")
        flags.append("brand_spoof")

    if re.search(r'Password|Pin|SSN|Social Security|Credit Card', full_text):
        findings.append("Sensitive information request:(Password, Pin, SSN, Credit Card)")
        flags.append('sensitive_request')

    if re.search(r'urgent|immediately|within 24 hours|expire', full_text):
        findings.append("Urgency/pressure language detected")
        flags.append('urgency')

    return{
        'keywords_matched' : matched_keywords,
        'entities' : entities,
        'findings' : findings,
        'flags' : flags
    }


