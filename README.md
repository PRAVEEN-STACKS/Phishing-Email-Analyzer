# Phishing Email Detector

A desktop application that reads raw email files and tells you, with evidence, whether they're trying to deceive you.

---

## The Problem

Phishing emails don't announce themselves. They borrow a brand's name, mimic a tone of urgency, and hide a malicious link behind a familiar-looking domain. Most people catch maybe half the signals consciously — a typo in a sender address, a link that looks "off." The rest slip through.

This tool formalizes that instinct. It breaks an email into its component parts — content, links, sender identity — scores each one against known phishing patterns, and produces a report that explains *why* an email is risky, not just that it is.

---

## What It Actually Does

Feed it a raw `.eml` or `.txt` file. It runs three independent investigations in parallel, then combines them into a single verdict:

**Content Investigation**
Scans the email body for manipulation patterns — urgency language, requests for sensitive data, impersonation of known brands — and runs spaCy's named entity recognizer to surface people, organizations, and dates mentioned in the text.

**URL Investigation**
Extracts every link in the email and inspects it independently: raw IP addresses standing in for domains, excessive subdomains, URL-encoded obfuscation, suspicious keywords baked into the link itself, and TLDs that don't belong.

**Sender Investigation**
Looks at who claims to be sending the email versus what their actual domain says. Catches typosquatted domains, free-email addresses pretending to be corporate senders, and brand names mentioned in the body that don't match the sender's domain at all.

**Risk Scoring**
Every flag raised by the three investigations carries a different weight, calibrated by how strong a signal it actually is. A typosquatted domain is worth far more suspicion than generic urgency language. The weighted total becomes a score out of 100, bucketed into LOW, MEDIUM, or HIGH.

**Report Generation**
Everything gets compiled into a structured PDF — summary, score, every finding with its reasoning, every URL with its specific issues — so the result isn't just a number, it's an argument.

---

## Under the Hood

```
Raw email file (.eml / .txt)
            │
            ▼
       loader.py            — parses headers and body, detects encoding
            │
            ▼
   ┌────────┼────────┐
   ▼        ▼        ▼
content   url      sender
analyzer  analyzer  analyzer
   │        │        │
   └────────┼────────┘
            ▼
      risk_scorer.py        — weighted aggregation into a final verdict
            │
            ▼
    report_generator.py     — renders findings into a PDF
            │
            ▼
         main.py / GUI
```

Each analyzer is independent and stateless — it takes raw text in, returns findings and flags out. The risk scorer never looks at raw email content at all, only at the flags the analyzers already raised. That separation is deliberate: it means each piece can be tested, reasoned about, and improved without touching the others.

---

## Stack

| Layer | Tool | Why |
|---|---|---|
| Parsing | `email`, `chardet` | Native MIME parsing, encoding detection for inconsistent real-world email files |
| Pattern matching | `regex` | Fast, transparent rule matching for URLs and known phishing phrasing |
| Language understanding | `spaCy` | Named entity recognition — surfaces who and what an email is actually referencing |
| Data handling | `Pandas` | Structuring findings for aggregation and scoring |
| Reporting | `ReportLab` | Programmatic PDF generation with tables and styled output |
| Interface | `Tkinter` | Native desktop GUI, built into Python — no browser or server required |

---

## Running It

```bash
git clone https://github.com/<your-username>/phishing-email-detector.git
cd phishing-email-detector
pip install -r requirements.txt
python -m spacy download en_core_web_sm
```

Command line:
```bash
python main.py samples/sample_phishing.eml
```

Desktop GUI:
```bash
python gui.py
```

Either path produces `phishing_report.pdf` alongside the input file.

---

## A Design Decision Worth Explaining

The risk weights aren't arbitrary. Brand-domain mismatch and typosquatting sit at the top of the scale because they're structurally hard to fake — they require the sender to actually own a deceptive domain, which is a deliberate, premeditated act. Urgency language and generic keywords sit much lower because legitimate emails use that language too; a bank really might tell you your card was charged "immediately." Weak signals stack rather than dominate. Strong signals carry weight almost on their own.

This is also why the scorer never sees raw text — only categorized flags. It forces every judgment about *how suspicious something is* to live in one place, instead of being scattered as magic numbers across three different files.

---

## Where This Goes Next

- Replace the static keyword list with a trained classifier, using the current rule-based flags as labeled features
- Batch mode — point it at a folder, get one report per email plus a summary table
- A header analysis layer — SPF/DKIM/DMARC verification, which current email-client previews don't surface but raw `.eml` files contain
- A browser extension that runs this pipeline against a Gmail inbox directly, rather than requiring an exported file

---

## License

MIT
