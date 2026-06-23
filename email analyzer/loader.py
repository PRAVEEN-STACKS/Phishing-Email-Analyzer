import email 
import chardet

def load_email(filepath):
    with open(filepath, 'rb') as f:
        raw = f.read()

    detected = chardet.detect(raw)
    encoding = detected.get('encoding', 'utf-8') or 'utf-8'

    if filepath.endswith('.eml'):
        msg = email.message_from_bytes(raw)
        subject = msg.get('Subject', '')
        sender = msg.get('From', '')
        body = ''
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() == 'text/plain':
                    body += part.get_payload(decode=True).decode(encoding, errors = "replace")
        else:
                body = msg.get_payload(decode=True).decode(encoding, errors ="replace")

    else:
        body = raw.decode(encoding, errors='replace')
        subject = ''
        sender = ''
        for line in body.splitlines():
            if line.lower().startswith('from:'):
                sender = line.split(':', 1)[1].strip()
            if line.lower().startswith('subject:'):
                subject = line.split(':', 1)[1].strip()


    return{
    'subject' : subject, 
    'sender' : sender,
    'body' : body
    }


        