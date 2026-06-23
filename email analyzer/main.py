import sys
from loader import load_mail
from content_analyzer import analyze_content
from url_analyzer import analyze_urls
from sender_analyzer import analyze_sender
from risk_scorer import calculate_risk
from report_generator import generate_report

def main():
    if len(sys.argv) < 2:
        print("Usage: python main.py <email_file.txt|email_file.eml>")
        sys.exit(1)

    filepath = sys.argv[1]
    print(f"\n Loading email: {filepath}")
    email_data = load_mail(filepath)

    print("Analyzing content...")
    content_result = analyze_content(email_data['subject'], email_data['body'])

    print("Analyzing URLs...")
    url_result = analyze_urls(email_data['body'])

    print("Analyzing sender...")
    sender_result = analyze_sender(email_data['sender'], email_data['subject'], email_data['body'])

    print("Calculating risk score...")
    risk_result = calculate_risk(
        content_result['flags'],
        url_result['flags'],
        sender_result['flags']
    )

    print(f"\n{'='*40}")
    print(f"  RISK LEVEL : {risk_result['level']}")
    print(f"  RISK SCORE : {risk_result['score']} / 100")
    print(f"{'='*40}\n")

    generate_report(email_data, content_result, url_result, sender_result, risk_result)

if __name__ == '__main__':
    main()