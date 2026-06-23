import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext
import os

from loader import load_email
from content_analyzer import analyze_content
from url_analyzer import analyze_urls
from sender_analyzer import analyze_sender
from risk_scorer import calculate_risk
from report_generator import generate_report

selected_file = None
last_report_path = None


def browse_file():
    global selected_file
    filepath = filedialog.askopenfilename(
        title="Select an email file",
        filetypes=[("Email files", "*.eml *.txt"), ("All files", "*.*")]
    )
    if filepath:
        selected_file = filepath
        file_label.config(text=os.path.basename(filepath))
        result_box.delete('1.0', tk.END)
        score_label.config(text="Risk Score: --")
        level_label.config(text="Risk Level: --", fg="black")


def run_analysis():
    global last_report_path

    if not selected_file:
        messagebox.showwarning("No file", "Please select a .eml or .txt file first.")
        return

    try:
        email_data = load_email(selected_file)
        content_result = analyze_content(email_data['subject'], email_data['body'])
        url_result = analyze_urls(email_data['body'])
        sender_result = analyze_sender(email_data['sender'], email_data['subject'], email_data['body'])
        risk_result = calculate_risk(
            content_result['flags'],
            url_result['flags'],
            sender_result['flags']
        )

        score_label.config(text=f"Risk Score: {risk_result['score']} / 100")

        level = risk_result['level']
        color = {'HIGH': 'red', 'MEDIUM': 'orange', 'LOW': 'green'}.get(level, 'black')
        level_label.config(text=f"Risk Level: {level}", fg=color)

        result_box.delete('1.0', tk.END)
        result_box.insert(tk.END, f"Subject: {email_data['subject']}\n")
        result_box.insert(tk.END, f"Sender: {email_data['sender']}\n")
        result_box.insert(tk.END, f"Sender Domain: {sender_result['domain']}\n\n")

        result_box.insert(tk.END, "--- Content Findings ---\n")
        for f in content_result['findings']:
            result_box.insert(tk.END, f"• {f}\n")

        result_box.insert(tk.END, "\n--- URL Findings ---\n")
        for f in url_result['findings']:
            result_box.insert(tk.END, f"• {f}\n")

        result_box.insert(tk.END, "\n--- Sender Findings ---\n")
        for f in sender_result['findings']:
            result_box.insert(tk.END, f"• {f}\n")

        output_path = os.path.join(os.path.dirname(selected_file), "phishing_report.pdf")
        generate_report(email_data, content_result, url_result, sender_result, risk_result, output_path)
        last_report_path = output_path

        pdf_button.config(state=tk.NORMAL)
        messagebox.showinfo("Done", "Analysis complete. PDF report generated.")

    except Exception as e:
        messagebox.showerror("Error", str(e))


def open_pdf():
    if last_report_path and os.path.exists(last_report_path):
        os.startfile(last_report_path)
    else:
        messagebox.showwarning("Not found", "No report has been generated yet.")


root = tk.Tk()
root.title("Phishing Email Analyzer")
root.geometry("600x550")
root.resizable(False, False)

title_label = tk.Label(root, text="Phishing Email Analyzer", font=("Arial", 16, "bold"))
title_label.pack(pady=10)

top_frame = tk.Frame(root)
top_frame.pack(pady=5)

browse_button = tk.Button(top_frame, text="Browse File", command=browse_file)
browse_button.grid(row=0, column=0, padx=5)

file_label = tk.Label(top_frame, text="No file selected", fg="gray")
file_label.grid(row=0, column=1, padx=5)

analyze_button = tk.Button(root, text="Analyze Email", bg="#2e86de", fg="white",
                            font=("Arial", 11, "bold"), command=run_analysis)
analyze_button.pack(pady=10)

score_label = tk.Label(root, text="Risk Score: --", font=("Arial", 12))
score_label.pack()

level_label = tk.Label(root, text="Risk Level: --", font=("Arial", 12, "bold"))
level_label.pack(pady=5)

result_box = scrolledtext.ScrolledText(root, width=70, height=18, font=("Consolas", 9))
result_box.pack(pady=10)

pdf_button = tk.Button(root, text="Open PDF Report", state=tk.DISABLED, command=open_pdf)
pdf_button.pack(pady=5)

root.mainloop()