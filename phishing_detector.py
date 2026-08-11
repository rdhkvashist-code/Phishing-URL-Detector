import tkinter as tk
from tkinter import messagebox
import csv
import os
from urllib.parse import urlparse


# ================= URL VALIDATION =================

def is_valid_url(url):
    try:
        parsed = urlparse(url)

        return (
            parsed.scheme in ["http", "https"]
            and parsed.netloc
        )

    except Exception:
        return False


# ================= URL ANALYSIS =================

def analyze_url(url):
    score = 0
    warnings = []

    # URL length
    if len(url) > 75:
        score += 1
        warnings.append("URL is unusually long")

    # @ symbol
    if "@" in url:
        score += 1
        warnings.append("URL contains @ symbol")

    # IP address
    parsed = urlparse(url)
    domain = parsed.hostname

    if domain:
        parts = domain.split(".")

        if len(parts) == 4 and all(
            part.isdigit() for part in parts
        ):
            score += 1
            warnings.append(
                "URL uses an IP address instead of a domain name"
            )

    # Suspicious keywords
    suspicious_words = [
        "login",
        "verify",
        "update",
        "account",
        "password",
        "security"
    ]

    for word in suspicious_words:
        if word in url.lower():
            score += 1
            warnings.append(
                f"Suspicious keyword found: {word}"
            )

    # HTTPS
    if parsed.scheme.lower() != "https":
        score += 1
        warnings.append("URL does not use HTTPS")

    return score, warnings


# ================= RESULT =================

def get_result(score):

    if score >= 2:
        return "SUSPICIOUS URL"

    elif score == 1:
        return "POSSIBLY SUSPICIOUS"

    else:
        return "URL APPEARS SAFE"


# ================= CSV =================

def save_result(url, score, result, warnings):

    file_exists = os.path.isfile("results.csv")

    try:

        with open(
            "results.csv",
            "a",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.writer(file)

            if not file_exists:
                writer.writerow([
                    "URL",
                    "Risk Score",
                    "Result",
                    "Warnings"
                ])

            writer.writerow([
                url,
                score,
                result,
                "; ".join(warnings) if warnings else "None"
            ])

        return True

    except Exception as error:

        messagebox.showerror(
            "Error",
            f"Could not save result:\n{error}"
        )

        return False


# ================= ANALYZE BUTTON =================

def analyze_button():

    url = url_entry.get().strip()

    # Empty input
    if not url:

        messagebox.showwarning(
            "Input Required",
            "Please enter a URL."
        )

        return

    # URL validation
    if not is_valid_url(url):

        messagebox.showerror(
            "Invalid URL",
            "Please enter a valid HTTP/HTTPS URL."
        )

        return

    # Analyse
    score, warnings = analyze_url(url)

    result = get_result(score)

    # Clear previous output
    output_text.delete("1.0", tk.END)

    # Display result
    output_text.insert(
        tk.END,
        f"URL:\n{url}\n\n"
    )

    output_text.insert(
        tk.END,
        f"Risk Score: {score}\n"
    )

    output_text.insert(
        tk.END,
        f"Result: {result}\n\n"
    )

    if warnings:

        output_text.insert(
            tk.END,
            "Warnings:\n"
        )

        for warning in warnings:

            output_text.insert(
                tk.END,
                f"[!] {warning}\n"
            )

    else:

        output_text.insert(
            tk.END,
            "No suspicious features detected.\n"
        )

    # Save result
    save_result(
        url,
        score,
        result,
        warnings
    )


# ================= CLEAR BUTTON =================

def clear_button():

    url_entry.delete(0, tk.END)

    output_text.delete(
        "1.0",
        tk.END
    )


# ================= GUI =================

window = tk.Tk()

window.title(
    "Phishing URL Detector"
)

window.geometry(
    "700x550"
)

window.resizable(
    False,
    False
)


# Title

title = tk.Label(
    window,
    text="PHISHING URL DETECTOR",
    font=("Arial", 22, "bold")
)

title.pack(
    pady=20
)


# Description

description = tk.Label(
    window,
    text="Enter a URL to analyse its phishing risk.",
    font=("Arial", 11)
)

description.pack(
    pady=5
)


# URL label

url_label = tk.Label(
    window,
    text="URL:",
    font=("Arial", 12, "bold")
)

url_label.pack(
    pady=(20, 5)
)


# URL entry

url_entry = tk.Entry(
    window,
    width=65,
    font=("Arial", 12)
)

url_entry.pack(
    ipady=7
)


# Buttons frame

button_frame = tk.Frame(window)

button_frame.pack(
    pady=20
)


# Analyze button

analyze_btn = tk.Button(
    button_frame,
    text="Analyze URL",
    font=("Arial", 11, "bold"),
    command=analyze_button,
    padx=20,
    pady=8
)

analyze_btn.grid(
    row=0,
    column=0,
    padx=10
)


# Clear button

clear_btn = tk.Button(
    button_frame,
    text="Clear",
    font=("Arial", 11),
    command=clear_button,
    padx=25,
    pady=8
)

clear_btn.grid(
    row=0,
    column=1,
    padx=10
)


# Output label

output_label = tk.Label(
    window,
    text="Analysis Result:",
    font=("Arial", 12, "bold")
)

output_label.pack(
    pady=(10, 5)
)


# Output box

output_text = tk.Text(
    window,
    width=75,
    height=15,
    font=("Consolas", 10)
)

output_text.pack(
    padx=20,
    pady=5
)


# Start application

window.mainloop()