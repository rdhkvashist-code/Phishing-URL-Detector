# Phishing URL Detector

## 📌 Project Overview

Phishing attacks are a common cybersecurity threat in which attackers
use malicious or deceptive URLs to trick users into visiting fake
websites or sharing sensitive information.

This project is a Python-based Phishing URL Detector that analyses
URLs using multiple rule-based checks and assigns a risk score.

## 🎯 Objectives

- Detect suspicious URL characteristics
- Identify potentially phishing-related URLs
- Calculate a simple risk score
- Display warnings to the user
- Store analysis results in a CSV file
- Provide a simple graphical user interface

## ✨ Features

- URL validation
- URL length analysis
- Detection of `@` symbol
- IP-address based URL detection
- Suspicious keyword detection
- HTTPS check
- Risk scoring
- Safe / Possibly Suspicious / Suspicious classification
- CSV result logging
- Graphical User Interface (GUI)

## 🛠️ Technologies Used

- Python
- Tkinter
- CSV
- URL parsing
- GitHub

## ⚙️ How It Works

The application takes a URL from the user and performs several
rule-based checks.

Each suspicious characteristic increases the risk score.

The final result is classified as:

| Risk Score | Classification |
|------------|----------------|
| 0 | URL Appears Safe |
| 1 | Possibly Suspicious |
| 2 or more | Suspicious URL |

## 🚀 How to Run

### 1. Check Python

```bash
python --version