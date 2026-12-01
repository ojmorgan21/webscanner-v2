# WEBSCANNER V2 + Honeypot

A lightweight web vulnerability scanner + honeypot system built in Python.
Built and tested on Termux (Android) against a local honeypot.

> For authorized testing / learning only. Only scan systems you own or have permission to test.

## What It Does

### 1. Honeypot (honeypot.py)
A fake vulnerable web server that lures attackers and logs them.
- Listens on 127.0.0.1:8080
- Fake pages: /, /.env, /admin, /robots.txt, /sitemap.xml, /backup.zip
- Logs every hit with: timestamp, IP, method, path, User-Agent
- Saves all attacks to honeypot.log

### 2. Scanner (scanner.py)
An authorized scanner that audits a target.
- Crawls the target and finds pages
- Checks for missing security headers:
    - Strict-Transport-Security
    - Content-Security-Policy
    - X-Frame-Options
    - X-Content-Type-Options
- Checks sensitive paths: /.env, /admin, /robots.txt, /sitemap.xml, /backup.zip
- Tests for SQL Injection (DB error patterns)
- Tests for Reflected XSS
- Creates baseline.json on first scan to detect changes on future scans

## Project Structure

.
├── honeypot.py      # Fake vulnerable server + logger
├── scanner.py       # Vulnerability scanner
├── honeypot.log     # Attack logs (generated)
├── baseline.json    # First scan baseline (generated)
└── README.md

## How To Run

You need 2 terminals / 2 Termux sessions.

### Session 1 - Start Honeypot FIRST
python honeypot.py
# Honeypot listening on http://127.0.0.1:8080

### Session 2 - Run Scanner
python scanner.py
# Enter target: 127.0.0.1:8080

> Scanner must run AFTER honeypot is running, otherwise you get Connection refused.

## Example Output - Scanner

=== WEBSCANNER V2 - Scanner ===
Enter: 127.0.0.1:8080

[+] Crawling http://127.0.0.1:8080...
[+] Pages: 3
[+] Forms: 0
[+] Parameters: 0

[+] Security Header Check
[MISSING] Strict-Transport-Security
[MISSING] Content-Security-Policy
[MISSING] X-Frame-Options
[MISSING] X-Content-Type-Options

[+] Sensitive Path Checks
[CHECK] /.env: HTTP 200 - REVIEW RESPONSE
[CHECK] /admin: HTTP 200 - REVIEW RESPONSE
[CHECK] /backup.zip: HTTP 200 - REVIEW RESPONSE

[+] Injection Tests
[OK] SQLi: No

### 3. AI Audit (ai_audit.py)
Generates report.txt from baseline.txt + honeypot.log
- Section 1: What scanner found (missing headers, open paths)
- Section 2: What honeypot saw (WEB HIT, LOGIN ATTEMPT, FAKE SSH HIT on 2222)
- Section 3: Summary + Next Steps (What / Why / Risk / Fix)
- Run: python ai_audit.py && cat report.txt

## Safety
- Tested ONLY on 127.0.0.1 (local honeypot)
- Passwords are NEVER logged - only username + attempt count
- For learning / defensive use only

## Updated Files
- ai_audit.py - AI audit generator
- baseline.txt - First scan baseline (plain text)
- honeypot.log - Attack logs (generated)
- report.txt - AI audit report (generated)
