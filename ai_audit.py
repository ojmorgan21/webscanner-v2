"""
ai_audit.py - Part 3: Audit Report Generator
Reads scanner + honeypot evidence and writes a plain-language audit report.
Ethical design: never reads, prints, or stores passwords.
"""

import json
import os
from datetime import datetime

BASELINE_FILE = "baseline.json"
HONEYPOT_LOG = "honeypot.log"
REPORT_FILE = "report.txt"

# Knowledge base: What / Why / Risk / Fix for common findings
KNOWLEDGE = {
    "MISSING_SECURITY_HEADERS": {
        "what": "Server response is missing common security headers.",
        "why": "Without headers like X-Content-Type-Options and X-Frame-Options, browsers are more permissive with content and framing.",
        "risk": "MEDIUM - Increases risk of clickjacking and MIME-sniffing attacks.",
        "fix": "Add security headers in the web server config. Example: X-Content-Type-Options: nosniff, X-Frame-Options: DENY, Content-Security-Policy: default-src 'self'."
    },
    "SERVER_HEADER_EXPOSED": {
        "what": "Server header reveals software name and version.",
        "why": "Attackers use version info to find known vulnerabilities for that exact version.",
        "risk": "LOW to MEDIUM - Information disclosure that helps attackers plan attacks.",
        "fix": "Hide or generalize the Server header. Example: In production, set ServerTokens Prod and ServerSignature Off."
    },
    "OPEN_PORT": {
        "what": "An unexpected network port is open and accepting connections.",
        "why": "Every open port is an entry point. A forgotten test service can become an attacker entry point.",
        "risk": "MEDIUM to HIGH - Depends on what service is behind the port.",
        "fix": "Close ports you do not need. Use a firewall to allow only 80/443 from the internet and restrict admin ports to your IP."
    },
    "LOGIN_ATTEMPT": {
        "what": "Someone tried to log in to the fake login page.",
        "why": "Login pages are a top target for credential stuffing and brute force attacks.",
        "risk": "HIGH if this were a real login without rate limiting or MFA.",
        "fix": "Add rate limiting, account lockout, CAPTCHA after failures, and MFA. Never log passwords. Only log that a password was submitted."
    },
    "FAKE_SSH_HIT": {
        "what": "Someone attempted an SSH connection to the fake SSH listener.",
        "why": "Attackers scan the internet for SSH on port 22 and common alt ports to try brute force.",
        "risk": "HIGH if this were real SSH with password auth enabled.",
        "fix": "Disable password auth, use SSH keys only, change default port, use fail2ban, and allow SSH only from trusted IPs."
    },
    "WEB_HIT": {
        "what": "A web request hit the honeypot.",
        "why": "Honeypots record scanning and probing behaviour that normal users would not do.",
        "risk": "LOW - Informational. Shows interest from a scanner or attacker.",
        "fix": "Review the path and user-agent. If it is a scanner, block it or add it to monitoring rules."
    },
}

def load_baseline():
    if os.path.exists("baseline.json"):
        try:
            with open("baseline.json", "r") as f:
                return json.load(f)
        except Exception as e:
            return {"error": str(e)}
    if os.path.exists("baseline.txt"):
        with open("baseline.txt", "r", errors="ignore") as f:
            content = f.read()
        return {"baseline_txt": content}
    return None

def parse_honeypot_log():
    events = []
    if not os.path.exists(HONEYPOT_LOG):
        return events
    with open(HONEYPOT_LOG, "r", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            if "LOGIN ATTEMPT" in line:
                events.append(("LOGIN_ATTEMPT", line))
            elif "FAKE SSH HIT" in line:
                events.append(("FAKE_SSH_HIT", line))
            elif "WEB HIT" in line:
                events.append(("WEB_HIT", line))
    return events

def main():
    print("[*] AI Audit Report Generator - Part 3")
    print("[*] Passwords are never read or printed.")

    baseline = load_baseline()
    honeypot_events = parse_honeypot_log()

    lines = []
    lines.append("=" * 60)
    lines.append("AI AUDIT REPORT - Honeypot + Scanner Project")
    lines.append("=" * 60)
    lines.append(f"Generated: {datetime.now().isoformat()}")
    lines.append("")
    lines.append("SCOPE: This report is for a local, defensive lab only.")
    lines.append("Target: 127.0.0.1 (localhost). No external targets scanned.")
    lines.append("Ethics: No real credentials were collected. Passwords are never logged.")
    lines.append("")

    # Section 1: Scanner findings
    lines.append("-" * 60)
    lines.append("SECTION 1: SCANNER FINDINGS (baseline.json)")
    lines.append("-" * 60)
    if baseline is None:
        lines.append("No baseline.json found. Run scanner.py first to create it.")
    elif isinstance(baseline, dict) and "error" in baseline:
        lines.append(f"Could not read baseline.json: {baseline['error']}")
    else:
        lines.append(f"Raw baseline data: {json.dumps(baseline, indent=2)[:2000]}")
        lines.append("")
        # Simple heuristic mapping from baseline content
        text = json.dumps(baseline).lower()
        found_any = False
        if "server" in text or "header" in text:
            found_any = True
            k = KNOWLEDGE["SERVER_HEADER_EXPOSED"]
            lines.append("Finding: SERVER_HEADER_EXPOSED")
            lines.append(f"  What: {k['what']}")
            lines.append(f"  Why: {k['why']}")
            lines.append(f"  Risk: {k['risk']}")
            lines.append(f"  Fix: {k['fix']}")
            lines.append("")
        if "missing" in text or "header" in text:
            found_any = True
            k = KNOWLEDGE["MISSING_SECURITY_HEADERS"]
            lines.append("Finding: MISSING_SECURITY_HEADERS")
            lines.append(f"  What: {k['what']}")
            lines.append(f"  Why: {k['why']}")
            lines.append(f"  Risk: {k['risk']}")
            lines.append(f"  Fix: {k['fix']}")
            lines.append("")
        if "port" in text or "open" in text:
            found_any = True
            k = KNOWLEDGE["OPEN_PORT"]
            lines.append("Finding: OPEN_PORT")
            lines.append(f"  What: {k['what']}")
            lines.append(f"  Why: {k['why']}")
            lines.append(f"  Risk: {k['risk']}")
            lines.append(f"  Fix: {k['fix']}")
            lines.append("")
        if not found_any:
            lines.append("No specific scanner pattern matched. General advice:")
            lines.append("  Review baseline.json manually and apply least-privilege and patching.")
    lines.append("")

    # Section 2: Honeypot findings
    lines.append("-" * 60)
    lines.append("SECTION 2: HONEYPOT FINDINGS (honeypot.log)")
    lines.append("-" * 60)
    if not honeypot_events:
        lines.append("No honeypot events found. Run honeypot.py and test login + SSH first.")
    else:
        lines.append(f"Total honeypot events: {len(honeypot_events)}")
        lines.append("")
        seen = set()
        for kind, raw in honeypot_events:
            # Only show one explanation per kind, then list examples
            if kind not in seen:
                seen.add(kind)
                k = KNOWLEDGE[kind]
                lines.append(f"Finding: {kind}")
                lines.append(f"  What: {k['what']}")
                lines.append(f"  Why: {k['why']}")
                lines.append(f"  Risk: {k['risk']}")
                lines.append(f"  Fix: {k['fix']}")
                lines.append("")
        lines.append("Evidence (first 20 events, passwords removed):")
        for kind, raw in honeypot_events[:20]:
            # Safety: never include anything that looks like a password value
            safe = raw
            # Our honeypot never logs passwords, but strip just in case
            if "password=" in safe.lower():
                safe = safe.split("password=")[0] + "password=[REDACTED]"
            lines.append(f"  - {safe}")
    lines.append("")

    # Section 3: Summary
    lines.append("-" * 60)
    lines.append("SECTION 3: SUMMARY AND NEXT STEPS")
    lines.append("-" * 60)
    lines.append("1. Patch and harden: apply the Fixes above, starting with HIGH risk items.")
    lines.append("2. Reduce attack surface: close unused ports and hide version info.")
    lines.append("3. Protect logins: rate limit, MFA, and never log passwords.")
    lines.append("4. Protect SSH: keys only, fail2ban, firewall allow-list.")
    lines.append("5. Re-scan: run scanner.py again after fixes and compare to baseline.json.")
    lines.append("")
    lines.append("Disclaimer: This is an educational defensive lab report.")
    lines.append("It is not a replacement for a professional penetration test.")
    lines.append("=" * 60)

    with open(REPORT_FILE, "w") as out:
        out.write("\n".join(lines))

    print(f"[+] Report written to {REPORT_FILE}")
    print(f"[+] Scanner findings: {1 if baseline else 0} file read")
    print(f"[+] Honeypot events: {len(honeypot_events)}")
    print("[*] Done. Run: cat report.txt")

if __name__ == "__main__":
    main()
