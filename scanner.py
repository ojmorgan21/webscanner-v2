import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, parse_qs
import os

print("=== WEBSCANNER V2 - Scanner ===")

target = input("Enter your authorized target URL: ").strip()

if not target.startswith(("https://", "http://")):
    target = "http://" + target

parsed = urlparse(target)
if not parsed.hostname:
    print("[-] Invalid URL")
    raise SystemExit

session = requests.Session()
session.headers.update({"User-Agent": "WEBSCANNER-V2/1.0"})


# --- SAFEGUARD: Only test same host ---
def is_same_host(url):
    try:
        return urlparse(url).hostname == parsed.hostname
    except:
        return False

# --- SQLi TEST: Separate function ---
def test_sqli(url):
    if not is_same_host(url):
        return
    print(f"  [TEST] SQLi probe on {url}")
    try:
        # Controlled probe: single quote, check for DB error patterns
        probe = url + ("&" if "?" in url else "?") + "test='"
        r = session.get(probe, timeout=10, allow_redirects=False)
        errs = ["sql syntax", "mysql", "sqlite", "ora-", "postgresql", "database error", "unclosed quotation"]
        found = [e for e in errs if e in r.text.lower()]
        if found:
            print(f"  [CHECK] SQLi: Possible indicator - found: {found} - REVIEW MANUALLY, NOT CONFIRMED")
        else:
            print(f"  [OK] SQLi: No DB error pattern")
    except requests.RequestException:
        print(f"  [-] SQLi: Request failed")

# --- XSS TEST: Separate function ---
def test_xss(url):
    if not is_same_host(url):
        return
    print(f"  [TEST] XSS probe on {url}")
    try:
        # Harmless unique marker, not real exploit
        marker = "WEBSCANNER_V2_TEST_12345"
        probe = url + ("&" if "?" in url else "?") + f"q={marker}"
        r = session.get(probe, timeout=10, allow_redirects=False)
        if marker in r.text:
            print(f"  [CHECK] XSS: Input reflected - Possible indicator, REVIEW MANUALLY, NOT CONFIRMED")
        else:
            print(f"  [OK] XSS: Not reflected")
    except requests.RequestException:
        print(f"  [-] XSS: Request failed")

# --- CRAWLER ---
print(f"\n[+] Crawling {target}...")

try:
    r = session.get(target, timeout=15)
    r.raise_for_status()

    if urlparse(r.url).hostname != parsed.hostname:
        raise ValueError("Redirect outside authorized domain")

    soup = BeautifulSoup(r.text, "html.parser")
    links = set()
    forms = set()
    parameters = set()

    for a in soup.find_all("a", href=True):
        full = urljoin(target, a["href"])
        item = urlparse(full)
        if item.hostname == parsed.hostname:
            clean = item._replace(fragment="").geturl()
            links.add(clean)
            if item.query:
                for p in parse_qs(item.query):
                    parameters.add(f"{clean} :: {p}")

    for form in soup.find_all("form"):
        action = urljoin(target, form.get("action", ""))
        method = form.get("method", "get").upper()
        if urlparse(action).hostname == parsed.hostname:
            inputs = [i.get("name") for i in form.find_all(["input", "textarea", "select"]) if i.get("name")]
            forms.add(f"{method} {action} params={inputs}")

    print(f"[+] Pages: {len(links)}")
    print(f"[+] Forms: {len(forms)}")
    print(f"[+] Parameters: {len(parameters)}")
    for link in sorted(links):
        print("  [PAGE]", link)
    for form in sorted(forms):
        print("  [FORM]", form)

except (requests.RequestException, ValueError) as e:
    print(f"[-] Crawl failed: {e}")
    raise SystemExit

# --- SECURITY HEADERS ---
print("\n[+] Security Header Check")
for header in ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"]:
    status = "PRESENT" if header in r.headers else "MISSING"
    print(f"  [{status}] {header}")

# --- BASELINE ---
print("\n[+] Attack Surface Monitoring")
current = ({f"PAGE: {x}" for x in links} | {f"FORM: {x}" for x in forms} | {f"PARAM: {x}" for x in parameters})
baseline = "baseline.txt"

if os.path.exists(baseline):
    with open(baseline) as f:
        old = set(f.read().splitlines())
    new = current - old
    removed = old - current
    print(f"[+] New items: {len(new)}")
    print(f"[+] Removed items: {len(removed)}")
    for item in sorted(new):
        print("  [NEW] NEW ATTACK SURFACE:", item)
else:
    print("[INFO] First scan. Creating baseline.")

with open(baseline, "w") as f:
    f.write("\n".join(sorted(current)))

# --- SENSITIVE PATHS ---
print("\n[+] Sensitive Path Checks")
for path in ["/.env", "/admin", "/robots.txt", "/sitemap.xml", "/backup.zip"]:
    try:
        check = session.get(urljoin(target, path), timeout=10, allow_redirects=False)
        if check.status_code == 200:
            print(f"  [CHECK] {path}: HTTP 200 - REVIEW RESPONSE")
        else:
            print(f"  [OK] {path}: HTTP {check.status_code}")
    except requests.RequestException:
        print(f"  [-] {path}: Request failed")

# --- INJECTION TESTS - CALL FUNCTIONS HERE ---
print("\n[+] Injection Tests - Authorized Target Only")
print("[*] Findings are indicators only, not confirmed vulns. Manual review required.")
# Test base URL + first param URL if exists
test_sqli(target)
test_xss(target)
# If we found params, test first one
if parameters:
    first_param_url = sorted(parameters)[0].split(" :: ")[0]
    if first_param_url != target:
        test_sqli(first_param_url)
        test_xss(first_param_url)

print("\n[+] Scanner completed. Next: python honeypot.py")
