import json
import re
import sys
import requests

base = "http://127.0.0.1:42001"
level = (sys.argv[1] if len(sys.argv) > 1 else "low").lower()
out_file = sys.argv[2] if len(sys.argv) > 2 else f"/home/kali/sqli_{level}.json"

s = requests.Session()
s.cookies.set("security", level, domain="127.0.0.1")

login_page = s.get(f"{base}/login.php", timeout=5)
match = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)['\"]", login_page.text)
token = match.group(1) if match else ""

login_resp = s.post(
    f"{base}/login.php",
    data={"username": "admin", "password": "password", "Login": "Login", "user_token": token},
    allow_redirects=True,
    timeout=5,
)

if "login.php" in login_resp.url:
    print("Login failed:", login_resp.url)
    raise SystemExit(1)

# Keep DVWA's security setting aligned with the requested baseline.
sec_page = s.get(f"{base}/security.php", timeout=5)
sec_match = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)['\"]", sec_page.text)
sec_token = sec_match.group(1) if sec_match else ""
s.post(
    f"{base}/security.php",
    data={"security": level, "seclev_submit": "Submit", "user_token": sec_token},
    timeout=5,
)

r = s.get(f"{base}/vulnerabilities/sqli/", params={"id": "1'", "Submit": "Submit"}, timeout=5)
sql_errors = ["sql syntax", "mysql", "warning:", "unclosed quotation"]
body_lower = r.text.lower()
hits = [err for err in sql_errors if err in body_lower]

if r.status_code >= 500:
    hits.append("server_error_on_malformed_input")

finding = {
    "check": "sqli_error_hint",
    "security_level": level,
    "final_url": r.url,
    "status": r.status_code,
    "error_indicators": hits,
    "body_snippet": r.text[:250].strip(),
}

with open(out_file, "w") as f:
    json.dump(finding, f, indent=2)

print(json.dumps(finding, indent=2))
