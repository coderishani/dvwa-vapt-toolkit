import json
import requests

base = "http://127.0.0.1:42001/vulnerabilities/sqli/"
sessid = input("Paste PHPSESSID: ").strip()
cookies = {"PHPSESSID": sessid, "security": "low"}

r = requests.get(base, params={"id": "1'", "Submit": "Submit"}, cookies=cookies, timeout=5)
sql_errors = ["sql syntax", "mysql", "warning:", "unclosed quotation"]
body_lower = r.text.lower()
hits = [err for err in sql_errors if err in body_lower]

finding = {
    "check": "sqli_error_hint",
    "status": r.status_code,
    "error_indicators": hits,
}
with open("/home/kali/sqli_low.json", "w") as f:
    json.dump(finding, f, indent=2)

print(json.dumps(finding, indent=2))
