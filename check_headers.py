import json
import requests

url = "http://127.0.0.1:42001/"
sessid = input("Paste PHPSESSID (or press Enter to skip): ").strip()
cookies = {"PHPSESSID": sessid, "security": "low"} if sessid else {}

r = requests.get(url, cookies=cookies, timeout=5)
headers_to_check = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
]

report = {
    "url": url,
    "status": r.status_code,
    "missing_headers": [h for h in headers_to_check if h not in r.headers],
    "set_cookie": r.headers.get("Set-Cookie", ""),
}

with open("/home/kali/scan_low.json", "w") as f:
    json.dump(report, f, indent=2)

print(json.dumps(report, indent=2))
