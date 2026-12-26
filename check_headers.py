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
set_cookie = r.headers.get("Set-Cookie", "")
cookie_lower = set_cookie.lower()

report = {
    "url": url,
    "status": r.status_code,
    "missing_headers": [h for h in headers_to_check if h not in r.headers],
    "set_cookie": set_cookie,
    "cookie_flags": {
        "httponly": "httponly" in cookie_lower,
        "samesite": "samesite" in cookie_lower,
        "secure": "secure" in cookie_lower,
    },
}

with open("scan_low.json", "w") as f:
    json.dump(report, f, indent=2)

print(json.dumps(report, indent=2))
