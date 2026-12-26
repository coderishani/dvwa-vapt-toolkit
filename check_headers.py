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
cookie_flags = {
    "HttpOnly": "httponly" in set_cookie.lower(),
    "Secure": "secure" in set_cookie.lower(),
    "SameSite": "samesite" in set_cookie.lower(),
}

report = {
    "url": url,
    "status": r.status_code,
    "missing_headers": [h for h in headers_to_check if h not in r.headers],
    "set_cookie": set_cookie,
    "cookie_flags_present": cookie_flags,
}

with open("scan_low.json", "w") as f:
    json.dump(report, f, indent=2)

print(json.dumps(report, indent=2))
