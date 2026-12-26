import json
import sys
import requests

BASE_URL = "http://127.0.0.1:42001/vulnerabilities/xss_r/"
MARKER = "<dvwa-xss-check>"
ENCODED_MARKER = "&lt;dvwa-xss-check&gt;"

def check_level(level, sessid):
    cookies = {"PHPSESSID": sessid, "security": level}
    try:
        r = requests.get(BASE_URL, params={"name": MARKER}, cookies=cookies, timeout=5)
    except requests.RequestException as e:
        return {
            "level": level,
            "url": BASE_URL,
            "status": None,
            "raw_reflected": False,
            "html_encoded": False,
            "verdict": "UNREACHABLE",
            "error": str(e),
        }

    body = r.text
    raw_reflected = MARKER in body
    html_encoded = ENCODED_MARKER in body

    if raw_reflected:
        verdict = "SIGNAL"
    elif html_encoded:
        verdict = "CLEAN"
    else:
        verdict = "INCONCLUSIVE"

    return {
        "level": level,
        "url": r.url,
        "status": r.status_code,
        "raw_reflected": raw_reflected,
        "html_encoded": html_encoded,
        "verdict": verdict,
    }

def main():
    sessid = input("Paste PHPSESSID (or press Enter to skip): ").strip()
    if not sessid:
        print("Skipped live request (no PHPSESSID provided).")
        sys.exit(0)

    low = check_level("low", sessid)
    imp = check_level("impossible", sessid)

    with open("xss_low.json", "w") as f:
        json.dump(low, f, indent=2)
    with open("xss_impossible.json", "w") as f:
        json.dump(imp, f, indent=2)

    print(json.dumps({"low": low, "impossible": imp}, indent=2))

if __name__ == "__main__":
    main()
