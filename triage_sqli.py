import json
from pathlib import Path

def load_or_missing(path_str):
    p = Path(path_str)
    if not p.exists():
        return {"status": "MISSING", "error_indicators": []}
    return json.loads(p.read_text())

low = load_or_missing("/home/kali/sqli_low.json")
imp = load_or_missing("/home/kali/sqli_impossible.json")

def summarize(label, data):
    status = data.get("status")
    hits = data.get("error_indicators", [])
    if status == "MISSING":
        return f"{label}: MISSING (run capture first)"
    flag = "SIGNAL" if (hits or (isinstance(status, int) and status >= 500)) else "CLEAN"
    return f"{label}: status={status}, indicators={hits}, verdict={flag}"

print("=== SQLi Before/After Comparison ===")
print(summarize("LOW", low))
print(summarize("IMPOSSIBLE", imp))

if low.get("status") != "MISSING" and imp.get("status") != "MISSING":
    if low.get("status") != imp.get("status") or low.get("error_indicators") != imp.get("error_indicators"):
        print("\nRemediation check: Behavior changed between Low and Impossible (verify manually).")
        print("OWASP hint: A03 Injection — use parameterized queries/prepared statements and avoid leaking DB/server errors.")
