import json
from pathlib import Path

def load_json(path):
    p = Path(path)
    return json.loads(p.read_text()) if p.exists() else {}

headers = load_json("/home/kali/scan_low.json")
sqli_low = load_json("/home/kali/sqli_low.json")
sqli_imp = load_json("/home/kali/sqli_impossible.json")

lines = [
    "# DVWA Web App VAPT Snapshot",
    "",
    "**Target:** `http://127.0.0.1:42001` (local DVWA lab only)",
    "",
    "## 1. Passive Header Baseline (`scan_low.json`)",
    "```json",
    json.dumps(headers, indent=2),
    "```",
    "",
    "## 2. SQL Injection Before / After",
    "| Security Level | Status | Indicators |",
    "|---|---:|---|",
    f"| Low | {sqli_low.get('status', 'N/A')} | {', '.join(sqli_low.get('error_indicators', [])) or 'none'} |",
    f"| Impossible | {sqli_imp.get('status', 'N/A')} | {', '.join(sqli_imp.get('error_indicators', [])) or 'none'} |",
    "",
    "## 3. Remediation Notes",
    "- Enforce parameterized queries / prepared statements (OWASP A03).",
    "- Suppress verbose DB/server error output on malformed input.",
    "- Confirm fixes manually rather than relying solely on HTTP status shifts.",
]

Path("/home/kali/vapt_report.md").write_text("\n".join(lines) + "\n")
print("Wrote /home/kali/vapt_report.md")
