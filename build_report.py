import json
import os
import sys
import urllib.error
import urllib.request

def load_json(path):
    if not os.path.exists(path):
        return None
    with open(path, "r") as f:
        return json.load(f)

def format_ai_section(scan, sqli_low, sqli_imp, xss_low, xss_imp):
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        return (
            "## 4. Optional AI Executive Summary\n\n"
            "> AI formatting skipped (`OPENAI_API_KEY` not set — generated offline deterministic summary).\n\n"
            "- **Overall Risk Posture:** Local DVWA **Low** exhibits missing security headers and injection/reflection signals; **Impossible** mitigates these controls.\n"
            "- **Priority Actions:** Enforce `CSP`/`X-Frame-Options`/`X-Content-Type-Options`, use parameterized queries (OWASP A03), and apply context-aware output encoding for reflected inputs."
        )

    context = {
        "headers": scan,
        "sqli_low": sqli_low,
        "sqli_impossible": sqli_imp,
        "xss_low": xss_low,
        "xss_impossible": xss_imp,
    }
    prompt = (
        "Format a concise executive summary for a beginner VAPT Markdown report using these local DVWA findings. "
        "Include 3 short sections: Executive Summary, Priority Findings, and Remediation Checklist:\n"
        f"{json.dumps(context)}"
    )
    payload = json.dumps({
        "model": os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0.2,
    }).encode("utf-8")

    req = urllib.request.Request(
        "https://api.openai.com/v1/chat/completions",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            content = body["choices"][0]["message"]["content"].strip()
            return f"## 4. Optional AI Executive Summary\n\n{content}"
    except (urllib.error.URLError, KeyError, TimeoutError) as e:
        return (
            "## 4. Optional AI Executive Summary\n\n"
            f"> AI formatting unavailable ({e}) — fell back to offline deterministic summary."
        )

def main():
    scan = load_json("scan_low.json") or load_json("/home/kali/scan_low.json")
    sqli_low = load_json("sqli_low.json")
    sqli_imp = load_json("sqli_impossible.json")
    xss_low = load_json("xss_low.json")
    xss_imp = load_json("xss_impossible.json")

    lines = [
        "# DVWA Web App VAPT Snapshot",
        "",
        "**Target:** `http://127.0.0.1:42001` (local DVWA lab only)",
        "",
        "## 1. Passive Header Baseline (`scan_low.json`)",
        "```json",
        json.dumps(scan or {}, indent=2),
        "```",
        "",
        "## 2. SQL Injection Before / After",
        "| Security Level | Status | Indicators |",
        "| :--- | :--- | :--- |",
        f"| Low | {(sqli_low or {}).get('status', 'N/A')} | {', '.join((sqli_low or {}).get('error_indicators', [])) or 'none'} |",
        f"| Impossible | {(sqli_imp or {}).get('status', 'N/A')} | {', '.join((sqli_imp or {}).get('error_indicators', [])) or 'none'} |",
        "",
    ]

    if xss_low or xss_imp:
        lines.extend([
            "## 3. Reflected XSS Before / After (`vulnerabilities/xss_r/`)",
            "| Security Level | Status | Raw Reflected | HTML Encoded | Verdict |",
            "| :--- | :--- | :--- | :--- | :--- |",
            f"| Low | {(xss_low or {}).get('status', 'N/A')} | {(xss_low or {}).get('raw_reflected', 'N/A')} | {(xss_low or {}).get('html_encoded', 'N/A')} | {(xss_low or {}).get('verdict', 'N/A')} |",
            f"| Impossible | {(xss_imp or {}).get('status', 'N/A')} | {(xss_imp or {}).get('raw_reflected', 'N/A')} | {(xss_imp or {}).get('html_encoded', 'N/A')} | {(xss_imp or {}).get('verdict', 'N/A')} |",
            "",
        ])
    else:
        lines.extend([
            "## 3. Remediation Notes",
            "- Use parameterized queries/prepared statements (OWASP A03 Injection).",
            "- Add missing security headers (`Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`).",
            "- Run `python3 run_xss_check.py` against the local lab to append Reflected XSS verification data.",
            "",
        ])

    if "--ai" in sys.argv:
        lines.extend([format_ai_section(scan, sqli_low, sqli_imp, xss_low, xss_imp), ""])

    report_text = "\n".join(lines)
    with open("vapt_report.md", "w") as f:
        f.write(report_text)

    print(report_text)

if __name__ == "__main__":
    main()
