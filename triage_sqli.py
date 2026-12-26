import json
import os
import sys
import urllib.error
import urllib.request

def load_json(path):
    with open(path, "r") as f:
        return json.load(f)

def classify(data):
    indicators = data.get("error_indicators", [])
    status = data.get("status")
    verdict = "SIGNAL" if (status == 500 or indicators) else "CLEAN"
    return status, indicators, verdict

def optional_ai_summary(low_data, imp_data):
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        return "AI summary skipped (OPENAI_API_KEY not set — ran offline rule-based triage)."

    prompt = (
        "Summarize this local DVWA SQLi before/after test in 3 short bullet points "
        "(Risk, Evidence, Remediation) for a beginner VAPT report:\n"
        f"LOW: {json.dumps(low_data)}\n"
        f"IMPOSSIBLE: {json.dumps(imp_data)}"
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
            return body["choices"][0]["message"]["content"].strip()
    except (urllib.error.URLError, KeyError, TimeoutError) as e:
        return f"AI summary unavailable ({e}) — fell back to offline rule-based triage."

def main():
    low = load_json("sqli_low.json")
    imp = load_json("sqli_impossible.json")

    low_status, low_ind, low_verdict = classify(low)
    imp_status, imp_ind, imp_verdict = classify(imp)

    lines = [
        "# DVWA SQLi Before/After Triage",
        "",
        "```text",
        "=== SQLi Before/After Comparison ===",
        f"LOW: status={low_status}, indicators={low_ind}, verdict={low_verdict}",
        f"IMPOSSIBLE: status={imp_status}, indicators={imp_ind}, verdict={imp_verdict}",
        "",
        "Remediation check: Behavior changed between Low and Impossible (verify manually).",
        "OWASP hint: A03 Injection — use parameterized queries/prepared statements and avoid leaking DB/server errors.",
        "```",
    ]

    if "--ai" in sys.argv:
        summary = optional_ai_summary(low, imp)
        lines.extend(["", "## Optional AI Triage Summary", "", summary])

    output = "\n".join(lines) + "\n"
    with open("sqli_comparison.md", "w") as f:
        f.write(output)

    print(output)

if __name__ == "__main__":
    main()
