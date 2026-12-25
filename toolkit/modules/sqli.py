from typing import Any

DEFAULT_PROBES = ["1", "1' OR '1'='1"]

def run_sqli_check(client, probes: list[str] | None = None) -> dict[str, Any]:
    probe_list = probes or DEFAULT_PROBES
    results = []

    for payload in probe_list:
        resp = client.get("vulnerabilities/sqli/", params={"id": payload, "Submit": "Submit"})
        body = resp.text.lower()
        error_indicators = [
            "sql syntax",
            "mysql",
            "sqlite",
            "syntax error",
            "warning: mysqli",
            "database error",
        ]
        matched = [ind for ind in error_indicators if ind in body]

        if resp.status_code >= 500 or matched:
            state = "SIGNAL"
        else:
            state = "CLEAN"

        results.append({
            "payload": payload,
            "status_code": resp.status_code,
            "length": len(resp.text),
            "matched_indicators": matched,
            "state": state,
        })

    return {
        "module": "sqli",
        "security_level": client.security_level,
        "results": results,
        "verification_note": "Confirm Low vs. Impossible behavior manually in DVWA before reporting.",
    }
