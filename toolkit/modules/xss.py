from html import escape
from typing import Any

DEFAULT_CANARIES = [
    "dvwa_xss_canary_01",
    "dvwa\"xss'canary<02>",
]

def run_xss_check(client, canaries: list[str] | None = None) -> dict[str, Any]:
    probe_list = canaries or DEFAULT_CANARIES
    results = []

    for canary in probe_list:
        resp = client.get("vulnerabilities/xss_r/", params={"name": canary})
        body = resp.text
        raw_reflected = canary in body
        encoded_reflected = escape(canary, quote=True) in body

        if raw_reflected:
            state = "SIGNAL"
        elif encoded_reflected:
            state = "ENCODED"
        else:
            state = "CLEAN"

        results.append({
            "canary": canary,
            "status_code": resp.status_code,
            "raw_reflected": raw_reflected,
            "encoded_reflected": encoded_reflected,
            "state": state,
        })

    return {
        "module": "xss_reflected",
        "security_level": client.security_level,
        "results": results,
        "verification_note": "Confirm DOM/context encoding manually in DVWA (Low vs. Impossible) before reporting.",
    }
