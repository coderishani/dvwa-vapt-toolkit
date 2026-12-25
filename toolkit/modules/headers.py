from typing import Any

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Strict-Transport-Security",
]

def audit_headers(client, path: str = "login.php") -> dict[str, Any]:
    resp = client.get(path)
    present = {}
    missing = []

    for header in SECURITY_HEADERS:
        val = resp.headers.get(header)
        if val:
            present[header] = val
        else:
            missing.append(header)

    return {
        "module": "headers",
        "path": path,
        "status_code": resp.status_code,
        "present_headers": present,
        "missing_headers": missing,
    }
