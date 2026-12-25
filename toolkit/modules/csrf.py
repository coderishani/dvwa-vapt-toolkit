import re
from typing import Any

TOKEN_PATTERNS = [
    r'name=["\']user_token["\']',
    r'name=["\']csrf[_-]?token["\']',
    r'id=["\']user_token["\']',
]

def run_csrf_check(client, path: str = "vulnerabilities/csrf/") -> dict[str, Any]:
    resp = client.get(path)
    body = resp.text
    matched_patterns = [
        pattern for pattern in TOKEN_PATTERNS
        if re.search(pattern, body, flags=re.IGNORECASE)
    ]

    token_present = bool(matched_patterns)
    state = "PRESENT" if token_present else "MISSING"

    return {
        "module": "csrf",
        "path": path,
        "security_level": client.security_level,
        "status_code": resp.status_code,
        "token_present": token_present,
        "matched_patterns": matched_patterns,
        "state": state,
        "verification_note": (
            "Verify server-side token validation and rotation manually in DVWA "
            "(Low vs. Impossible); token presence alone does not guarantee protection."
        ),
    }
