# DVWA Web App VAPT Snapshot

**Target:** `http://127.0.0.1:42001` (local DVWA lab only)

## 1. Passive Header Baseline (`scan_low.json`)
```json
{
  "url": "http://127.0.0.1:42001/",
  "status": 200,
  "missing_headers": [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options"
  ],
  "set_cookie": ""
}
```

## 2. SQL Injection Before / After
| Security Level | Status | Indicators |
|---|---:|---|
| Low | 500 | server_error_on_malformed_input |
| Impossible | 200 | none |

## 3. Remediation Notes
- Enforce parameterized queries / prepared statements (OWASP A03).
- Suppress verbose DB/server error output on malformed input.
- Confirm fixes manually rather than relying solely on HTTP status shifts.
