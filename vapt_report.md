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
| :--- | :--- | :--- |
| Low | 500 | server_error_on_malformed_input |
| Impossible | 200 | none |

## 3. Remediation Notes
- Use parameterized queries/prepared statements (OWASP A03 Injection).
- Add missing security headers (`Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`).
- Run `python3 run_xss_check.py` against the local lab to append Reflected XSS verification data.

## 4. Optional AI Executive Summary

> AI formatting skipped (`OPENAI_API_KEY` not set — generated offline deterministic summary).

- **Overall Risk Posture:** Local DVWA **Low** exhibits missing security headers and injection/reflection signals; **Impossible** mitigates these controls.
- **Priority Actions:** Enforce `CSP`/`X-Frame-Options`/`X-Content-Type-Options`, use parameterized queries (OWASP A03), and apply context-aware output encoding for reflected inputs.
