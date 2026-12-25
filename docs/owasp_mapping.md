# OWASP Mapping & Remediation Notes

Scope: Authorized local DVWA lab testing (`http://127.0.0.1:42001`), runtime `PHPSESSID` only, zero hardcoded credentials.

| Module | OWASP Focus | Signals Checked | Manual Verification Required | Core Remediation |
|---|---|---|---|---|
| `headers` | A05:2021 Security Misconfiguration | Missing `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `HSTS` | Confirm whether proxy/edge layers set headers on authenticated routes | Emit strict response headers and enforce HTTPS at reverse-proxy/app layers |
| `sqli` | A03:2021 Injection | HTTP 500+ responses and DB/SQL error strings (`SIGNAL` vs. `CLEAN`) | Confirm `Low` vs. `Impossible` query behavior and blind/second-order paths | Use parameterized queries / prepared statements; suppress verbose DB errors |
| `xss` | A03:2021 Injection (Reflected XSS) | Raw canary reflection (`SIGNAL`), HTML-encoded reflection (`ENCODED`), or absence (`CLEAN`) | Inspect execution context (HTML body, attribute, JS, DOM) in browser | Context-aware output encoding plus a defense-in-depth `Content-Security-Policy` |
| `csrf` | A01:2021 Broken Access Control / CSRF | Hidden token field presence (`user_token` / `csrf_token` -> `PRESENT` vs. `MISSING`) | Confirm server-side token validation, single-use/rotation, and `SameSite` cookies | Enforce anti-CSRF tokens on state-changing requests + `SameSite=Lax/Strict` |
