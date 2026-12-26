# DVWA Web App VAPT Framework (Prototype)

A lightweight, beginner-friendly Python toolkit built against a **local DVWA lab** (`http://127.0.0.1:42001`) to demonstrate passive header auditing, controlled SQLi error/status probing, and before/after remediation verification.

> **Scope & Safety:** Strictly for authorized local lab testing (DVWA). Never run active probes against targets without explicit written permission. Session cookies (`PHPSESSID`) are prompted at runtime and never hardcoded or committed.

## What's Included
- `check_headers.py` — Passive security header baseline (`scan_low.json`).
- `run_sqli_check.py` / `grab_impossible.py` — Controlled SQLi probe capturing **Low** vs. **Impossible** snapshots (`sqli_low.json`, `sqli_impossible.json`).
- `triage_sqli.py` — Offline rule-based before/after comparison with OWASP A03 remediation hints.
- `build_report.py` — Generates a consolidated Markdown report (`vapt_report.md`).

## Key Result (DVWA SQLi Check)
- **LOW:** HTTP `500` (`server_error_on_malformed_input`) -> `SIGNAL`
- **IMPOSSIBLE:** HTTP `200` (no indicators) -> `CLEAN`

## Future Roadmap
- Add Reflected XSS (`vulnerabilities/xss_r/`) verification module.
- Add optional AI-assisted summary flag with offline fallback.

## Visual Proof

![SQLi Triage Output](docs/triage_output.png)
![VAPT Report Preview](docs/report_preview.png)
