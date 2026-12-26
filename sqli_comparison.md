# DVWA SQLi Before/After Triage

```text
=== SQLi Before/After Comparison ===
LOW: status=500, indicators=['server_error_on_malformed_input'], verdict=SIGNAL
IMPOSSIBLE: status=200, indicators=[], verdict=CLEAN

Remediation check: Behavior changed between Low and Impossible (verify manually).
OWASP hint: A03 Injection — use parameterized queries/prepared statements and avoid leaking DB/server errors.
```

## Optional AI Triage Summary

AI summary skipped (OPENAI_API_KEY not set — ran offline rule-based triage).
