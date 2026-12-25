from pathlib import Path
from typing import Any

def write_markdown_report(report: dict[str, Any], out_path: Path) -> None:
    lines = [
        "# DVWA VAPT Toolkit — Automated Scan Summary",
        "",
        f"- **Timestamp (UTC):** `{report['timestamp_utc']}`",
        f"- **Target:** `{report['target']}`",
        f"- **Security Level:** `{report['security_level']}`",
        "",
    ]

    for finding in report.get("findings", []):
        mod = finding.get("module", "unknown")
        lines.append(f"## Module: `{mod}`")
        lines.append("")

        if mod == "headers":
            lines.append(f"- HTTP Status: `{finding.get('status_code')}`")
            missing = finding.get("missing_headers", [])
            lines.append(f"- Missing Headers ({len(missing)}): {', '.join(missing) if missing else 'None'}")
        elif mod == "sqli":
            for row in finding.get("results", []):
                lines.append(f"- Payload `{row['payload']}` → `{row['state']}` (HTTP {row['status_code']})")
        elif mod == "xss_reflected":
            for row in finding.get("results", []):
                lines.append(f"- Canary `{row['canary']}` → `{row['state']}` (HTTP {row['status_code']})")

        if finding.get("verification_note"):
            lines.append(f"- *Note:* {finding['verification_note']}")
        lines.append("")

    out_path.write_text("\n".join(lines), encoding="utf-8")
cat << 'EOF' > ~/dvwa-vapt-toolkit/toolkit/report.py
from pathlib import Path
from typing import Any

def write_markdown_report(report: dict[str, Any], out_path: Path) -> None:
    lines = [
        "# DVWA VAPT Toolkit — Automated Scan Summary",
        "",
        f"- **Timestamp (UTC):** `{report['timestamp_utc']}`",
        f"- **Target:** `{report['target']}`",
        f"- **Security Level:** `{report['security_level']}`",
        "",
    ]

    for finding in report.get("findings", []):
        mod = finding.get("module", "unknown")
        lines.append(f"## Module: `{mod}`")
        lines.append("")

        if mod == "headers":
            lines.append(f"- HTTP Status: `{finding.get('status_code')}`")
            missing = finding.get("missing_headers", [])
            lines.append(f"- Missing Headers ({len(missing)}): {', '.join(missing) if missing else 'None'}")
        elif mod == "sqli":
            for row in finding.get("results", []):
                lines.append(f"- Payload `{row['payload']}` -> `{row['state']}` (HTTP {row['status_code']})")
        elif mod == "xss_reflected":
            for row in finding.get("results", []):
                lines.append(f"- Canary `{row['canary']}` -> `{row['state']}` (HTTP {row['status_code']})")
        elif mod == "csrf":
            lines.append(
                f"- Token status on `{finding.get('path')}`: `{finding.get('state')}` "
                f"(HTTP {finding.get('status_code')})"
            )

        if finding.get("verification_note"):
            lines.append(f"- *Note:* {finding['verification_note']}")
        lines.append("")

    out_path.write_text("\n".join(lines), encoding="utf-8")
