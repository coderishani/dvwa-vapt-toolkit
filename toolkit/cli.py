import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from toolkit.modules.csrf import run_csrf_check
from toolkit.modules.headers import audit_headers
from toolkit.modules.sqli import run_sqli_check
from toolkit.modules.xss import run_xss_check
from toolkit.report import write_markdown_report
from toolkit.session import DVWASession

def parse_args():
    parser = argparse.ArgumentParser(
        description="DVWA VAPT Toolkit - Modular Security Assessment CLI"
    )
    parser.add_argument(
        "--target",
        default="http://127.0.0.1:42001",
        help="Target DVWA base URL (default: http://127.0.0.1:42001)",
    )
    parser.add_argument(
        "--security",
        choices=["low", "medium", "high", "impossible"],
        default="low",
        help="DVWA security level cookie to send (default: low)",
    )
    parser.add_argument(
        "--modules",
        default="headers,sqli,xss,csrf",
        help="Comma-separated modules to run: headers, sqli, xss, csrf",
    )
    parser.add_argument(
        "--output-dir",
        default="evidence",
        help="Directory for sanitized scan artifacts (default: evidence)",
    )
    return parser.parse_args()

def main():
    args = parse_args()
    modules = [m.strip().lower() for m in args.modules.split(",") if m.strip()]

    print(f"[*] Target:   {args.target}")
    print(f"[*] Security: {args.security}")
    print(f"[*] Modules:  {', '.join(modules)}")

    client = DVWASession(args.target, security_level=args.security)

    auth_required = any(m in ("sqli", "xss", "csrf") for m in modules)
    if auth_required:
        try:
            client.prompt_credentials()
        except ValueError as e:
            print(f"[!] Error: {e}")
            sys.exit(1)
        if not client.check_auth():
            print("[!] Authentication failed or DVWA unreachable. Check PHPSESSID and target URL.")
            sys.exit(2)
        print("[+] Session verified.")

    report = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "target": args.target,
        "security_level": args.security,
        "findings": [],
    }

    for mod in modules:
        if mod == "headers":
            finding = audit_headers(client)
            report["findings"].append(finding)
            print(f"[+] headers: HTTP {finding['status_code']} | missing {len(finding['missing_headers'])} headers")
        elif mod == "sqli":
            finding = run_sqli_check(client)
            report["findings"].append(finding)
            signals = sum(1 for r in finding["results"] if r["state"] == "SIGNAL")
            print(f"[+] sqli: {len(finding['results'])} probes | {signals} SIGNAL")
        elif mod == "xss":
            finding = run_xss_check(client)
            report["findings"].append(finding)
            signals = sum(1 for r in finding["results"] if r["state"] == "SIGNAL")
            print(f"[+] xss: {len(finding['results'])} canaries | {signals} SIGNAL")
        elif mod == "csrf":
            finding = run_csrf_check(client)
            report["findings"].append(finding)
            print(f"[+] csrf: {finding['state']} | HTTP {finding['status_code']}")
        else:
            print(f"[!] Module '{mod}' not yet implemented.")

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_file = out_dir / f"scan_{args.security}_{stamp}.json"
    md_file = out_dir / f"scan_{args.security}_{stamp}.md"

    json_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    write_markdown_report(report, md_file)
    print(f"[+] Saved sanitized JSON: {json_file}")
    print(f"[+] Saved Markdown summary: {md_file}")

if __name__ == "__main__":
    main()
