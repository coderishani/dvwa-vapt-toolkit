import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from toolkit.modules.csrf import run_csrf_check
from toolkit.modules.headers import audit_headers
from toolkit.modules.sqli import run_sqli_check
from toolkit.modules.xss import run_xss_check
from toolkit.report import write_markdown_report


def _fake_response(status_code: int = 200, text: str = "", headers: dict | None = None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    resp.headers = headers or {}
    return resp


class TestModulesOffline(unittest.TestCase):
    def test_headers_detects_missing_and_present(self):
        client = MagicMock()
        client.get.return_value = _fake_response(
            200,
            headers={"X-Content-Type-Options": "nosniff"},
        )
        finding = audit_headers(client)
        self.assertEqual(finding["present_headers"], {"X-Content-Type-Options": "nosniff"})
        self.assertIn("Content-Security-Policy", finding["missing_headers"])

    def test_sqli_low_signal_vs_impossible_clean(self):
        client_low = MagicMock()
        client_low.security_level = "low"
        client_low.get.side_effect = [
            _fake_response(200, "ID: 1"),
            _fake_response(500, "You have an error in your SQL syntax"),
        ]
        low_finding = run_sqli_check(client_low)
        self.assertEqual([r["state"] for r in low_finding["results"]], ["CLEAN", "SIGNAL"])

        client_imp = MagicMock()
        client_imp.security_level = "impossible"
        client_imp.get.return_value = _fake_response(200, "First name: admin")
        imp_finding = run_sqli_check(client_imp)
        self.assertTrue(all(r["state"] == "CLEAN" for r in imp_finding["results"]))

    def test_xss_signal_and_encoded_states(self):
        client = MagicMock()
        client.security_level = "low"
        client.get.side_effect = [
            _fake_response(200, "Hello dvwa_xss_canary_01"),
            _fake_response(200, "Hello dvwa&quot;xss&#x27;canary&lt;02&gt;"),
        ]
        finding = run_xss_check(client)
        self.assertEqual(finding["results"][0]["state"], "SIGNAL")
        self.assertEqual(finding["results"][1]["state"], "ENCODED")

    def test_csrf_missing_vs_present_and_report(self):
        client_missing = MagicMock()
        client_missing.security_level = "low"
        client_missing.get.return_value = _fake_response(200, "<form><input name='password_new'></form>")
        missing = run_csrf_check(client_missing)
        self.assertEqual(missing["state"], "MISSING")
        self.assertFalse(missing["token_present"])

        client_present = MagicMock()
        client_present.security_level = "impossible"
        client_present.get.return_value = _fake_response(
            200,
            "<form><input type='hidden' name='user_token' value='abc123'></form>",
        )
        present = run_csrf_check(client_present)
        self.assertEqual(present["state"], "PRESENT")
        self.assertTrue(present["token_present"])

        report = {
            "timestamp_utc": "2026-12-25T15:00:00Z",
            "target": "http://127.0.0.1:42001",
            "security_level": "impossible",
            "findings": [present],
        }
        with tempfile.TemporaryDirectory() as tmp:
            out_md = Path(tmp) / "summary.md"
            write_markdown_report(report, out_md)
            content = out_md.read_text(encoding="utf-8")
            self.assertIn("Module: `csrf`", content)
            self.assertIn("`PRESENT`", content)


if __name__ == "__main__":
    unittest.main()
