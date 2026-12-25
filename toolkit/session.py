import getpass
import requests
from urllib.parse import urljoin

DEFAULT_TIMEOUT = 10

class DVWASession:
    def __init__(self, base_url: str, security_level: str = "low"):
        self.base_url = base_url.rstrip("/")
        self.security_level = security_level
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "DVWA-VAPT-Toolkit/1.0 (Authorized Lab Testing)"
        })

    def prompt_credentials(self):
        """Prompts for PHPSESSID at runtime; never stored to disk."""
        print("\n[!] Runtime authentication required (input is hidden).")
        phpsessid = getpass.getpass("Enter active PHPSESSID: ").strip()
        if not phpsessid:
            raise ValueError("PHPSESSID cannot be empty.")

        self.session.cookies.set("PHPSESSID", phpsessid)
        self.session.cookies.set("security", self.security_level)

    def get(self, path: str, **kwargs):
        url = urljoin(self.base_url + "/", path.lstrip("/"))
        kwargs.setdefault("timeout", DEFAULT_TIMEOUT)
        kwargs.setdefault("allow_redirects", False)
        return self.session.get(url, **kwargs)

    def check_auth(self) -> bool:
        """Verifies the session is valid and not redirecting to login.php."""
        try:
            resp = self.get("index.php")
            if resp.status_code == 200 and "login.php" not in resp.text.lower():
                return True
            if resp.status_code in (301, 302) and "login.php" in resp.headers.get("Location", ""):
                return False
            return False
        except requests.RequestException as e:
            print(f"[!] Connection error: {e}")
            return False
