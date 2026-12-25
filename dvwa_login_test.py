import re
import requests

base = "http://127.0.0.1:42001"
s = requests.Session()
s.cookies.set("security", "low", domain="127.0.0.1")

login_page = s.get(f"{base}/login.php", timeout=5)
match = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)['\"]", login_page.text)
token = match.group(1) if match else ""

resp = s.post(
    f"{base}/login.php",
    data={"username": "admin", "password": "password", "Login": "Login", "user_token": token},
    allow_redirects=True,
    timeout=5,
)

print("Final URL:", resp.url)
print("Logged in:", "login.php" not in resp.url)
print("Cookies:", s.cookies.get_dict())
