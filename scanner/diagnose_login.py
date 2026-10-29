import re
import requests

BASE = "http://localhost:8080"

def title_of(html):
    m = re.search(r"<title>(.*?)</title>", html, re.S | re.I)
    return (m.group(1).strip() if m else "(no title)")[:80]

def try_login(user, pw):
    print(f"\n--- trying {user} ---")
    s = requests.Session()
    s.cookies.set("security", "low")
    r = s.get(BASE + "/login.php", allow_redirects=False)
    print("GET /login.php  status:", r.status_code, "| redirect to:", r.headers.get("Location"))
    print("page title:", title_of(r.text))
    m = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)['\"]", r.text)
    print("token found:", bool(m), "| cookies received:", [c.name for c in s.cookies])
    if r.status_code in (301, 302, 303):
        print("The login page redirected away. Follow it by hand in the browser.")
        return
    token = m.group(1) if m else ""
    r2 = s.post(BASE + "/login.php", allow_redirects=False,
                data={"username": user, "password": pw, "Login": "Login", "user_token": token})
    print("POST /login.php status:", r2.status_code, "| redirect to:", r2.headers.get("Location"))
    r3 = s.get(BASE + "/index.php", allow_redirects=False)
    print("GET /index.php  status:", r3.status_code, "| redirect to:", r3.headers.get("Location"),
          "| has logout link:", "logout.php" in r3.text)

try_login("admin", "password")
try_login("gordonb", "abc123")