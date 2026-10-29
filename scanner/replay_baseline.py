import re
import requests

BASE = "http://localhost:8080"
USER, PW = "admin", "password"
NEW_PW = "Replay#12345"
CSRF_PATH = "/vulnerabilities/csrf/"

def login(user, pw):
    """Log in with plain HTTP; returns (session, success)."""
    s = requests.Session()
    s.cookies.set("security", "low")
    page = s.get(BASE + "/login.php")
    m = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)['\"]", page.text)
    token = m.group(1) if m else ""
    r = s.post(BASE + "/login.php", allow_redirects=True,
               data={"username": user, "password": pw, "Login": "Login", "user_token": token})
    return s, ("logout.php" in r.text)

def change_password(session, newpw, headers=None):
    return session.get(BASE + CSRF_PATH, headers=headers or {}, allow_redirects=False,
                       params={"password_new": newpw, "password_conf": newpw, "Change": "Change"})

def password_is(pw):
    """The oracle: can we log in with this password?"""
    return login(USER, pw)[1]

def restore():
    """Put the admin password back to the original."""
    if not password_is(PW):
        s, ok = login(USER, NEW_PW)
        if ok:
            change_password(s, PW)
    print("Password restored:", password_is(PW))

def experiment(name, session, headers=None):
    r = change_password(session, NEW_PW, headers)
    accepted = password_is(NEW_PW)
    print(f"{name:42s} HTTP {r.status_code}   password actually changed: {accepted}")
    restore_quiet()
    return accepted

def restore_quiet():
    if password_is(PW):
        return
    s, ok = login(USER, NEW_PW)
    if ok:
        change_password(s, PW)

try:
    s, ok = login(USER, PW)
    print("Alice login OK:", ok)
    if not ok:
        raise SystemExit("Could not log in as admin. Is DVWA running and the database created?")

    print()
    experiment("1. control: valid session, normal request", s)

    s, _ = login(USER, PW)
    experiment("2. no session (not logged in)", requests.Session())

    s, _ = login(USER, PW)
    experiment("3. foreign Origin + Referer (evil.test)", s,
               {"Origin": "http://evil.test", "Referer": "http://evil.test/attack.html"})

    s, _ = login(USER, PW)
    experiment("4. no Referer header at all", s)
finally:
    print()
    restore()