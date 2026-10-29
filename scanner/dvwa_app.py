"""DVWA adapter for the auditor (shared by run_dvwa_audit.py and pipeline.py)."""
import re
import requests

APP = "http://localhost:8080"
CSRF = "/vulnerabilities/csrf/"
USER, PW, NEW_PW = "admin", "password", "Replay#12345"
BOB, BOB_PW = "gordonb", "abc123"
TOKEN_RE = re.compile(r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)['\"]")
LEVEL_RE = re.compile(r"security level[^a-z]{0,40}?(?:<[^>]*>\s*)*(low|medium|high|impossible)", re.I)
SAME = {"Referer": APP + CSRF}

def _login(user, pw):
    s = requests.Session()
    page = s.get(APP + "/login.php")
    m = TOKEN_RE.search(page.text)
    r = s.post(APP + "/login.php", allow_redirects=True,
               data={"username": user, "password": pw, "Login": "Login",
                     "user_token": m.group(1) if m else ""})
    return s, ("logout.php" in r.text)

def _level(s):
    m = LEVEL_RE.search(s.get(APP + "/security.php").text)
    return m.group(1).lower() if m else "unknown"

def _set_level(s, level):
    m = TOKEN_RE.search(s.get(APP + "/security.php").text)
    s.post(APP + "/security.php", allow_redirects=True,
           data={"security": level, "seclev_submit": "Submit",
                 "user_token": m.group(1) if m else ""})
    return _level(s)

class DvwaApp:
    def __init__(self, level):
        self.level = level
    def login(self, user):
        s, ok = _login(USER if user == "alice" else BOB, PW if user == "alice" else BOB_PW)
        assert ok, "login failed"
        got = _set_level(s, self.level)
        assert got == self.level, f"security level not applied (page says {got})"
        return s
    def fetch_token(self, session):
        m = TOKEN_RE.search(session.get(APP + CSRF).text)
        return m.group(1) if m else None
    def state_changed(self):
        return _login(USER, NEW_PW)[1]
    def replay_state_before(self, session, target):
        desired_password = target.params.get("password_new")
        return _login(USER, desired_password)[1] if desired_password else None
    def replay_state_changed(self, session, target, baseline):
        desired_password = target.params.get("password_new")
        if not desired_password or baseline is not False:
            return False
        return _login(USER, desired_password)[1]
    def reset(self):
        if _login(USER, PW)[1]:
            return
        s, ok = _login(USER, NEW_PW)
        if ok:
            _set_level(s, "low")
            s.get(APP + CSRF, allow_redirects=False, headers=SAME,
                  params={"password_new": PW, "password_conf": PW, "Change": "Change"})

def password_ok():
    return _login(USER, PW)[1]