"""bWAPP adapter for the auditor. It learns the login and password-change request shapes from YOUR capture
file, so it does not rely on remembered form values."""
import json
import html
import re
import secrets
from urllib.parse import urlsplit, parse_qs
import requests

FAIL_TEXT = "Invalid credentials"          # what bWAPP shows after a failed login (observed by the user)

class BwappApp:
    def __init__(self, capture_path, base="http://localhost:8081", user="bee", pw="bug", new_pw="Replay#12345"):
        self.base, self.user, self.pw, self.new_pw = base, user, pw, new_pw
        with open(capture_path, encoding="utf-8") as file:
            d = json.load(file)
        self.login_fixed, self.change_fixed, self.secret_fixed = None, None, None
        for r in d["requests"]:
            p = urlsplit(r["url"]); page = p.path.rsplit("/", 1)[-1]
            params = parse_qs(p.query, keep_blank_values=True)
            if r["method"] == "POST" and r.get("post_data"):
                params.update(parse_qs(r["post_data"], keep_blank_values=True))
            if page == "login.php" and r["method"] == "POST" and "login" in params and self.login_fixed is None:
                self.login_fixed = {k: v[0] for k, v in params.items() if k not in ("login", "password")}
            if page == "csrf_1.php" and "password_new" in params and self.change_fixed is None:
                self.change_fixed = {k: v[0] for k, v in params.items()
                                     if k not in ("password_new", "password_conf")}
            if (page == "csrf_3.php" and r["method"] == "POST"
                    and "secret" in params and self.secret_fixed is None):
                self.secret_fixed = {
                    k: v[0] for k, v in params.items() if k != "secret"
                }
        if self.login_fixed is None:
            raise SystemExit("The capture has no bWAPP login POST.")

    def _login(self, user, pw):
        s = requests.Session()
        data = dict(self.login_fixed, login=user, password=pw)
        r = s.post(self.base + "/login.php", data=data, allow_redirects=True)
        ok = FAIL_TEXT not in r.text and r.url.split("?")[0].endswith("portal.php")
        return s, ok

    # ----- adapter interface used by audit.py -----
    def login(self, user):
        if user != "alice":
            raise NotImplementedError("bWAPP adapter has one test account; 'other user' tests are not available.")
        s, ok = self._login(self.user, self.pw)
        assert ok, "bWAPP login failed"
        return s

    def fetch_token(self, session):
        return None                      # no anti-CSRF token is looked for on this app

    def state_changed(self):
        return self._login(self.user, self.new_pw)[1]
    def replay_state_before(self, session, target):
        desired_password = target.params.get("password_new")
        return self._login(self.user, desired_password)[1] if desired_password else None
    def replay_state_changed(self, session, target, baseline):
        desired_password = target.params.get("password_new")
        if not desired_password or baseline is not False:
            return None
        return self._login(self.user, desired_password)[1]

    def change_params(self, pw):
        if self.change_fixed is None:
            raise SystemExit("The capture has no csrf_1.php password-change request.")
        return dict(self.change_fixed, password_new=pw, password_conf=pw)

    def reset(self):
        if self._login(self.user, self.pw)[1]:
            return
        s, ok = self._login(self.user, self.new_pw)
        if ok:
            s.get(self.base + "/csrf_1.php", params=self.change_params(self.pw), allow_redirects=False,
                  headers={"Referer": self.base + "/csrf_1.php"})     # a legitimate-looking request

    def restored(self):
        return self._login(self.user, self.pw)[1]


import re

class BwappTransfer(BwappApp):
    """Adapter for bWAPP's Transfer Amount page (csrf_2.php). The oracle is the balance on the page:
    a request 'worked' if the balance is lower than it was before the request."""
    BAL = re.compile(r"Amount on your account:\s*(?:<[^>]+>\s*)*(-?[\d.,]+)", re.I)

    def __init__(self, capture_path, base="http://localhost:8081", **kw):
        super().__init__(capture_path, base, **kw)
        with open(capture_path, encoding="utf-8") as file:
            d = json.load(file)
        self.transfer_fixed = None
        for r in d["requests"]:
            p = urlsplit(r["url"])
            params = parse_qs(p.query, keep_blank_values=True)
            if p.path.endswith("csrf_2.php") and params.get("action") == ["transfer"]:
                self.transfer_fixed = {k: v[0] for k, v in params.items() if k != "amount"}
                break
        if self.transfer_fixed is None:
            raise SystemExit("The capture has no csrf_2.php transfer request.")
        self.baseline = None

    def transfer_params(self, amount="1"):
        return dict(self.transfer_fixed, amount=amount)

    def balance(self, session=None):
        s = session or self._login(self.user, self.pw)[0]
        page = s.get(self.base + "/csrf_2.php", headers={"Referer": self.base + "/csrf_2.php"})
        m = self.BAL.search(page.text)
        if not m:
            raise RuntimeError("Could not find 'Amount on your account' on the transfer page.")
        return float(m.group(1).replace(",", ""))

    # ----- adapter interface -----
    # The balance lives in the login SESSION (each new login starts again at 1000), so the oracle must read
    # it in the same session that sent the request.
    def login(self, user):
        s = super().login(user)
        self._session = s
        self._baseline = self.balance(s)
        return s

    def reset(self):
        pass                                 # nothing to undo: every login starts with a fresh balance

    def state_changed(self):
        return self.balance(self._session) < self._baseline

    def replay_state_before(self, session, target):
        return self.balance(session)

    def replay_state_changed(self, session, target, baseline):
        if baseline is None:
            return None
        return self.balance(session) < baseline

    def restored(self):
        return True


class BwappSecret(BwappApp):
    """Audit bWAPP secret changes using the read-only secret.php state oracle."""

    def __init__(self, capture_path, base="http://localhost:8081", **kw):
        super().__init__(capture_path, base, **kw)
        if self.secret_fixed is None:
            raise SystemExit("The capture has no csrf_3.php secret-change POST.")
        self.original_secret = None
        self._session = None
        self.new_secret = "CSRFHunter-" + secrets.token_urlsafe(12)

    def secret(self, session):
        response = session.get(self.base + "/secret.php")
        response.raise_for_status()
        match = re.search(r"Your secret:\s*(.*)", response.text)
        if not match:
            raise RuntimeError("Could not read the authenticated user's secret from secret.php.")
        return html.unescape(match.group(1).strip())

    def secret_params(self, value):
        return dict(self.secret_fixed, secret=value)

    def login(self, user):
        session = super().login(user)
        self._session = session
        if self.original_secret is None:
            self.original_secret = self.secret(session)
        return session

    def state_changed(self):
        return self.secret(self._session) != self.original_secret

    def reset(self):
        if self.original_secret is None:
            return
        session, _ = self._login(self.user, self.pw)
        if self.secret(session) == self.original_secret:
            return
        session.post(
            self.base + "/csrf_3.php",
            data=self.secret_params(self.original_secret),
            allow_redirects=False,
            headers={"Referer": self.base + "/csrf_3.php"},
        )
        if self.secret(session) != self.original_secret:
            raise RuntimeError("Could not restore the original bWAPP secret.")

    def restored(self):
        session, ok = self._login(self.user, self.pw)
        return ok and self.secret(session) == self.original_secret