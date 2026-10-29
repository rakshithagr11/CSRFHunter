"""A tiny web app with switchable CSRF defenses, so the auditor has known ground truth.
MODES: none | referer | token | token_ignored | token_unbound
Options: method (GET/POST), token_name, body ("form" or "json", POST only), samesite cookie attribute.
The state-changing endpoint is /change."""
import re, secrets, threading
import requests
from flask import Flask, request, make_response, abort
from werkzeug.serving import make_server

NEW_PW = "Changed#1"
ORIGINAL = {"alice": "a-pass", "bob": "b-pass"}

def make_flask(mode, method, token_name="user_token", body="form", samesite=None,
               hidden_token=True, extra_hidden_fields=None, include_token_field=True):
    app = Flask(__name__)
    users = dict(ORIGINAL)
    sessions, tokens, issued = {}, {}, set()
    base = {"url": ""}
    extra_hidden_fields = extra_hidden_fields or {}

    def current_user():
        return sessions.get(request.cookies.get("sid"))

    def value(name):
        if mode == "custom_header" and name == token_name:
            return request.headers.get("X-CSRF-Token")
        if method == "POST" and body == "json":
            data = request.get_json(silent=True) or {}
            return data.get(name)
        return request.values.get(name)

    @app.post("/login")
    def login():
        u, p = request.form.get("user"), request.form.get("pw")
        if users.get(u) != p:
            abort(401)
        sid = secrets.token_hex(8)
        sessions[sid] = u
        resp = make_response("ok")
        cookie = f"sid={sid}; Path=/" + (f"; SameSite={samesite}" if samesite else "")
        resp.headers.add("Set-Cookie", cookie)
        return resp

    @app.get("/form")
    def form():
        if not current_user():
            abort(401)
        sid = request.cookies.get("sid")
        user = current_user()
        if mode == "token_static":
            tokens[sid] = "shared-static-token"
        elif mode == "token_short":
            tokens[sid] = "alice1" if user == "alice" else "bob222"
        elif mode == "token_low_entropy":
            tokens[sid] = "1111" if user == "alice" else "2222"
        else:
            tokens[sid] = secrets.token_hex(16)
        issued.add(tokens[sid])
        if mode == "custom_header":
            return f'<meta name="csrf-token" content="{tokens[sid]}"><form></form>'
        input_type = "hidden" if hidden_token else "text"
        extra_inputs = "".join(
            f'<input type="hidden" name="{name}" value="{field_value}">'
            for name, field_value in extra_hidden_fields.items()
        )
        token_input = (
            f'<input type="{input_type}" name="{token_name}" value="{tokens[sid]}">'
            if include_token_field else ""
        )
        return f"<form>{token_input}{extra_inputs}</form>"

    def change():
        user = current_user()
        if not user:
            abort(401)
        if mode == "referer":
            if not request.headers.get("Referer", "").startswith(base["url"] + "/"):
                abort(403)
        elif mode == "token":
            sent = value(token_name)
            if not sent or sent != tokens.get(request.cookies.get("sid")):
                abort(403)
        elif mode in ("token", "token_static", "token_rotating", "token_short",
                      "token_low_entropy", "custom_header"):
            sent = value(token_name)
            expected_token = (
                "shared-static-token" if mode == "token_static"
                else tokens.get(request.cookies.get("sid"))
            )
            if not sent or sent != expected_token:
                abort(403)
            if mode == "token_rotating":
                tokens.pop(request.cookies.get("sid"), None)
        elif mode == "token_unbound":
            if value(token_name) not in issued:
                abort(403)
        elif mode == "origin_absent_allow":
            origin = request.headers.get("Origin")
            if origin and origin != base["url"]:
                abort(403)
        elif mode == "referer_substring":
            if "target.test" not in request.headers.get("Referer", ""):
                abort(403)
        users[user] = value("new_pw") or users[user]
        return "changed"

    app.add_url_rule("/change", "change", change, methods=[method])

    @app.get("/_reset")
    def reset():
        users.update(ORIGINAL)
        return "reset"

    @app.get("/_pw_is")
    def pw_is():
        return "yes" if users.get(request.args["user"]) == request.args["pw"] else "no"

    return app, base

class Testbed:
    """Runs the app in a thread and exposes the adapter interface used by audit.py."""
    def __init__(self, mode, method, port, token_name="user_token", body="form", samesite=None,
                 hidden_token=True, extra_hidden_fields=None, include_token_field=True):
        self.app, base = make_flask(
            mode, method, token_name, body, samesite, hidden_token, extra_hidden_fields,
            include_token_field,
        )
        self.url = f"http://127.0.0.1:{port}"
        base["url"] = self.url
        self.token_name = token_name
        self.server = make_server("127.0.0.1", port, self.app)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.mode, self.method = mode, method

    def stop(self):
        self.server.shutdown()

    def login(self, user):
        s = requests.Session()
        s.post(self.url + "/login", data={"user": user, "pw": ORIGINAL[user]}).raise_for_status()
        return s

    def fetch_token(self, session):
        if self.mode == "custom_header":
            page = session.get(self.url + "/form")
            match = re.search(r'<meta name="csrf-token" content="([^"]+)"', page.text)
            return match.group(1) if match else None
        pat = r'name="%s" value="([^"]+)"' % re.escape(self.token_name)
        m = re.search(pat, session.get(self.url + "/form").text)
        return m.group(1) if m else None

    def capture_form(self, user):
        """Return form values and hidden-field names from one authenticated account."""
        response = self.login(user).get(self.url + "/form")
        response.raise_for_status()
        params, hidden_fields = {}, []
        for tag in re.findall(r"<input\b[^>]*>", response.text, flags=re.IGNORECASE):
            attrs = dict(re.findall(r'([\w-]+)="([^"]*)"', tag))
            name = attrs.get("name")
            if name is None:
                continue
            params[name] = attrs.get("value", "")
            if attrs.get("type", "").lower() == "hidden":
                hidden_fields.append(name)
        header_tokens = {}
        match = re.search(r'<meta name="csrf-token" content="([^"]+)"', response.text)
        if match:
            header_tokens["X-CSRF-Token"] = match.group(1)
        return {"params": params, "hidden_fields": hidden_fields, "headers": header_tokens}

    def state_changed(self):
        return requests.get(self.url + "/_pw_is", params={"user": "alice", "pw": NEW_PW}).text == "yes"

    def reset(self):
        requests.get(self.url + "/_reset")