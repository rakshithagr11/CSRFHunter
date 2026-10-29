"""A MOCK that imitates what we observed of bWAPP's login and password change. Not the real bWAPP."""
import secrets, threading
from flask import Flask, request, redirect, make_response
from werkzeug.serving import make_server

def make(mode):
    app, users, sessions, bal = Flask(__name__), {"bee": "bug"}, {}, {}
    base = {"url": ""}
    @app.route("/login.php", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            u, p = request.form.get("login"), request.form.get("password")
            if users.get(u) == p and request.form.get("form") == "submit":
                sid = secrets.token_hex(8); sessions[sid] = u; bal[sid] = 1000
                resp = redirect("/portal.php"); resp.set_cookie("PHPSESSID", sid); return resp
            return "<form>login</form><p>Invalid credentials or user not activated!</p>"
        return "<form>login</form>"
    @app.get("/portal.php")
    def portal():
        return "portal" if request.cookies.get("PHPSESSID") in sessions else redirect("/login.php")
    @app.get("/csrf_1.php")
    def csrf():
        u = sessions.get(request.cookies.get("PHPSESSID"))
        if not u:
            return redirect("/login.php")
        if mode == "referer" and not request.headers.get("Referer", "").startswith(base["url"] + "/"):
            return "blocked", 403
        if request.args.get("action") == "change" and request.args.get("password_new") == request.args.get("password_conf"):
            users[u] = request.args["password_new"]; return "changed"
        return "form"
    @app.get("/csrf_2.php")
    def transfer():
        u = sessions.get(request.cookies.get("PHPSESSID"))
        if not u:
            return redirect("/login.php")
        if mode == "referer" and not request.headers.get("Referer", "").startswith(base["url"] + "/"):
            return "blocked", 403
        sid = request.cookies.get("PHPSESSID")
        if request.args.get("action") == "transfer" and request.args.get("amount"):
            bal[sid] -= int(request.args["amount"])
        return f"<p>Amount on your account: {bal[sid]} EUR </p>"
    return app, base

class Mock:
    def __init__(self, mode, port):
        self.app, base = make(mode); self.url = f"http://127.0.0.1:{port}"; base["url"] = self.url
        self.srv = make_server("127.0.0.1", port, self.app)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
    def stop(self): self.srv.shutdown()