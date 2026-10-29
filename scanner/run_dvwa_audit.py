"""Run the auditor against DVWA at Low / Medium / High. DVWA must be running on localhost:8080."""
from audit import Target, audit_target
from dvwa_app import DvwaApp, APP, CSRF, NEW_PW, password_ok

EXPECTED = {"low": "NO_SERVER_PROTECTION", "medium": "HEADER_CHECK_ONLY", "high": "TOKEN_PROTECTED"}
try:
    for level, expected in EXPECTED.items():
        app = DvwaApp(level)
        app.reset()
        probe = app.login("alice")
        has_token = app.fetch_token(probe) is not None
        t = Target(name=f"DVWA CSRF page ({level})", method="GET", url=APP + CSRF,
                   params={"password_new": NEW_PW, "password_conf": NEW_PW, "Change": "Change"},
                   same_origin=APP, same_referer=APP + CSRF,
                   token_param="user_token" if has_token else None)
        res = audit_target(app, t)
        print(f"\n=== DVWA {level}: verdict {res['verdict']} (my expectation from earlier tests: {expected})")
        print("   ", res["why"])
        for k, v in res["results"].items():
            print(f"      {k:26s} accepted: {v}")
finally:
    DvwaApp("low").reset()
    print("\nPassword restored:", password_ok())