import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "testbed"))
from audit import Target, audit_target, parse_set_cookie, exploit_note
from testbed_app import Testbed, NEW_PW
import requests

EXPECTED = {"none": "NO_SERVER_PROTECTION", "referer": "HEADER_CHECK_ONLY",
            "token": "TOKEN_PROTECTED", "token_ignored": "WEAK_TOKEN",
            "token_unbound": "WEAK_TOKEN"}
port, ok_all = 5050, True
for method in ("GET", "POST"):
    print(f"\n######## endpoint method: {method}")
    for mode, expected in EXPECTED.items():
        port += 1
        tb = Testbed(mode, method, port)
        has_token = mode.startswith("token")
        t = Target(name=f"/change ({mode})", method=method, url=tb.url + "/change",
                   params={"new_pw": NEW_PW}, same_origin=tb.url, same_referer=tb.url + "/form",
                   token_param="user_token" if has_token else None)
        res = audit_target(tb, t)
        cookie = parse_set_cookie(requests.post(tb.url + "/login",
                  data={"user": "alice", "pw": "a-pass"}).headers["Set-Cookie"])
        ok = res["verdict"] == expected
        ok_all &= ok
        print(f"[{'PASS' if ok else 'FAIL'}] mode={mode:14s} verdict={res['verdict']:21s} expected={expected}")
        print("       ", res["why"])
        print("        cookie:", cookie, "->", exploit_note(res["verdict"], method, cookie["samesite"]))
        tb.stop()
print("\nALL MATCH GROUND TRUTH" if ok_all else "\nSOME VERDICTS WRONG")