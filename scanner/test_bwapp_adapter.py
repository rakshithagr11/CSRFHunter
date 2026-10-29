"""Tests the bWAPP adapter logic against a MOCK of bWAPP (no real bWAPP needed)."""
import json, os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "testbed"))
from audit import Target, audit_dual_account_replay, audit_target
from bwapp_app import BwappApp
from mock_bwapp import Mock

cap = {"requests": [
    {"method": "POST", "url": "http://localhost:8081/login.php", "headers": {},
     "post_data": "login=bee&password=bug&security_level=0&form=submit"},
    {"method": "GET", "url": "http://localhost:8081/csrf_1.php?password_new=x&password_conf=x&action=change",
     "headers": {}, "post_data": None}], "set_cookie": []}
path = os.path.join(tempfile.mkdtemp(), "cap.json"); json.dump(cap, open(path, "w"))

ok_all, port = True, 5410
for mode, expected in (("none", "NO_SERVER_PROTECTION"), ("referer", "HEADER_CHECK_ONLY")):
    port += 1
    m = Mock(mode, port)
    app = BwappApp(path, m.url)
    app.reset()
    good_login = app.restored()
    bad_login = app._login("bee", "wrong-password")[1]
    t = Target(name="mock", method="GET", url=m.url + "/csrf_1.php", params=app.change_params(app.new_pw),
               same_origin=m.url, same_referer=m.url + "/csrf_1.php")
    res = audit_target(app, t)
    app.reset()
    ok = good_login and not bad_login and res["verdict"] == expected and app.restored()
    ok_all &= ok
    print(f"[{'PASS' if ok else 'FAIL'}] mock mode={mode:8s} login ok={good_login} wrong-password rejected={not bad_login} "
          f"verdict={res['verdict']} (expected {expected}) restored={app.restored()}")
    m.stop()

port += 1
m = Mock("none", port)
app = BwappApp(path, m.url)
bob_session = app.login("alice")
bob_path = os.path.join(os.path.dirname(path), "bob.json")
json.dump({"cookies": [{"name": c.name, "value": c.value} for c in bob_session.cookies]},
          open(bob_path, "w"))
t = Target(name="mock cross-account", method="GET", url=m.url + "/csrf_1.php",
           params=app.change_params(app.new_pw), same_origin=m.url,
           same_referer=m.url + "/csrf_1.php")
res = audit_dual_account_replay(
    {"method": "GET", "url": t.url}, "alice.json", bob_path, app=app, target=t
)
restored = app.restored()
cross_ok = res["verdict"] == "CROSS_ACCOUNT_EXECUTABLE" and restored
ok_all &= cross_ok
print(f"[{'PASS' if cross_ok else 'FAIL'}] cross-account state verified={res.get('state_changed')} "
      f"verdict={res['verdict']} restored={restored}")
m.stop()
print("\nADAPTER TEST", "PASSED" if ok_all else "FAILED")