"""Audit bWAPP's password-change page.   python scanner/run_bwapp_audit.py --capture data/bwapp_capture2.json
bWAPP must be running on localhost:8081 (with its database installed)."""
import argparse
from audit import Target, audit_target
from bwapp_app import BwappApp

ap = argparse.ArgumentParser()
ap.add_argument("--capture", required=True)
ap.add_argument("--base", default="http://localhost:8081")
a = ap.parse_args()
app = BwappApp(a.capture, a.base)
try:
    app.reset()
    print("Login with the original password works:", app.restored())
    t = Target(name="bWAPP password change", method="GET", url=a.base + "/csrf_1.php",
               params=app.change_params(app.new_pw), same_origin=a.base, same_referer=a.base + "/csrf_1.php")
    res = audit_target(app, t)
    print(f"\nVERDICT: {res['verdict']}\n  {res['why']}\n")
    for k, v in res["results"].items():
        print(f"  {k:26s} accepted: {v}")
finally:
    app.reset()
    print("\nOriginal password restored:", app.restored())