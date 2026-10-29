"""Audit bWAPP's Transfer Amount page.   python scanner/run_bwapp_transfer_audit.py --capture data/bwapp_capture2.json
bWAPP must be running on localhost:8081. Each test transfers 1 EUR, so about 5 EUR is spent in total."""
import argparse
from audit import Target, audit_target
from bwapp_app import BwappTransfer

ap = argparse.ArgumentParser()
ap.add_argument("--capture", required=True)
ap.add_argument("--base", default="http://localhost:8081")
a = ap.parse_args()
app = BwappTransfer(a.capture, a.base)
t = Target(name="bWAPP transfer", method="GET", url=a.base + "/csrf_2.php", params=app.transfer_params("1"),
           same_origin=a.base, same_referer=a.base + "/csrf_2.php")
res = audit_target(app, t)
print(f"\nVERDICT: {res['verdict']}\n  {res['why']}\n")
for k, v in res["results"].items():
    print(f"  {k:26s} accepted: {v}")
print("\nNote: bWAPP keeps the balance per login session, so no money is really spent across runs.")