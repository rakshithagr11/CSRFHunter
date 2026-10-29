"""Shows what bWAPP answers to replayed transfer requests.   python scanner/debug_transfer.py --capture data/bwapp_capture2.json
Spends at most about 22 EUR of the test balance."""
import argparse, re
from bwapp_app import BwappTransfer

ap = argparse.ArgumentParser()
ap.add_argument("--capture", required=True)
ap.add_argument("--base", default="http://localhost:8081")
a = ap.parse_args()
app = BwappTransfer(a.capture, a.base)
print("Parameter NAMES in the replayed request:", sorted(app.transfer_params("1")))
acct = app.transfer_fixed.get("account", "")

def snippet(html):
    text = re.sub(r"(?is)<(script|style).*?</\1>", " ", html)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text).replace(acct, "***") if acct else re.sub(r"\s+", " ", text)
    i = max(text.lower().find("transfer"), 0)
    return text[i:i + 300]

for label, headers in (("with Referer", {"Referer": a.base + "/csrf_2.php"}), ("no Referer/Origin", {})):
    for amount in ("1", "10"):
        s, ok = app._login(app.user, app.pw)
        before = app.balance(s)
        r = s.get(a.base + "/csrf_2.php", params=app.transfer_params(amount), headers=headers, allow_redirects=False)
        after = app.balance(s)
        print(f"\n[{label}, amount={amount}] status {r.status_code}, redirect: {r.headers.get('Location')}")
        print(f"   balance {before} -> {after}")
        print("   page says:", snippet(r.text))