"""Show the structure of the key bWAPP requests. Secret-looking values are hidden.
    python scanner/inspect_bwapp.py --capture data/bwapp_capture2.json"""
import argparse, json
from urllib.parse import urlsplit, parse_qs
from audit import parse_set_cookie

SHOW = {"form", "security_level", "action", "bug", "form_bug"}      # values that are not secret
ap = argparse.ArgumentParser(); ap.add_argument("--capture", required=True)
d = json.load(open(ap.parse_args().capture, encoding="utf-8"))

def view(params):
    return {k: (",".join(v) if k in SHOW else "***") for k, v in params.items()}

print("KEY REQUESTS (values hidden except non-secret fields)\n")
for r in d["requests"]:
    p = urlsplit(r["url"]); page = p.path.rsplit("/", 1)[-1]
    if page not in ("login.php", "csrf_1.php", "csrf_2.php", "csrf_3.php"):
        continue
    params = parse_qs(p.query, keep_blank_values=True)
    if r["method"] == "POST" and r.get("post_data"):
        params.update(parse_qs(r["post_data"], keep_blank_values=True))
    if not params:
        continue
    h = r["headers"]
    print(f"{r['method']:5s} {page:12s} content-type={h.get('content-type', '-')}")
    print(f"      params : {view(params)}")
    print(f"      origin : {h.get('origin', '-')} | referer: {h.get('referer', '-')}")
print("\nSET-COOKIE FLAGS (raw headers, values hidden)")
seen = set()
for sc in d.get("set_cookie", []):
    f = parse_set_cookie(sc["header"])
    key = (f["name"], f["samesite"], f["secure"], f["httponly"])
    if key not in seen:
        seen.add(key)
        print(f"  {f['name']:16s} SameSite={'not set' if f['samesite'] is None else f['samesite']}  Secure={f['secure']}  HttpOnly={f['httponly']}")