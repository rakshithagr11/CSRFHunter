"""Record the traffic while YOU browse an app by hand.
    python scanner/capture_manual.py --url http://localhost:8081/login.php --out data/bwapp_capture.json
A Chromium window opens. Log in and click around (especially the forms you want to test).
When finished, come back to the terminal and press Enter."""
import argparse, json
from playwright.sync_api import Error as PlaywrightError, sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument("--url", required=True)
ap.add_argument("--out", required=True)
a = ap.parse_args()
requests_log, set_cookie_log = [], []

def hidden_fields_for(req):
    try:
        frame = req.frame
        if frame.is_detached():
            return [], "request frame is detached"
        names = frame.locator('input[type="hidden"][name]').evaluate_all(
            "(inputs) => inputs.map((input) => input.name)"
        )
        return names, None
    except PlaywrightError as exc:
        return [], str(exc)

def on_request(req):
    if req.resource_type not in ("document", "xhr", "fetch"):
        return
    try:
        headers = req.all_headers()
    except Exception:
        headers = dict(req.headers)
    hidden_fields, hidden_fields_error = hidden_fields_for(req)
    record = {"method": req.method, "url": req.url, "type": req.resource_type,
              "headers": headers, "post_data": req.post_data, "hidden_fields": hidden_fields}
    if hidden_fields_error:
        record["hidden_fields_error"] = hidden_fields_error
        print(f"  hidden-field evidence unavailable: {hidden_fields_error}")
    requests_log.append(record)
    print(f"  recorded #{len(requests_log):3d}: {req.method:5s} {req.url[:100]}")

def on_response(resp):
    try:
        values = resp.header_values("set-cookie")
    except Exception:
        values = []
    for v in values:
        set_cookie_log.append({"url": resp.url, "header": v})

with sync_playwright() as p:
    browser = p.chromium.launch(headless=False)
    ctx = browser.new_context()
    ctx.on("request", on_request)          # records every tab, not just the first
    ctx.on("response", on_response)
    ctx.new_page().goto(a.url)
    print("\nBrowse in the Chromium window. A line appears below for every page you open.")
    print("If you click something and no line appears, it is not being recorded.\n")
    input("When you are done, press Enter here (BEFORE closing the window)... ")
    cookies = ctx.cookies()
    browser.close()

json.dump({"requests": requests_log, "set_cookie": set_cookie_log, "cookies": cookies},
          open(a.out, "w", encoding="utf-8"), indent=1)
print(f"Recorded {len(requests_log)} requests -> {a.out}")
pages = sorted({r["url"].split("?")[0].rsplit("/", 1)[-1] for r in requests_log})
print("Distinct pages:", ", ".join(pages))
print("This file contains your session cookies. Do not share it.")