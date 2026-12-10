"""Record the traffic while YOU browse an app by hand.
    python scanner/capture_manual.py --url http://localhost:8081/login.php --out data/bwapp_capture2.json
A Chromium window opens. Log in and click around (especially the forms you want to test).
To finish, EITHER press Enter in this terminal OR just close the Chromium window.
Either way the capture is saved."""
import argparse, json, os, sys, threading
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from playwright.sync_api import Error as PlaywrightError, sync_playwright

RECORDED_TYPES = ("document", "xhr", "fetch")


def hidden_fields_for(req):
    try:
        frame = req.frame
        if frame.is_detached():
            return [], "request frame is detached"
        names = frame.locator('input[type="hidden"][name]').evaluate_all(
            "(inputs) => inputs.map((input) => input.name)"
        )
        return names, None
    except Exception as exc:          # never let a hidden-field lookup lose the request itself
        return [], str(exc)


def make_recorder(requests_log):
    def on_request(req):
        try:
            if req.resource_type not in RECORDED_TYPES:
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
            requests_log.append(record)
            print(f"  recorded #{len(requests_log):3d}: {req.method:5s} {req.url[:100]}")
        except Exception as exc:
            print(f"  WARNING: could not record a request ({exc})")
    return on_request


def bwapp_checklist(requests_log):
    """Tell the user right away whether the three bWAPP CSRF actions were captured."""
    if not any(":8081" in r["url"] for r in requests_log):
        return
    found = {"csrf_1": False, "csrf_2": False, "csrf_3": False}
    for r in requests_log:
        p = urlsplit(r["url"])
        params = parse_qs(p.query, keep_blank_values=True)
        if r["method"] == "POST" and r.get("post_data"):
            params.update(parse_qs(r["post_data"], keep_blank_values=True))
        page = p.path.rsplit("/", 1)[-1]
        if page == "csrf_1.php" and "password_new" in params:
            found["csrf_1"] = True
        if page == "csrf_2.php" and params.get("action") == ["transfer"]:
            found["csrf_2"] = True
        if page == "csrf_3.php" and r["method"] == "POST" and "secret" in params:
            found["csrf_3"] = True
    print("\nbWAPP capture check:")
    print(f"  csrf_1.php password change (password_new)  : {'OK' if found['csrf_1'] else 'MISSING'}")
    print(f"  csrf_2.php transfer (action=transfer)      : {'OK' if found['csrf_2'] else 'MISSING'}")
    print(f"  csrf_3.php secret change (POST with secret): {'OK' if found['csrf_3'] else 'MISSING'}")
    if not all(found.values()):
        print("  -> Record again and submit each missing action; the audit scripts need all three.")


def save_capture(path, requests_log, set_cookie_log, cookies):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps({"requests": requests_log, "set_cookie": set_cookie_log,
                               "cookies": cookies}, indent=1), encoding="utf-8")
    os.replace(tmp, path)             # the old file is only replaced once the new one is complete


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    requests_log, set_cookie_log = [], []

    def on_response(resp):
        try:
            values = resp.header_values("set-cookie")
        except Exception:
            values = []
        for v in values:
            set_cookie_log.append({"url": resp.url, "header": v})

    enter_pressed = threading.Event()
    browser_closed = threading.Event()

    def wait_for_enter():
        try:
            input()
        except EOFError:
            pass
        enter_pressed.set()

    cookies = []
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=False)
        browser.on("disconnected", lambda *_: browser_closed.set())
        ctx = browser.new_context()
        ctx.on("request", make_recorder(requests_log))   # records every tab, not just the first
        ctx.on("response", on_response)
        ctx.new_page().goto(a.url)
        print("\nBrowse in the Chromium window. A line appears below for every page you open.")
        print("If you click something and no line appears, it is not being recorded.")
        print("When you are done: press Enter here, or simply close the Chromium window.\n")
        threading.Thread(target=wait_for_enter, daemon=True).start()
        # Waiting with wait_for_timeout (not a bare input()) lets Playwright deliver request events live.
        while not enter_pressed.is_set() and not browser_closed.is_set():
            try:
                pages = ctx.pages
                if not pages:
                    break
                pages[-1].wait_for_timeout(200)
            except PlaywrightError:
                if browser_closed.is_set() or not ctx.pages:
                    break
        try:
            cookies = ctx.cookies()
        except Exception:
            print("(browser already closed, so cookies were not read; the requests are still saved)")
        try:
            browser.close()
        except Exception:
            pass

    save_capture(a.out, requests_log, set_cookie_log, cookies)
    print(f"Recorded {len(requests_log)} requests -> {a.out}")
    pages = sorted({r["url"].split("?")[0].rsplit("/", 1)[-1] for r in requests_log})
    print("Distinct pages:", ", ".join(pages))
    bwapp_checklist(requests_log)
    print("This file contains your session cookies. Do not share it.")
    if not enter_pressed.is_set():
        # The window was closed without Enter, so the Enter-waiting thread is still blocked in input().
        # Exit directly (everything is already saved) to avoid a noisy interpreter-shutdown error.
        sys.stdout.flush()
        os._exit(0)


if __name__ == "__main__":
    main()