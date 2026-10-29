import json
from playwright.sync_api import Error as PlaywrightError, sync_playwright

BASE = "http://localhost:8080"
OUT = "data/captured_alice2.json"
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
        headers = req.all_headers()          # includes Cookie, unlike req.headers
    except Exception:
        headers = dict(req.headers)
    hidden_fields, hidden_fields_error = hidden_fields_for(req)
    record = {"method": req.method, "url": req.url, "type": req.resource_type,
              "headers": headers, "post_data": req.post_data, "hidden_fields": hidden_fields}
    if hidden_fields_error:
        record["hidden_fields_error"] = hidden_fields_error
    requests_log.append(record)

def on_response(resp):
    try:
        values = resp.header_values("set-cookie")
    except Exception:
        values = []
    for v in values:
        set_cookie_log.append({"url": resp.url, "header": v})

PAGES = ["/index.php", "/vulnerabilities/csrf/", "/vulnerabilities/sqli/",
         "/vulnerabilities/xss_r/", "/vulnerabilities/xss_s/", "/vulnerabilities/brute/"]

with sync_playwright() as p:
    browser = p.chromium.launch(headless=False)
    ctx = browser.new_context()
    page = ctx.new_page()
    page.on("request", on_request)
    page.on("response", on_response)

    page.goto(BASE + "/login.php")
    page.fill("input[name=username]", "admin")
    page.fill("input[name=password]", "password")
    page.click("input[name=Login]")

    page.goto(BASE + "/security.php")
    page.select_option("select[name=security]", "low")
    page.click("input[name=seclev_submit]")

    for path in PAGES:
        page.goto(BASE + path)

    page.goto(BASE + "/vulnerabilities/csrf/")
    page.fill("input[name=password_new]", "password")
    page.fill("input[name=password_conf]", "password")
    page.click("input[name=Change]")
    page.wait_for_timeout(1000)
    cookies = ctx.cookies()
    browser.close()

json.dump({"requests": requests_log, "set_cookie": set_cookie_log, "cookies": cookies},
          open(OUT, "w", encoding="utf-8"), indent=1)

print("Requests captured:", len(requests_log))
print("\nCookies in the browser (values hidden):")
for c in cookies:
    print(f"  {c['name']:12s} domain={c['domain']} path={c['path']} httpOnly={c['httpOnly']} "
          f"secure={c['secure']} sameSite={c.get('sameSite')}")
print("\nRaw Set-Cookie headers (values hidden):")
for s in set_cookie_log:
    parts = s["header"].split(";")
    name = parts[0].split("=")[0]
    print(f"  {name}; " + ";".join(x.strip() for x in parts[1:]) + f"   <- {s['url']}")