import json
from playwright.sync_api import sync_playwright

BASE = "http://localhost:8080"
OUT = "data/captured_alice.jsonl"
captured = []

def on_request(req):
    if req.resource_type not in ("document", "xhr", "fetch"):
        return
    captured.append({
        "method": req.method,
        "url": req.url,
        "type": req.resource_type,
        "headers": dict(req.headers),
        "post_data": req.post_data,
    })

PAGES = [
    "/index.php",
    "/vulnerabilities/csrf/",
    "/vulnerabilities/sqli/",
    "/vulnerabilities/xss_r/",
    "/vulnerabilities/xss_s/",
    "/vulnerabilities/brute/",
]

with sync_playwright() as p:
    browser = p.chromium.launch(headless=False)
    page = browser.new_context().new_page()
    page.on("request", on_request)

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
    browser.close()

with open(OUT, "w", encoding="utf-8") as f:
    for r in captured:
        f.write(json.dumps(r) + "\n")

print("Captured", len(captured), "requests ->", OUT)
for r in captured:
    print(r["method"], r["url"])