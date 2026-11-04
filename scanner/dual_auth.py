from pathlib import Path
from playwright.sync_api import sync_playwright

USERS = {
    "dvwa":  {"alice": ("admin", "password"), "bob": ("gordonb", "abc123")},
    "bwapp": {"alice": ("bee", "bug"),        "bob": ("bob", "bug2")},
}


def _login(page, app_type, base_url, username, password):
    page.goto(f"{base_url}/login.php")
    if app_type == "dvwa":
        page.fill("input[name='username']", username)
        page.fill("input[name='password']", password)
        page.click("button[type='submit'], input[type='submit']")
        page.wait_for_load_state("networkidle")
        page.goto(f"{base_url}/index.php")
        body = page.inner_text("body")
        assert f"Username: {username}" in body, \
            f"DVWA login failed for {username}"
    elif app_type == "bwapp":
        page.fill("input[name='login']", username)
        page.fill("input[name='password']", password)
        page.click("button[name='action']")
        page.wait_for_load_state("networkidle")
        assert "login.php" not in page.url, f"bWAPP login failed for {username}"

def capture_dual_sessions(app_type, base_url, out_alice, out_bob):
    """
    Authenticates two distinct users and exports their storage states (cookies/tokens).
    """
    if app_type not in USERS:
        raise ValueError(f"Unsupported app type: {app_type}")

    alice_username, alice_password = USERS[app_type]["alice"]
    bob_username, bob_password = USERS[app_type]["bob"]
    assert alice_username != bob_username, "Alice and Bob must be different users"

    out_alice = Path(out_alice)
    out_bob = Path(out_bob)
    out_alice.parent.mkdir(parents=True, exist_ok=True)
    out_bob.parent.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            for username, password, out_path in (
                (alice_username, alice_password, out_alice),
                (bob_username, bob_password, out_bob),
            ):
                context = browser.new_context()
                try:
                    _login(context.new_page(), app_type, base_url, username, password)
                    context.storage_state(path=str(out_path))
                finally:
                    context.close()
        finally:
            browser.close()
        print(
            f"[+] Authenticated distinct users: Alice={alice_username}, "
            f"Bob={bob_username}. Saved sessions to {out_alice} and {out_bob}"
        )

if __name__ == "__main__":
    capture_dual_sessions("dvwa", "http://localhost:8080", "data/alice_state.json", "data/bob_state.json")