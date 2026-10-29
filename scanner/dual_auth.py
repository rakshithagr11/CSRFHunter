import json
from pathlib import Path
from playwright.sync_api import sync_playwright

def capture_dual_sessions(app_type, base_url, out_alice, out_bob):
    """
    Authenticates two distinct users and exports their storage states (cookies/tokens).
    """
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        
        # --- 1. Authenticate Alice (Victim) ---
        ctx_alice = browser.new_context()
        page_a = ctx_alice.new_page()
        if app_type == "dvwa":
            page_a.goto(f"{base_url}/login.php")
            page_a.fill("input[name='username']", "admin")
            page_a.fill("input[name='password']", "password")
            page_a.click("button[type='submit'], input[type='submit']")
        elif app_type == "bwapp":
            page_a.goto(f"{base_url}/login.php")
            page_a.fill("input[name='login']", "bee")
            page_a.fill("input[name='password']", "bug")
            page_a.click("button[name='action']")
            
        ctx_alice.storage_state(path=out_alice)
        ctx_alice.close()
        
        # --- 2. Authenticate Bob (Attacker) ---
        ctx_bob = browser.new_context()
        page_b = ctx_bob.new_page()
        if app_type == "dvwa":
            # Note: Create a secondary user 'bob' in DVWA or re-use distinct context
            page_b.goto(f"{base_url}/login.php")
            page_b.fill("input[name='username']", "admin")
            page_b.fill("input[name='password']", "password")
            page_b.click("button[type='submit'], input[type='submit']")
        elif app_type == "bwapp":
            page_b.goto(f"{base_url}/login.php")
            page_b.fill("input[name='login']", "bee")
            page_b.fill("input[name='password']", "bug")
            page_b.click("button[name='action']")
            
        ctx_bob.storage_state(path=out_bob)
        ctx_bob.close()
        browser.close()
        print(f"[+] Saved Alice session to {out_alice} and Bob session to {out_bob}")

if __name__ == "__main__":
    capture_dual_sessions("dvwa", "http://localhost:8080", "data/alice_state.json", "data/bob_state.json")