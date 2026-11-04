import html
import json
import re
from pathlib import Path

import requests


ROOT = Path(__file__).resolve().parents[1]
BASE_URL = "http://localhost:8080"


def _username_from_state(state_path):
    state = json.loads(state_path.read_text(encoding="utf-8"))
    session = requests.Session()
    session.cookies.update({
        cookie["name"]: cookie["value"] for cookie in state.get("cookies", [])
    })
    response = session.get(f"{BASE_URL}/index.php", timeout=10)
    response.raise_for_status()
    body = html.unescape(re.sub(r"<[^>]+>", " ", response.text))
    match = re.search(r"Username:\s*([A-Za-z0-9_]+)", body)
    assert match, f"Could not identify the authenticated user in {state_path.name}"
    return match.group(1)


def test_dual_session_files_authenticate_distinct_dvwa_users():
    alice_username = _username_from_state(ROOT / "data" / "alice_state.json")
    bob_username = _username_from_state(ROOT / "data" / "bob_state.json")

    assert alice_username != bob_username, (
        f"Alice and Bob state files authenticate as the same user: {alice_username}"
    )
    assert alice_username == "admin"
    assert bob_username == "gordonb"
