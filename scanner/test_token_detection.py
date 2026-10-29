"""Focused tests for token evidence from forms and account-specific captures."""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(__file__))
from audit import find_token_header, find_token_param
from pipeline import load_items, sensitive_parameter_hints


assert find_token_param({"x": ["short"]}, ["x"], {}) == "x"
assert find_token_param(
    {"_t": ["d3a9e5b7c1f20486"]},
    [],
    {"_t": ["a8c2f6d0b4e19375"]},
) == "_t"
assert find_token_param(
    {"a1b2": ["d3a9e5b7c1f20486"]},
    [],
    {"a1b2": ["d3a9e5b7c1f20486"]},
) is None
assert find_token_param({"x": ["aaaaaaaa"]}, [], {"x": ["bbbbbbbb"]}) is None
assert find_token_param({"x": ["a1b2c3d"]}, [], {"x": ["d3a9e5b7c1f20486"]}) is None
assert find_token_param({"csrf": ["short"]}) == "csrf"
assert find_token_header({"X-CSRF-Token": "short"}) == "X-CSRF-Token"
assert find_token_header(
    {"X-Guard": "d3a9e5b7c1f20486"},
    {"X-Guard": "a8c2f6d0b4e19375"},
) == "X-Guard"
assert find_token_header(
    {"X-Guard": "1234"},
    {"X-Guard": "5678"},
) is None
assert sensitive_parameter_hints(
    {
        "password_new": ["secret"],
        "amount": ["10"],
        "email_address": ["user@example.test"],
        "delete_record": ["1"],
        "new_pw": ["example"],
        "pwd": ["example"],
        "passphrase": ["example"],
        "passwd_hash": ["example"],
        "secret_key": ["example"],
        "comment": ["hi"],
    }
) == [
    "amount", "delete", "email", "pass", "passwd", "password",
    "pw", "pwd", "secret",
]

with tempfile.TemporaryDirectory() as directory:
    alice_path = os.path.join(directory, "alice.json")
    bob_path = os.path.join(directory, "bob.json")
    alice = {
        "requests": [{
            "method": "POST",
            "url": "http://example.test/change",
            "headers": {"X-Guard": "d3a9e5b7c1f20486"},
            "post_data": "new_pw=Changed%231&x=d3a9e5b7c1f20486",
            "hidden_fields": [],
        }],
        "set_cookie": [],
    }
    bob = {
        "requests": [{
            "method": "POST",
            "url": "http://example.test/change",
            "headers": {"X-Guard": "a8c2f6d0b4e19375"},
            "post_data": "new_pw=Changed%231&x=a8c2f6d0b4e19375",
        }],
        "set_cookie": [],
    }
    with open(alice_path, "w", encoding="utf-8") as file:
        json.dump(alice, file)
    with open(bob_path, "w", encoding="utf-8") as file:
        json.dump(bob, file)
    items, _ = load_items(alice_path, bob_path)
    assert len(items) == 1
    assert items[0]["other_params"]["x"] == ["a8c2f6d0b4e19375"]
    assert items[0]["other_headers"]["X-Guard"] == "a8c2f6d0b4e19375"
    assert find_token_param(
        items[0]["params"], items[0]["hidden_fields"], items[0]["other_params"]
    ) == "x"

print("TOKEN DETECTION TEST PASSED")
