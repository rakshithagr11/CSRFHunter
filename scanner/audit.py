"""CSRFHunter auditor: tests one sensitive request and returns a verdict.

An 'App' adapter supplies four things (see testbed/testbed_app.py and scanner/run_dvwa_audit.py):
    login(user) -> requests.Session        fetch_token(session) -> str | None
    state_changed() -> bool  (the oracle)   reset() -> None
For cross-account replay, adapters may also expose replay_state_before() and
replay_state_changed() to measure the intended value on that replay session.
"""
import json
import math
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests

EVIL = "http://evil.test"
REPLAY_LOG_DIR = Path(__file__).resolve().parent.parent / "logs"
_REPLAY_LOG_PATH = None


def _redact_value(name, value):
    sensitive = ("pass", "pw", "token", "csrf", "secret", "auth", "cookie", "session", "key")
    if any(part in name.lower() for part in sensitive):
        return "***"
    return value


def _redact_url(url):
    parts = urlsplit(url)
    query = [(key, _redact_value(key, value)) for key, value in parse_qsl(parts.query, keep_blank_values=True)]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


def _safe_request(method, url, headers=None, params=None, data=None, json_body=None):
    safe = {"method": method, "url": _redact_url(url)}
    if headers:
        safe["headers"] = {
            key: _redact_url(value) if key.lower() == "referer" else _redact_value(key, value)
            for key, value in headers.items()
        }
    if params is not None:
        safe["params"] = {
            key: _redact_value(key, value) for key, value in params.items()
        }
    if data is not None:
        if isinstance(data, dict):
            safe["data"] = {key: _redact_value(key, value) for key, value in data.items()}
        elif isinstance(data, str):
            fields = parse_qsl(data, keep_blank_values=True)
            safe["data"] = {key: _redact_value(key, value) for key, value in fields} if fields else "***"
        else:
            safe["data"] = "***"
    if json_body is not None:
        safe["json"] = {
            key: _redact_value(key, value) for key, value in json_body.items()
        }
    return safe


def _log_replay(test, request, response=None, verdict="INCONCLUSIVE", state_changed=None, error=None):
    global _REPLAY_LOG_PATH
    if _REPLAY_LOG_PATH is None:
        REPLAY_LOG_DIR.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        _REPLAY_LOG_PATH = REPLAY_LOG_DIR / f"replay_{stamp}.jsonl"
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "test": test,
        "request": request,
        "status_code": response.status_code if response is not None else None,
        "response_length": len(response.content) if response is not None else None,
        "state_changed": state_changed,
        "verdict": verdict,
    }
    if error is not None:
        record["error"] = str(error)
    with _REPLAY_LOG_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")

@dataclass
class Target:
    name: str
    method: str                      # "GET" or "POST"
    url: str                         # full URL, no query string
    params: dict                     # parameters WITHOUT the token
    same_origin: str                 # e.g. "http://localhost:8080"
    same_referer: str                # a legitimate referring page
    token_param: Optional[str] = None
    body_format: str = "form"        # "form" or "json" (POST only)
    token_header: Optional[str] = None
    foreign_referer: Optional[str] = None
    token_candidate_value: Optional[str] = None

def _headers(t, origin="same", referer="same"):
    h = {}
    o = {"same": t.same_origin, "evil": EVIL, "none": None}[origin]
    r = {"same": t.same_referer,
         "evil": t.foreign_referer or EVIL + "/attack.html",
         "none": None}[referer]
    if o: h["Origin"] = o
    if r: h["Referer"] = r
    return h

def _trial(app, t, headers, token_mode="fresh"):
    """Run one isolated experiment and record its request and state oracle result."""
    app.reset()
    params = dict(t.params)
    response = None
    request = _safe_request(t.method, t.url, headers=headers, params=params)
    try:
        s = app.login("alice")
        if t.token_param:
            if token_mode == "fresh":
                params[t.token_param] = app.fetch_token(s) or ""
            elif token_mode == "empty":
                params[t.token_param] = ""
            elif token_mode == "other":
                params[t.token_param] = app.fetch_token(app.login("bob")) or ""
            # "none": leave the token out
        request_headers = dict(headers)
        if t.token_header:
            if token_mode == "fresh":
                request_headers[t.token_header] = app.fetch_token(s) or ""
            elif token_mode == "empty":
                request_headers[t.token_header] = ""
            elif token_mode == "other":
                request_headers[t.token_header] = app.fetch_token(app.login("bob")) or ""
        request = _safe_request(t.method, t.url, headers=request_headers, params=params)
        if t.method == "GET":
            response = s.get(t.url, params=params, headers=request_headers, allow_redirects=False)
        elif t.body_format == "json":
            response = s.post(t.url, json=params, headers=request_headers, allow_redirects=False)
        else:
            response = s.post(t.url, data=params, headers=request_headers, allow_redirects=False)
        changed = app.state_changed()
        verdict = "ACCEPTED" if changed else "REJECTED"
        _log_replay(f"{t.name}: {token_mode}", request, response, verdict, changed)
        return changed
    except Exception as e:
        _log_replay(f"{t.name}: {token_mode}", request, response, "INCONCLUSIVE", error=e)
        raise
    finally:
        app.reset()

def audit_target(app, t):
    r = {}
    r["control"] = _trial(app, t, _headers(t))
    if not r["control"]:
        return {"results": r, "verdict": "INCONCLUSIVE",
                "why": "The control request did not change state, so the other tests mean nothing."}
    r["foreign Origin only"] = _trial(app, t, _headers(t, origin="evil"))
    r["foreign Referer only"] = _trial(app, t, _headers(t, referer="evil"))
    r["foreign Origin + Referer"] = _trial(app, t, _headers(t, origin="evil", referer="evil"))
    r["no Origin, no Referer"] = _trial(app, t, _headers(t, origin="none", referer="none"))
    if t.token_param or t.token_header:
        r["no token"] = _trial(app, t, _headers(t), "none")
        r["empty token"] = _trial(app, t, _headers(t), "empty")
        r["other user's token"] = _trial(app, t, _headers(t), "other")
        weak = [k for k in ("no token", "empty token", "other user's token") if r[k]]
        if weak:
            no_protection_cases = (
                "foreign Referer only", "foreign Origin + Referer", "no Origin, no Referer"
            )
            token_value = t.token_candidate_value or ""
            name_hint = any(hint in t.token_param.lower() for hint in TOKEN_NAME_HINTS) if t.token_param else False
            if (len(weak) == 3 and all(r[k] for k in no_protection_cases)
                    and not name_hint and not _has_high_entropy(token_value)):
                return {"results": r, "verdict": "NO_SERVER_PROTECTION",
                        "why": "A low-entropy, unrecognized field did not protect the request, and the server accepted every tested cross-site header case."}
            return {"results": r, "verdict": "WEAK_TOKEN",
                    "why": "Server accepted the request with: " + ", ".join(weak) + "."}
        return {"results": r, "verdict": "TOKEN_PROTECTED",
                "why": "Missing, empty and other-user tokens were all rejected."}
    accepted = [k for k in ("foreign Origin only", "foreign Referer only",
                            "foreign Origin + Referer", "no Origin, no Referer") if r[k]]
    exploitable_header_cases = (
        "foreign Referer only", "foreign Origin + Referer", "no Origin, no Referer"
    )
    if any(r[k] for k in exploitable_header_cases):
        return {"results": r, "verdict": "NO_SERVER_PROTECTION",
                "why": "At least one practical cross-site header case changed state."}
    return {"results": r, "verdict": "HEADER_CHECK_ONLY",
            "why": "No token. Requests still accepted when: " + (", ".join(accepted) or "none of the header cases") + "."}

# ---------------- cookie auditing (raw Set-Cookie headers) ----------------
def parse_set_cookie(header):
    parts = [p.strip() for p in header.split(";")]
    name = parts[0].split("=", 1)[0]
    flags = {"name": name, "samesite": None, "secure": False, "httponly": False}
    for p in parts[1:]:
        low = p.lower()
        if low.startswith("samesite="):
            flags["samesite"] = low.split("=", 1)[1]
        elif low == "secure":
            flags["secure"] = True
        elif low == "httponly":
            flags["httponly"] = True
    return flags

def exploit_note(verdict, method, samesite):
    """A PREDICTION for the session cookie. Confirm it in a real browser (cross_site_test.py)."""
    if verdict not in ("NO_SERVER_PROTECTION",):
        return "Server-side defense present; cross-site exploitability not predicted here."
    if samesite == "none":
        return "SameSite=None: cookie is sent cross-site. Likely exploitable."
    if samesite == "strict":
        return "SameSite=Strict: cookie is not sent cross-site. Unlikely exploitable."
    base = ("SameSite not set (Chromium applies Lax by default)" if samesite is None
            else "SameSite=Lax")
    if method == "GET":
        return base + ": a top-level navigation still carries the cookie. Likely exploitable; confirm in a browser."
    return base + ": cross-site form POSTs are normally blocked in Chromium. Exploitability uncertain; confirm in a browser."


# ---------------- finding the anti-CSRF token parameter ----------------
TOKEN_NAME_HINTS = ("token", "csrf", "xsrf", "nonce", "authenticity")

def _param_value(params, name):
    value = params[name]
    if isinstance(value, (list, tuple)):
        return str(value[0]) if value else ""
    return str(value)

def _has_high_entropy(value):
    value = str(value)
    if len(value) < 8:
        return False
    counts = Counter(value)
    entropy = -sum((count / len(value)) * math.log2(count / len(value)) for count in counts.values())
    return entropy >= 2.5

def find_token_param(params, hidden_fields=None, other_params=None):
    """Find a token by name or by hidden-field / cross-account value evidence."""
    for k in params:
        if any(h in k.lower() for h in TOKEN_NAME_HINTS):
            return k
    hidden = set(hidden_fields or ())
    for k in params:
        if k in hidden:
            return k
    other = other_params or {}
    for k in params:
        if k in other:
            value = _param_value(params, k)
            if _has_high_entropy(value) and value != _param_value(other, k):
                return k
    return None

def find_token_header(headers, other_headers=None):
    """Find a CSRF token header by name or by account-specific value evidence."""
    for name in headers:
        if any(hint in name.lower() for hint in TOKEN_NAME_HINTS):
            return name
    other = {name.lower(): value for name, value in (other_headers or {}).items()}
    for name, value in headers.items():
        other_value = other.get(name.lower())
        if other_value is None:
            continue
        if _has_high_entropy(value) and str(value) != str(other_value):
            return name
    return None

def audit_dual_account_replay(candidate_request, alice_state_path, bob_state_path, app=None, target=None):
    """Replays Alice's captured request using Bob's session cookies to check cross-user execution."""
    req_data = candidate_request.get("request", candidate_request)
    captured_url = req_data.get("url", "")
    source_parts = urlsplit(captured_url)
    source_url = urlunsplit((source_parts.scheme, source_parts.netloc, source_parts.path, "", ""))
    source_method = req_data.get("method", "GET").upper()
    captured_body = (req_data.get("postData") or {}).get("text", req_data.get("post_data"))
    source_params = dict(parse_qsl(source_parts.query, keep_blank_values=True))
    if captured_body:
        source_params.update(parse_qsl(captured_body, keep_blank_values=True))
    if isinstance(req_data.get("params"), dict):
        source_params.update({
            key: value[0] if isinstance(value, list) and value else value
            for key, value in req_data["params"].items()
        })

    if target is None:
        method, url = source_method, source_url
        params = source_params
        body_format = "form"
    else:
        method, url = target.method.upper(), target.url
        params = dict(target.params)
        if target.token_param and target.token_param in source_params:
            params[target.token_param] = source_params[target.token_param]
        body_format = target.body_format
    request = _safe_request(
        method, url,
        params=params if method == "GET" else None,
        data=params if method == "POST" and body_format != "json" else None,
        json_body=params if method == "POST" and body_format == "json" else None,
    )
    if not Path(bob_state_path).exists():
        result = {
            "cross_account_accepted": False,
            "verdict": "INCONCLUSIVE",
            "why": f"Bob state file not found at {bob_state_path}",
        }
        _log_replay("cross-account replay", request, verdict="INCONCLUSIVE", error=result["why"])
        return result

    response = None
    try:
        with open(bob_state_path, "r", encoding="utf-8") as f:
            bob_state = json.load(f)
        bob_cookies = {c["name"]: c["value"] for c in bob_state.get("cookies", [])}
        request_session = requests.Session()
        request_session.cookies.update(bob_cookies)
        if app is not None:
            app.reset()
        baseline = None
        if app is not None and target is not None and hasattr(app, "replay_state_before"):
            baseline = app.replay_state_before(request_session, target)
        if method == "POST":
            if body_format == "json":
                response = request_session.post(url, json=params, timeout=5, allow_redirects=False)
            else:
                response = request_session.post(url, data=params, timeout=5, allow_redirects=False)
        else:
            response = request_session.get(url, params=params, timeout=5, allow_redirects=False)

        if app is None:
            oracle_result = None
        elif target is not None and hasattr(app, "replay_state_changed"):
            oracle_result = app.replay_state_changed(request_session, target, baseline)
        else:
            oracle_result = app.state_changed()
        if isinstance(oracle_result, dict):
            state_changed = oracle_result.get("alice_state_changed")
            session_user_state_changed = oracle_result.get("session_user_state_changed")
        else:
            state_changed = oracle_result
            session_user_state_changed = None
        accepted = state_changed is True
        identity_note = getattr(app, "dual_account_identity_note", None)
        evidence = {
            "alice_state_changed": state_changed,
            "session_user_state_changed": session_user_state_changed,
        }
        if identity_note:
            evidence["identity_note"] = identity_note
        if accepted:
            result = {
                "cross_account_accepted": True,
                "status_code": response.status_code,
                "response_length": len(response.content),
                "state_changed": True,
                "verdict": "CROSS_ACCOUNT_EXECUTABLE",
                **evidence,
            }
        else:
            result = {
                "cross_account_accepted": False,
                "status_code": response.status_code,
                "response_length": len(response.content),
                "state_changed": state_changed,
                "verdict": "USER_ISOLATED" if state_changed is not None else "INCONCLUSIVE",
                **evidence,
            }
        _log_replay("cross-account replay", request, response, result["verdict"], state_changed)
        return result
    except Exception as e:
        _log_replay("cross-account replay", request, response, "INCONCLUSIVE", error=e)
        return {
            "cross_account_accepted": False,
            "error": str(e),
            "verdict": "INCONCLUSIVE",
        }
    finally:
        if app is not None:
            app.reset()


def audit_security_policies(candidate_request, raw_samesite, audit_result=None, target=None):
    """Summarize cookie, header, and token evidence from state-verified audit trials."""
    has_samesite = (raw_samesite or "").lower() in ("lax", "strict")
    req_data = candidate_request.get("request", candidate_request)
    params = {}
    url = req_data.get("url", "")
    params.update(dict(parse_qsl(urlsplit(url).query, keep_blank_values=True)))
    body = (req_data.get("postData") or {}).get("text", req_data.get("post_data"))
    if body:
        params.update(dict(parse_qsl(body, keep_blank_values=True)))
    captured_params = req_data.get("params")
    if isinstance(captured_params, dict):
        params.update({
            key: value[0] if isinstance(value, (list, tuple)) and value else value
            for key, value in captured_params.items()
        })
    headers = req_data.get("headers", candidate_request.get("headers", {}))
    method = (
        getattr(target, "method", None) or req_data.get("method", "GET")
    ).upper()
    same_site = (raw_samesite or "").lower()
    samesite_protection = same_site == "strict" or (
        same_site == "lax" and method not in ("GET", "HEAD", "OPTIONS", "TRACE")
    )
    token_param = getattr(target, "token_param", None) or find_token_param(
        params, req_data.get("hidden_fields")
    )
    token_header = getattr(target, "token_header", None) or find_token_header(headers)
    token_present = bool(token_param or token_header)

    tests = audit_result.get("results", {}) if audit_result else {}
    if tests.get("control") is not True:
        return {
            "samesite_enforced": has_samesite,
            "samesite_protection": samesite_protection,
            "header_rejected": None,
            "header_protection": None,
            "header_test_results": {},
            "token_present": token_present,
            "token_enforced": None,
            "token_test_results": {},
            "verdict": "INCONCLUSIVE",
            "why": "The state-changing control did not succeed, so policy trials cannot be interpreted.",
        }

    header_cases = (
        "foreign Origin only",
        "foreign Referer only",
        "foreign Origin + Referer",
        "no Origin, no Referer",
    )
    header_results = {name: tests[name] for name in header_cases if name in tests}
    header_complete = (
        len(header_results) == len(header_cases)
        and all(isinstance(value, bool) for value in header_results.values())
    )
    header_rejected = (
        all(value is False for value in header_results.values())
        if header_complete else None
    )
    header_protection = (
        any(value is False for value in header_results.values())
        if header_complete else None
    )

    token_cases = ("no token", "empty token", "other user's token")
    token_results = {name: tests[name] for name in token_cases if name in tests}
    token_complete = (
        token_present
        and len(token_results) == len(token_cases)
        and all(isinstance(value, bool) for value in token_results.values())
    )
    token_enforced = (
        all(value is False for value in token_results.values())
        if token_complete else None
    )

    if samesite_protection or token_enforced is True:
        verdict = "POLICY_PROTECTED"
        why = "The request method is covered by SameSite policy or state-verified token checks."
    elif header_protection:
        verdict = "HEADER_CHECK_ONLY"
        why = "State-verified Origin/Referer trials show header-based protection."
    elif header_complete and (not token_present or token_enforced is False):
        verdict = "NO_SERVER_PROTECTION"
        token_why = (
            "No token was detected."
            if not token_present
            else "The detected token did not block the request."
        )
        why = (
            "State changed in every tested Origin/Referer case. "
            + token_why
        )
    else:
        verdict = "INCONCLUSIVE"
        why = "The available state-verified header or token trials are incomplete."

    return {
        "samesite_enforced": has_samesite,
        "samesite_protection": samesite_protection,
        "header_rejected": header_rejected,
        "header_protection": header_protection,
        "header_test_results": header_results,
        "token_present": token_present,
        "token_enforced": token_enforced,
        "token_test_results": token_results,
        "verdict": verdict,
        "why": why,
    }