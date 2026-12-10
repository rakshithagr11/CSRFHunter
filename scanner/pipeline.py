"""CSRFHunter pipeline: captured session -> classifier -> auditor -> report.

Run from the CSRFHunter folder:
    python scanner/pipeline.py --capture data/captured_alice2.json --level low
DVWA must be running on localhost:8080 (the only app with a built-in oracle so far)."""
import argparse, datetime, html, json, os
from urllib.parse import urlsplit, parse_qs
import joblib
import numpy as np
from features import extract, FEATURE_NAMES
from audit import (
    Target, 
    audit_target, 
    parse_set_cookie, 
    exploit_note, 
    find_token_param,
    find_token_header,
    audit_dual_account_replay,
    audit_security_policies
)

SECRET_HINTS = ("pass", "token", "secret", "session", "cookie")
AUDIT_OVERRIDE_HINTS = (
    "password", "email", "amount", "delete",
    "pw", "pwd", "pass", "passwd", "secret",
)

def load_items(capture_path, bob_capture_path=None):
    d = json.load(open(capture_path, encoding="utf-8"))
    bob_requests = {}
    def request_data(request):
        parts = urlsplit(request["url"])
        params = parse_qs(parts.query, keep_blank_values=True)
        if request["method"] == "POST" and request.get("post_data"):
            params.update(parse_qs(request["post_data"], keep_blank_values=True))
        key = (request["method"], parts.scheme, parts.netloc, parts.path, tuple(sorted(params)))
        return key, params

    if bob_capture_path:
        bob_data = json.load(open(bob_capture_path, encoding="utf-8"))
        for request in bob_data["requests"]:
            key, params = request_data(request)
            bob_requests[key] = {
                "params": params,
                "headers": request.get("headers", {}),
            }
    items, seen = [], set()
    for r in d["requests"]:
        p = urlsplit(r["url"])
        params = parse_qs(p.query, keep_blank_values=True)
        if r["method"] == "POST" and r.get("post_data"):
            params.update(parse_qs(r["post_data"], keep_blank_values=True))
        key, _ = request_data(r)
        if key in seen:                       # the same request seen again adds nothing
            continue
        seen.add(key)
        bob = bob_requests.get(key, {})
        other_params = bob.get("params", r.get("bob_params", r.get("other_params", {})))
        other_headers = bob.get("headers", r.get("bob_headers", {}))
        items.append({"method": r["method"], "url": r["url"],
                      "url_noquery": f"{p.scheme}://{p.netloc}{p.path}",
                      "clean_url": f"{p.scheme}://{p.hostname}{p.path}",   # Mitch convention
                      "origin": f"{p.scheme}://{p.netloc}", "path": p.path, "params": params,
                      "hidden_fields": r.get("hidden_fields", []),
                      "other_params": other_params,
                      "headers": r.get("headers", {}),
                      "other_headers": other_headers,
                      "referer": r["headers"].get("referer")})
    return items, d.get("set_cookie", [])

def classify(items, model, threshold):
    for it in items:
        f = extract(it["method"], it["clean_url"], it["params"])
        it["probability"] = float(model.predict_proba(np.array([f], dtype=float))[0][1])
        it["flagged"] = it["probability"] >= threshold
    return items

def sensitive_parameter_hints(params):
    """Return audit-override hints without changing the model's classifier score."""
    return sorted({
        hint for name, values in params.items()
        if values and str(values[0]).strip()
        for hint in AUDIT_OVERRIDE_HINTS if hint in name.lower()
    })

def masked(params):
    out = {}
    for k, v in params.items():
        out[k] = "***" if any(h in k.lower() for h in SECRET_HINTS) else ",".join(v)[:60]
    return out

def cookie_findings(set_cookies):
    found = {}
    for sc in set_cookies:
        f = parse_set_cookie(sc["header"])
        found.setdefault(f["name"], f)
    return found

def pick_session_cookie(cookies):
    for name, f in cookies.items():
        if any(h in name.lower() for h in ("sess", "sid", "auth")):
            return f
    return next(iter(cookies.values()), {"name": None, "samesite": None, "secure": False, "httponly": False})

def dvwa_resolver(level):
    from dvwa_app import DvwaApp, DvwaSecurityApp, APP, CSRF, NEW_PW
    def resolve(it):
        if it["path"] == CSRF and it["method"] == "GET":
            token_param = find_token_param(
                it["params"], it.get("hidden_fields"), it.get("other_params")
            )
            token_header = find_token_header(
                it.get("headers", {}), it.get("other_headers", {})
            )
            token_candidate_value = (
                it["params"].get(token_param, [""])[0] if token_param else None
            )
            params = {
                "password_new": NEW_PW,
                "password_conf": NEW_PW,
                "Change": "Change",
            }
            return (
                DvwaApp(level),
                Target(
                    name="DVWA password change",
                    method="GET",
                    url=it["url_noquery"],
                    params=params,
                    same_origin=it["origin"],
                    same_referer=it["referer"] or APP + CSRF,
                    token_param=token_param,
                    token_header=token_header,
                    token_candidate_value=token_candidate_value,
                ),
            )
        if it["path"] == "/security.php" and it["method"] == "POST":
            token_param = find_token_param(
                it["params"], it.get("hidden_fields"), it.get("other_params")
            )
            token_candidate_value = (
                it["params"].get(token_param, [""])[0] if token_param else None
            )
            target_level = "medium" if level == "low" else "low"
            return (
                DvwaSecurityApp(level),
                Target(
                    name="DVWA security-level change",
                    method="POST",
                    url=it["url_noquery"],
                    params={"security": target_level, "seclev_submit": "Submit"},
                    same_origin=it["origin"],
                    same_referer=it["referer"] or APP + "/security.php",
                    token_param=token_param,
                    token_candidate_value=token_candidate_value,
                ),
            )
        return None
    return resolve

def bwapp_resolver(capture_path, base):
    from bwapp_app import BwappApp, BwappSecret, BwappTransfer
    def resolve(it):
        if it["method"] != "GET":
            if it["method"] == "POST" and it["path"].endswith("csrf_3.php") \
                    and "secret" in it["params"]:
                app = BwappSecret(capture_path, base)
                return app, Target(
                    name="bWAPP secret change",
                    method="POST",
                    url=it["url_noquery"],
                    params=app.secret_params(app.new_secret),
                    same_origin=it["origin"],
                    same_referer=it["referer"] or base + "/csrf_3.php",
                )
            return None
        if it["path"].endswith("csrf_1.php") and "password_new" in it["params"]:
            app = BwappApp(capture_path, base)
            return app, Target(name="bWAPP password change", method="GET", url=it["url_noquery"],
                               params=app.change_params(app.new_pw), same_origin=it["origin"],
                               same_referer=it["referer"] or base + "/csrf_1.php")
        if it["path"].endswith("csrf_2.php") and it["params"].get("action") == ["transfer"]:
            app = BwappTransfer(capture_path, base)
            return app, Target(name="bWAPP transfer", method="GET", url=it["url_noquery"],
                               params=app.transfer_params("1"), same_origin=it["origin"],
                               same_referer=it["referer"] or base + "/csrf_2.php")
        return None
    return resolve

def run(capture_path, model_path, meta_path, resolver, out_dir, threshold=None,
        audit_unflagged=False, bob_capture_path=None):
    meta = json.load(open(meta_path))
    assert meta["features"] == FEATURE_NAMES, "Feature order mismatch between model and features.py"
    thr = meta["threshold"] if threshold is None else threshold
    model = joblib.load(model_path)
    items, set_cookies = load_items(capture_path, bob_capture_path)
    classify(items, model, thr)
    n_flagged = sum(1 for it in items if it["flagged"])
    cookies = cookie_findings(set_cookies)
    sess = pick_session_cookie(cookies)
    report = {"generated": datetime.datetime.now().isoformat(timespec="seconds"),
              "threshold": thr, "model": meta.get("model"), "unique_requests": len(items),
              "flagged_by_classifier": n_flagged,
              "session_cookie": sess, "cookies": list(cookies.values()), "findings": []}
    report["audit_unflagged_mode"] = audit_unflagged
    for it in items:
        resolved = resolver(it)
        override_hints = sensitive_parameter_hints(it["params"])
        audit_override = bool(override_hints) and resolved is not None
        if not it["flagged"] and not (
            (audit_unflagged and resolved is not None) or audit_override
        ):
            continue
        entry = {"method": it["method"], "url": it["url_noquery"], "params": masked(it["params"]),
                 "probability": round(it["probability"], 3),
                 "classifier_flagged": bool(it["flagged"]),
                 "audit_trigger": (
                     "classifier" if it["flagged"]
                     else "sensitive_parameter_override" if audit_override
                     else "audit_unflagged"
                 )}
        if audit_override:
            entry["audit_override_hints"] = override_hints
        if resolved is None:
            entry.update(verdict="NOT_AUDITED",
                         why="No oracle is available for this request, so exploitability was not tested.")
        else:
            app, target = resolved
            res = audit_target(app, target)
            
            # --- Integrated Dual-Account & Policy Auditing ---
            alice_state = "data/alice_state.json"
            bob_state = "data/bob_state.json"
            
            dual_res = audit_dual_account_replay(it, alice_state, bob_state, app=app, target=target)
            policy_res = audit_security_policies(
                it, sess["samesite"], audit_result=res, target=target
            )
            
            # Combine verdicts into the report entry
            entry.update(
                verdict=res["verdict"],
                why=res["why"],
                tests=res["results"],
                dual_account_verdict=dual_res.get("verdict"),
                dual_account_scope="cross-session replay",
                dual_account_alice_state_changed=dual_res.get("alice_state_changed"),
                dual_account_session_user_state_changed=dual_res.get(
                    "session_user_state_changed"
                ),
                dual_account_identity_note=dual_res.get(
                    "identity_note", "Account identities not independently verified"
                ),
                policy_verdict=policy_res.get("verdict"),
                policy_samesite_enforced=policy_res.get("samesite_enforced"),
                policy_samesite_protection=policy_res.get("samesite_protection"),
                policy_header_rejected=policy_res.get("header_rejected"),
                policy_header_protection=policy_res.get("header_protection"),
                policy_token_present=policy_res.get("token_present"),
                policy_token_enforced=policy_res.get("token_enforced"),
                policy_why=policy_res.get("why"),
                browser_prediction=exploit_note(res["verdict"], it["method"], sess["samesite"])
            )
        report["findings"].append(entry)
    os.makedirs(out_dir, exist_ok=True)
    json.dump(report, open(os.path.join(out_dir, "report.json"), "w"), indent=1)
    open(os.path.join(out_dir, "report.html"), "w", encoding="utf-8").write(to_html(report))
    return report

def to_html(r):
    e = html.escape
    rows = ""
    for f in r["findings"]:
        tests = "".join(f"<li>{e(k)}: {'accepted' if v else 'rejected'}</li>"
                        for k, v in f.get("tests", {}).items())
        dual_account = e(f.get("dual_account_verdict", "NOT_RUN"))
        dual_scope = e(f.get("dual_account_scope", ""))
        dual_identity = e(f.get(
            "dual_account_identity_note", "Account identities not independently verified"
        ))
        alice_changed = f.get("dual_account_alice_state_changed")
        session_user_changed = f.get("dual_account_session_user_state_changed")
        alice_changed = "yes" if alice_changed is True else "no" if alice_changed is False else "unknown"
        session_user_changed = (
            "yes" if session_user_changed is True
            else "no" if session_user_changed is False else "unknown"
        )
        policy = e(f.get("policy_verdict", "NOT_RUN"))
        policy_details = (
            f"SameSite attribute present: {f.get('policy_samesite_enforced', 'unknown')}<br>"
            f"SameSite covers this method: {f.get('policy_samesite_protection', 'unknown')}<br>"
            f"Header checks rejected all cases: {f.get('policy_header_rejected', 'unknown')}<br>"
            f"Header protection observed: {f.get('policy_header_protection', 'unknown')}<br>"
            f"Token detected: {f.get('policy_token_present', 'unknown')}<br>"
            f"Token enforced: {f.get('policy_token_enforced', 'unknown')}<br>"
            f"{e(f.get('policy_why', ''))}"
        )
        rows += (f"<tr><td>{e(f['method'])}</td><td>{e(f['url'])}<br><small>"
                 f"{e(', '.join(f'{k}={v}' for k, v in f['params'].items()))}</small></td>"
                 f"<td>{f['probability']}<br><small>{'flagged' if f.get('classifier_flagged', True) else '<b>NOT flagged by the classifier</b>, audited anyway'}</small></td><td><b>{e(f['verdict'])}</b><br>{e(f['why'])}</td>"
                 f"<td>{dual_account}<br><small>{dual_scope}<br>{dual_identity}<br>"
                 f"Alice state changed: {alice_changed}<br>"
                 f"Replay-session user changed: {session_user_changed}</small></td>"
                 f"<td>{policy}<br><small>{policy_details}</small></td>"
                 f"<td><ul>{tests}</ul>{e(f.get('browser_prediction', ''))}</td></tr>")
    s = r["session_cookie"]
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>CSRFHunter report</title>
<style>body{{font-family:sans-serif;margin:2em}}table{{border-collapse:collapse}}
td,th{{border:1px solid #888;padding:6px 10px;vertical-align:top;text-align:left}}small{{color:#555}}</style></head><body>
<h1>CSRFHunter report</h1><p>Generated {e(r['generated'])}. Model: {e(str(r['model']))}, threshold {r['threshold']}.
{r['unique_requests']} unique requests, {r['flagged_by_classifier']} flagged by the classifier; {len(r['findings'])} requests are listed below{' (including requests audited although the classifier did not flag them)' if len(r['findings']) > r['flagged_by_classifier'] else ''}.</p>
<p>Session cookie <b>{e(str(s['name']))}</b>: SameSite={e('not set' if s['samesite'] is None else s['samesite'])},
Secure={s['secure']}, HttpOnly={s['httponly']}. (From the raw Set-Cookie header.)</p>
<table><tr><th>Method</th><th>Request</th><th>Classifier probability</th><th>CSRF verdict</th><th>Dual-account / cross-session verdict</th><th>Policy verdict</th><th>Evidence</th></tr>{rows}</table>
<p><small>Browser predictions are predictions; confirm in a real browser.
Parameter values for names containing pass/token/secret are hidden.</small></p></body></html>"""

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--capture", default="data/captured_alice2.json")
    ap.add_argument("--bob-capture", default=None,
                    help="optional Bob capture used to compare matching request parameter values")
    ap.add_argument("--model", default="train/model_raw.joblib")
    ap.add_argument("--meta", default="train/model_raw_meta.json")
    ap.add_argument("--app", default="dvwa", choices=["dvwa", "bwapp", "none"],
                    help="dvwa / bwapp: audit the pages that app has an oracle for; none: classify only")
    ap.add_argument("--base", default="http://localhost:8081", help="bWAPP address (only for --app bwapp)")
    ap.add_argument("--audit-unflagged", action="store_true",
                    help="evaluation mode: also audit requests the classifier did NOT flag, if an oracle exists")
    ap.add_argument("--level", default="low", help="DVWA security level to audit at")
    ap.add_argument("--threshold", type=float, default=None)
    ap.add_argument("--out", default="reports")
    a = ap.parse_args()
    if a.app == "none":
        rep = run(a.capture, a.model, a.meta, lambda it: None, a.out, a.threshold,
                  a.audit_unflagged, a.bob_capture)
    elif a.app == "bwapp":
        from bwapp_app import BwappApp
        try:
            rep = run(a.capture, a.model, a.meta, bwapp_resolver(a.capture, a.base), a.out,
                      a.threshold, a.audit_unflagged, a.bob_capture)
        finally:
            probe = BwappApp(a.capture, a.base)
            probe.reset()
            print("bWAPP password restored:", probe.restored())
    else:
        try:
            rep = run(a.capture, a.model, a.meta, dvwa_resolver(a.level), a.out, a.threshold,
                      a.audit_unflagged, a.bob_capture)
        finally:
            from dvwa_app import DvwaApp, password_ok
            DvwaApp("low").reset()
            print("DVWA admin password restored:", password_ok())
    listed_unflagged = sum(1 for f in rep["findings"] if not f.get("classifier_flagged", True))
    print(f"\n{rep['unique_requests']} unique requests, {rep['flagged_by_classifier']} flagged by the classifier "
          f"(threshold {rep['threshold']}); {len(rep['findings'])} listed in the report"
          + (f", {listed_unflagged} of them audited although not flagged" if listed_unflagged else ""))
    for f in rep["findings"]:
        tag = "" if f.get("classifier_flagged", True) else "  <- NOT flagged by the classifier, audited anyway"
        print(f"  {f['probability']:.3f}  {f['verdict']:22s} {f['method']} {f['url']}{tag}")
    print("\nReports written to", os.path.join(a.out, "report.json"), "and report.html")
