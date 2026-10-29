"""Ground-truth-driven ablation of screening and replay components.

Run from the project root with ``python eval/ablation.py``. The existing
testbed ground-truth CSV is read and validated, never regenerated.
"""
import csv
import json
import logging
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import joblib
import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scanner"))
sys.path.insert(0, str(ROOT / "testbed"))
sys.path.insert(0, str(ROOT / "train"))

import audit as audit_module
from audit import Target, audit_target, audit_security_policies
from evaluate_testbed import make_configs
from features import extract
from pipeline import bwapp_resolver, dvwa_resolver, sensitive_parameter_hints
from testbed_app import NEW_PW, Testbed

MODEL_PATH = ROOT / "train" / "model_raw.joblib"
META_PATH = ROOT / "train" / "model_raw_meta.json"
GROUND_TRUTH_PATH = ROOT / "testbed" / "ground_truth.csv"
OUTPUT_JSON = ROOT / "results" / "ablation.json"
OUTPUT_MD = ROOT / "results" / "ablation.md"
THRESHOLD = 0.24
VULNERABLE_VERDICTS = {"NO_SERVER_PROTECTION", "WEAK_TOKEN"}
REQUEST_COUNTER = {"testbed": 0, "real_apps": 0}
MODEL = None

REAL_CASES = [
    {
        "case_id": "dvwa_password_change",
        "app": "DVWA",
        "method": "GET",
        "url": "http://localhost:8080/vulnerabilities/csrf/",
        "score": 0.296,
        "params": {
            "password_new": ["<redacted>"],
            "password_conf": ["<redacted>"],
            "Change": ["Change"],
        },
        "known_vulnerable": True,
        "note": (
            "Post-hoc correction: uses the captured state-changing GET (score 0.296), "
            "not the earlier page-view score (0.036). Parameter values are redacted."
        ),
    },
    {
        "case_id": "bwapp_password_change",
        "app": "bWAPP",
        "method": "GET",
        "url": "http://localhost:8081/csrf_1.php",
        "score": 0.402,
        "params": {
            "password_new": ["testpass123"],
            "password_conf": ["testpass123"],
            "action": ["change"],
        },
        "known_vulnerable": True,
    },
    {
        "case_id": "bwapp_secret_change",
        "app": "bWAPP",
        "method": "POST",
        "url": "http://localhost:8081/csrf_3.php",
        "score": 0.734,
        "params": {
            "secret": ["TEST-secret"],
            "login": ["bee"],
            "action": ["change"],
        },
        "known_vulnerable": True,
        "note": "The current scanner has no secret-change adapter/oracle.",
    },
    {
        "case_id": "bwapp_transfer",
        "app": "bWAPP",
        "method": "GET",
        "url": "http://localhost:8081/csrf_2.php",
        "score": 0.105,
        "params": {
            "account": ["123-45678-90"],
            "amount": ["100"],
            "action": ["transfer"],
        },
        "known_vulnerable": True,
    },
]


def load_ground_truth():
    with GROUND_TRUTH_PATH.open(newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))
    expected_ids = {config["config_id"] for config in make_configs()}
    actual_ids = {row["config_id"] for row in rows}
    if len(rows) != len(expected_ids) or actual_ids != expected_ids:
        raise ValueError(
            "testbed/ground_truth.csv does not match the evaluator's 54 stable config IDs"
        )
    return {row["config_id"]: row["expected_verdict"] for row in rows}


def prepare_testbed_cases():
    expected = load_ground_truth()
    cases = []
    for index, config in enumerate(make_configs(), start=5600):
        testbed = Testbed(
            config["mode"],
            config["method"],
            index,
            token_name=config["token_name"] or "user_token",
            body=config["body"],
            hidden_token=config["hidden_token"],
            extra_hidden_fields=config["extra_hidden_fields"],
            include_token_field=config["include_token_field"],
        )
        try:
            captured = {"new_pw": [NEW_PW]}
            hidden_fields, other_params = [], {}
            alice_headers, bob_headers = {}, {}
            if (
                config["mode"].startswith("token")
                or config["mode"] == "custom_header"
                or config["extra_hidden_fields"]
            ):
                alice = testbed.capture_form("alice")
                bob = testbed.capture_form("bob")
                captured.update({name: [value] for name, value in alice["params"].items()})
                hidden_fields = alice["hidden_fields"]
                other_params = bob["params"]
                alice_headers = alice["headers"]
                bob_headers = bob["headers"]

            token_param = audit_module.find_token_param(
                captured, hidden_fields, other_params
            )
            token_header = audit_module.find_token_header(alice_headers, bob_headers)
            target_params = {
                name: values[0] for name, values in captured.items()
                if name != token_param
            }
            referer = testbed.url + "/form"
            if config["mode"] == "referer_substring":
                referer += "?target.test"
            target = Target(
                name=config["config_id"],
                method=config["method"],
                url=testbed.url + "/change",
                params=target_params,
                same_origin=testbed.url,
                same_referer=referer,
                token_param=token_param,
                body_format=config["body"],
                token_header=token_header,
                foreign_referer=config["foreign_referer"],
                token_candidate_value=(
                    captured[token_param][0]
                    if token_param and captured.get(token_param) else None
                ),
            )
            features = extract(
                config["method"], testbed.url + "/change", captured
            )
            cases.append({
                "case_id": config["config_id"],
                "scope": "testbed",
                "expected": expected[config["config_id"]],
                "known_vulnerable": expected[config["config_id"]] in VULNERABLE_VERDICTS,
                "features": features,
                "score": None,
                "ml_flagged": False,
                "override_hints": sensitive_parameter_hints(captured),
                "testbed": testbed,
                "target": target,
                "policy_session": testbed.login("alice"),
                "oracle": "testbed",
            })
        except Exception:
            testbed.stop()
            raise
    return cases


def prepare_real_cases():
    dvwa = dvwa_resolver("low")
    bwapp = bwapp_resolver(
        str(ROOT / "data" / "bwapp_capture2.json"), "http://localhost:8081"
    )
    cases = []
    for row in REAL_CASES:
        parts = urlsplit(row["url"])
        item = {
            "method": row["method"],
            "url": row["url"],
            "url_noquery": urlunsplit((parts.scheme, parts.netloc, parts.path, "", "")),
            "origin": f"{parts.scheme}://{parts.netloc}",
            "path": parts.path,
            "params": row["params"],
            "referer": f"{parts.scheme}://{parts.netloc}{parts.path}",
        }
        resolved = (dvwa if row["app"] == "DVWA" else bwapp)(item)
        cases.append({
            "case_id": row["case_id"],
            "scope": "real_apps",
            "expected": "HAND_LABELLED_VULNERABLE",
            "known_vulnerable": row["known_vulnerable"],
            "features": None,
            "score": row["score"],
            "ml_flagged": False,
            "override_hints": sensitive_parameter_hints(row["params"]),
            "target": resolved[1] if resolved else None,
            "app_adapter": resolved[0] if resolved else None,
            "candidate_request": item,
            "oracle": "application_adapter" if resolved else None,
            "note": row.get("note"),
        })
    return cases


def score_cases(cases):
    features = [case["features"] for case in cases if case["features"] is not None]
    scores = iter(MODEL.predict_proba(features)[:, 1])
    for case in cases:
        if case["features"] is not None:
            case["score"] = float(next(scores))
        case["ml_flagged"] = case["score"] >= THRESHOLD


def selected(case, stage):
    if stage == "ml_only":
        return case["ml_flagged"]
    if stage in ("ml_override", "full_system"):
        return case["ml_flagged"] or bool(case["override_hints"])
    return stage == "replay_everything"


def safe_policy_probe_testbed(case):
    return case["policy_session"].post(
        case["target"].url,
        data={},
        headers={"Origin": "http://evil.test", "Referer": "http://evil.test/attack.html"},
        allow_redirects=False,
        timeout=5,
    )


def safe_policy_probe_real(case):
    parts = urlsplit(case["candidate_request"]["url"])
    request = dict(case["candidate_request"])
    request["url"] = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    return audit_security_policies(
        request, str(ROOT / "data" / "alice_state.json"), None
    )


def run_stage(stage, cases):
    started = time.perf_counter()
    REQUEST_COUNTER.update(testbed=0, real_apps=0)
    score_cases(cases)
    selected_cases = [case for case in cases if selected(case, stage)]
    vulnerabilities_found = false_positives = inconclusive = unresolved = 0
    positives = sum(case["known_vulnerable"] for case in cases)
    by_scope = {
        name: {
            "requests_flagged_for_audit": 0,
            "true_vulnerabilities_found": 0,
            "false_positives": 0,
            "missed_vulnerabilities": 0,
            "http_requests_sent": 0,
            "unresolved_requests": 0,
            "inconclusive": 0,
        }
        for name in ("testbed", "real_apps")
    }

    if stage in ("ml_only", "ml_override"):
        for case in cases:
            scope = by_scope[case["scope"]]
            if selected(case, stage):
                scope["requests_flagged_for_audit"] += 1
                if case["known_vulnerable"]:
                    scope["true_vulnerabilities_found"] += 1
                    vulnerabilities_found += 1
                else:
                    scope["false_positives"] += 1
                    false_positives += 1
            elif case["known_vulnerable"]:
                scope["missed_vulnerabilities"] += 1
        runtime = time.perf_counter() - started
        return {
            "stage": stage,
            "requests_flagged_for_audit": len(selected_cases),
            "true_vulnerabilities_found": vulnerabilities_found,
            "false_positives": false_positives,
            "missed_vulnerabilities": positives - vulnerabilities_found,
            "http_requests_sent": 0,
            "runtime_seconds": round(runtime, 6),
            "vulnerability_recall": vulnerabilities_found / positives,
            "inconclusive": 0,
            "unresolved_requests": 0,
            "by_scope": by_scope,
            "finding_semantics": (
                "Screening-only row: ground-truth-positive candidates surfaced; no replay is run."
            ),
        }

    for case in selected_cases:
        by_scope[case["scope"]]["requests_flagged_for_audit"] += 1
        result = None
        if case["scope"] == "testbed":
            result = audit_target(case["testbed"], case["target"])
            if stage == "full_system":
                safe_policy_probe_testbed(case)
        elif case["target"] is not None:
            result = audit_target(case["app_adapter"], case["target"])
            if stage == "full_system":
                safe_policy_probe_real(case)
        else:
            result = {
                "verdict": "INCONCLUSIVE",
                "why": "No application adapter/state oracle is implemented for this request.",
            }
            if stage == "full_system":
                safe_policy_probe_real(case)

        if result is None:
            unresolved += 1
            by_scope[case["scope"]]["unresolved_requests"] += 1
        else:
            verdict = result["verdict"]
            case["replay_verdict"] = verdict
            if verdict == "INCONCLUSIVE":
                inconclusive += 1
                by_scope[case["scope"]]["inconclusive"] += 1
            vulnerable = verdict in VULNERABLE_VERDICTS
            if case["known_vulnerable"] and vulnerable:
                vulnerabilities_found += 1
                by_scope[case["scope"]]["true_vulnerabilities_found"] += 1
            elif not case["known_vulnerable"] and vulnerable:
                false_positives += 1
                by_scope[case["scope"]]["false_positives"] += 1

    runtime = time.perf_counter() - started
    for scope in by_scope:
        scope_positives = sum(
            case["scope"] == scope and case["known_vulnerable"]
            for case in cases
        )
        by_scope[scope]["missed_vulnerabilities"] = (
            scope_positives - by_scope[scope]["true_vulnerabilities_found"]
        )
        by_scope[scope]["http_requests_sent"] = REQUEST_COUNTER[scope]
    return {
        "stage": stage,
        "requests_flagged_for_audit": len(selected_cases),
        "true_vulnerabilities_found": vulnerabilities_found,
        "false_positives": false_positives,
        "missed_vulnerabilities": positives - vulnerabilities_found,
        "http_requests_sent": sum(REQUEST_COUNTER.values()),
        "runtime_seconds": round(runtime, 6),
        "vulnerability_recall": vulnerabilities_found / positives,
        "inconclusive": inconclusive,
        "unresolved_requests": unresolved,
        "by_scope": by_scope,
        "finding_semantics": (
            "Replay-backed findings: NO_SERVER_PROTECTION and WEAK_TOKEN count as vulnerable. "
            "HEADER_CHECK_ONLY and TOKEN_PROTECTED do not. Missing state oracles are represented "
            "as INCONCLUSIVE; inconclusive and any unresolved cases count as missed when "
            "ground truth is vulnerable."
        ),
    }


def render_markdown(report):
    rows = []
    for stage in report["stages"]:
        rows.append(
            f'| {stage["label"]} | {stage["requests_flagged_for_audit"]} | '
            f'{stage["true_vulnerabilities_found"]} | {stage["false_positives"]} | '
            f'{stage["missed_vulnerabilities"]} | {stage["inconclusive"]} | '
            f'{stage["http_requests_sent"]} | '
            f'{stage["runtime_seconds"]:.3f}s | {stage["vulnerability_recall"]:.1%} |'
        )
    d = report["derived"]
    recovered_candidates = d["override_additional_vulnerabilities"]
    candidate_word = "candidate" if recovered_candidates == 1 else "candidates"
    http_delta = d["full_system_http_delta_percent"]
    http_comparison = (
        f'{http_delta:.1f}% more HTTP requests'
        if http_delta >= 0 else
        f'{abs(http_delta):.1f}% fewer HTTP requests'
    )
    return f"""# Component Ablation

Ground truth is read from the existing `testbed/ground_truth.csv` (54 testbed
configurations). The script checks IDs against the evaluator and does not
regenerate the labels. Four manually labeled cases from
`results/ml_on_real_apps.md` are also included, for 58 cases total.

| Variant | Requests flagged for audit | True vulnerabilities found / surfaced | False positives | Missed vulnerabilities | Inconclusive | HTTP requests sent | Runtime | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
{chr(10).join(rows)}

ML-only selects **{d["ml_only_flagged_percent_of_all"]:.1f}% fewer cases for
replay** than replay-everything while surfacing **{d["ml_only_recall"]:.1%}**
of ground-truth vulnerabilities. The override raises screening recall to
**{d["ml_override_recall"]:.1%}**, recovering
**{recovered_candidates} additional known-vulnerable {candidate_word}**.
Full-system replay confirms
**{d["full_system_recall"]:.1%}** of known vulnerabilities, with
**{http_comparison}** than replay-everything.

## Measurement and labels

- Total denominator: {d["ground_truth_cases"]} cases, of which
  {d["ground_truth_vulnerabilities"]} are labeled vulnerable.
- `NO_SERVER_PROTECTION` and `WEAK_TOKEN` count as vulnerable.
  `TOKEN_PROTECTED` and `HEADER_CHECK_ONLY` count as non-vulnerable for this
  strict replay-confirmed metric. `INCONCLUSIVE` is separate and counts as a
  miss when the ground truth is vulnerable.
- ML-only and ML + override are screening-only rows: positive and false-positive
  counts indicate candidates selected against ground truth, not replay
  confirmations. They send no HTTP requests. Replay-everything and full-system
  run replay for selected supported testbed and real-app requests; those rows
  count replay-backed verdicts.
- In the table, “true vulnerabilities found” means “surfaced” for the first two
  rows and “confirmed by replay” for the latter two. `INCONCLUSIVE` and missing
  oracles are not counted as findings.
- False positives in screening rows are selected cases whose ground-truth label
  is non-vulnerable; in replay rows they are vulnerable scanner verdicts on
  non-vulnerable ground-truth cases.
- The full-system policy probe is sent without captured action parameters, so
  it cannot repeat the state-changing action. Its HTTP request is counted; its
  policy verdict does not relabel the primary replay verdict.
- Timings and HTTP counts are one local run. Model loading, container startup,
  browser capture and testbed capture setup/login traffic are excluded. Audits,
  state-oracle calls and full-system policy probes are included.

## Limitations

- The real-app sample has only four cases from DVWA and bWAPP. The stored DVWA
  case uses the captured state-changing request (score 0.296); the earlier
  0.036 page-view sample was replaced post hoc. The bWAPP secret-change case
  has no implemented oracle and is reported as `INCONCLUSIVE`.
- Real apps use session-cookie authentication. The adapters support at most two
  identities; bWAPP has only its single demo account in this setup and cannot
  exercise a two-account token comparison.
- The testbed is built for this project, not an independent benchmark. Two
  opaque short/low-entropy token configurations still produce `INCONCLUSIVE`.
- Policy findings are reported as a separate layer and are not mixed with the
  replay verdict ground truth.

Per-scope counts, individual candidate decisions, the verdict mapping, and
measured runtimes are in `results/ablation.json`. The full-system miss IDs,
request shapes, scores, and the unsupported ML+override candidate are discussed
in `results/ablation_miss_analysis.md`.
"""


def main():
    global MODEL
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    with (ROOT / "train" / "model_raw_meta.json").open(encoding="utf-8") as file:
        meta = json.load(file)
    if meta["threshold"] != THRESHOLD:
        raise ValueError(f"Expected threshold {THRESHOLD}, got {meta['threshold']}")
    MODEL = joblib.load(MODEL_PATH)

    testbed_cases = []
    original_request = requests.sessions.Session.request
    temp_logs = tempfile.TemporaryDirectory()
    previous_log_dir = audit_module.REPLAY_LOG_DIR
    previous_log_path = audit_module._REPLAY_LOG_PATH

    def counted_request(session, method, url, *args, **kwargs):
        if "127.0.0.1:56" in url:
            REQUEST_COUNTER["testbed"] += 1
        elif "localhost:8080" in url or "localhost:8081" in url:
            REQUEST_COUNTER["real_apps"] += 1
        return original_request(session, method, url, *args, **kwargs)

    requests.sessions.Session.request = counted_request
    audit_module.REPLAY_LOG_DIR = Path(temp_logs.name)
    audit_module._REPLAY_LOG_PATH = None
    try:
        testbed_cases = prepare_testbed_cases()
        real_cases = prepare_real_cases()
        cases = testbed_cases + real_cases
        stages = []
        for key, label in [
            ("ml_only", "ML only (0.24)"),
            ("ml_override", "ML + override"),
            ("replay_everything", "Replay everything"),
            ("full_system", "Full system (ML + override + replay + policy audit)"),
        ]:
            stages.append(run_stage(key, cases) | {"label": label})

        ml_only, ml_override, replay_all, full = stages
        derived = {
            "ml_only_flagged_percent_of_all": 100 * (
                1 - ml_only["requests_flagged_for_audit"]
                / replay_all["requests_flagged_for_audit"]
            ),
            "ml_only_recall": ml_only["vulnerability_recall"],
            "ml_override_recall": ml_override["vulnerability_recall"],
            "full_system_recall": full["vulnerability_recall"],
            "override_additional_candidates": (
                ml_override["requests_flagged_for_audit"]
                - ml_only["requests_flagged_for_audit"]
            ),
            "override_additional_vulnerabilities": (
                ml_override["true_vulnerabilities_found"]
                - ml_only["true_vulnerabilities_found"]
            ),
            "full_system_http_delta_percent": 100 * (
                full["http_requests_sent"] / replay_all["http_requests_sent"] - 1
            ),
            "ground_truth_vulnerabilities": sum(
                case["known_vulnerable"] for case in cases
            ),
            "ground_truth_cases": len(cases),
        }
        report = {
            "experiment": "CSRFHunter component ablation",
            "threshold": THRESHOLD,
            "ground_truth": {
                "testbed_file": "testbed/ground_truth.csv",
                "testbed_labels_regenerated": False,
                "testbed_cases": len(testbed_cases),
                "post_hoc_corrections": [
                    {
                        "change": "Replaced dvwa_password_change_page with dvwa_password_change",
                        "reason": (
                            "The former 0.036 score was a page view, not a state-changing request. "
                            "The replacement uses the captured state-changing GET scored 0.296."
                        ),
                        "expected_label_changed": False,
                    },
                    {
                        "change": "Expanded generic sensitive-parameter substring hints",
                        "reason": "Added pw, pwd, pass, passwd, and secret as requested.",
                    },
                    {
                        "change": "Represented unsupported bWAPP secret replay as INCONCLUSIVE",
                        "reason": "No adapter/state oracle exists for the action.",
                    },
                ],
                "real_app_cases": [
                    {
                        "case_id": row["case_id"],
                        "app": row["app"],
                        "known_vulnerable": row["known_vulnerable"],
                        "score": row["score"],
                        "note": row.get("note"),
                        "parameter_names": sorted(row["params"]),
                    }
                    for row in REAL_CASES
                ],
                "vulnerable_verdict_mapping": sorted(VULNERABLE_VERDICTS),
                "non_vulnerable_verdict_mapping": [
                    "HEADER_CHECK_ONLY", "TOKEN_PROTECTED"
                ],
                "inconclusive_is_separate": True,
            },
            "stages": stages,
            "derived": derived,
            "candidates": [
                {
                    "case_id": case["case_id"],
                    "scope": case["scope"],
                    "expected": case["expected"],
                    "known_vulnerable": case["known_vulnerable"],
                    "score": round(case["score"], 6),
                    "ml_flagged": case["ml_flagged"],
                    "override_hints": case["override_hints"],
                    "has_replay_oracle": (
                        case["target"] is not None
                        if case["scope"] == "real_apps" else True
                    ),
                    "replay_verdict": case.get("replay_verdict"),
                    "note": case.get("note"),
                }
                for case in cases
            ],
        }
        OUTPUT_JSON.parent.mkdir(parents=True, exist_ok=True)
        OUTPUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
        OUTPUT_MD.write_text(render_markdown(report), encoding="utf-8")
        for stage in stages:
            print(
                f'{stage["label"]}: candidates={stage["requests_flagged_for_audit"]}, '
                f'found={stage["true_vulnerabilities_found"]}, '
                f'false_positives={stage["false_positives"]}, '
                f'missed={stage["missed_vulnerabilities"]}, '
                f'http={stage["http_requests_sent"]}, '
                f'runtime={stage["runtime_seconds"]:.3f}s'
            )
        print(f"Saved {OUTPUT_JSON}")
        print(f"Saved {OUTPUT_MD}")
    finally:
        for case in testbed_cases:
            case["testbed"].stop()
        requests.sessions.Session.request = original_request
        audit_module.REPLAY_LOG_DIR = previous_log_dir
        audit_module._REPLAY_LOG_PATH = previous_log_path
        temp_logs.cleanup()


if __name__ == "__main__":
    main()