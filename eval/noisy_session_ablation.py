"""Run the four-stage ablation on hand-labeled local DVWA/bWAPP captures."""
import argparse
import csv
import json
import logging
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit, urlunsplit

import joblib
import numpy as np
import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scanner"))

import audit as audit_module
from audit import audit_target
from features import extract, FEATURE_NAMES
from pipeline import bwapp_resolver, dvwa_resolver, sensitive_parameter_hints
from record_session import APP_URLS

MODEL_PATH = ROOT / "train" / "model_raw.joblib"
META_PATH = ROOT / "train" / "model_raw_meta.json"
DEFAULT_DVWA_CAPTURE = ROOT / "data" / "sessions" / "dvwa_session_full.json"
DEFAULT_BWAPP_CAPTURE = ROOT / "data" / "sessions" / "bwapp_session_full.json"
DEFAULT_LABELS = ROOT / "data" / "sessions" / "session_labels.csv"
DEFAULT_JSON = ROOT / "results" / "noisy_session_ablation.json"
DEFAULT_MARKDOWN = ROOT / "results" / "noisy_session_ablation.md"
VULNERABLE_VERDICTS = {"NO_SERVER_PROTECTION", "WEAK_TOKEN"}


def display_path(path):
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.name


def parse_params(request):
    parts = urlsplit(request["url"])
    params = parse_qs(parts.query, keep_blank_values=True)
    body = request.get("post_data") or ""
    content_type = request.get("headers", {}).get("content-type", "").lower()
    if request["method"].upper() == "POST" and body:
        if "application/json" in content_type:
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                return parts, params
            if isinstance(data, dict):
                params.update(
                    {
                        str(name): value if isinstance(value, list) else [value]
                        for name, value in data.items()
                    }
                )
        elif "multipart/form-data" not in content_type:
            params.update(parse_qs(body, keep_blank_values=True))
    return parts, params


def load_capture(path, app):
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("app") != app:
        raise ValueError(f"{path} identifies {data.get('app')!r}, expected {app!r}.")
    expected_origin = APP_URLS[app]
    if data.get("origin") != expected_origin:
        raise ValueError(f"{path} must have origin {expected_origin}.")
    requests_in_capture = data.get("requests")
    if not isinstance(requests_in_capture, list) or not requests_in_capture:
        raise ValueError(f"{path} contains no requests.")
    cases = []
    seen = set()
    expected_port = urlsplit(expected_origin).port
    for request in requests_in_capture:
        request_id = request.get("request_id")
        if not request_id or request_id in seen:
            raise ValueError(f"{path} contains a missing or duplicate request_id.")
        seen.add(request_id)
        parts, params = parse_params(request)
        if (
            parts.scheme != "http"
            or parts.hostname not in ("localhost", "127.0.0.1")
            or parts.port != expected_port
        ):
            raise ValueError(
                f"Refusing non-local or cross-app request in {path}: {request_id}."
            )
        clean_url = urlunsplit((parts.scheme, parts.hostname or "", parts.path, "", ""))
        features = extract(request["method"], clean_url, params)
        cases.append(
            {
                "app": app,
                "request_id": request_id,
                "method": request["method"].upper(),
                "url": request["url"],
                "url_noquery": urlunsplit(
                    (parts.scheme, parts.netloc, parts.path, "", "")
                ),
                "clean_url": clean_url,
                "path": parts.path,
                "origin": f"{parts.scheme}://{parts.netloc}",
                "referer": request.get("headers", {}).get("referer"),
                "headers": request.get("headers", {}),
                "hidden_fields": request.get("hidden_fields", []),
                "params": params,
                "features": features,
                "override_hints": sensitive_parameter_hints(params),
            }
        )
    return cases


def read_labels(path, cases):
    with path.open(newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        expected_columns = {
            "app",
            "request_id",
            "is_state_changing",
            "csrf_vulnerable",
            "evidence",
        }
        if not reader.fieldnames or not expected_columns.issubset(reader.fieldnames):
            raise ValueError(
                "Labels CSV must include app, request_id, is_state_changing, "
                "csrf_vulnerable, and evidence columns."
            )
        rows = list(reader)

    labels = {}
    for row in rows:
        key = (row["app"].strip().lower(), row["request_id"].strip())
        if key in labels:
            raise ValueError(f"Duplicate label for {key[0]} request {key[1]}.")
        state_changing = row["is_state_changing"].strip().lower()
        vulnerable = row["csrf_vulnerable"].strip().lower()
        if state_changing not in ("yes", "no") or vulnerable not in ("yes", "no"):
            raise ValueError(
                f"Both labels must be yes/no for {key[0]} request {key[1]}."
            )
        if vulnerable == "yes" and state_changing != "yes":
            raise ValueError(
                f"{key[0]} request {key[1]} is labeled vulnerable but not state-changing."
            )
        if not row["evidence"].strip():
            raise ValueError(f"Missing hand-written evidence for {key[0]} request {key[1]}.")
        labels[key] = {
            "is_state_changing": state_changing == "yes",
            "csrf_vulnerable": vulnerable == "yes",
            "evidence": row["evidence"].strip(),
        }

    expected = {(case["app"], case["request_id"]) for case in cases}
    missing = expected - labels.keys()
    extra = labels.keys() - expected
    if missing or extra:
        details = []
        if missing:
            details.append(f"{len(missing)} captured requests lack labels")
        if extra:
            details.append(f"{len(extra)} labels do not match a captured request")
        raise ValueError("Label/capture mismatch: " + "; ".join(details))
    for case in cases:
        case.update(labels[(case["app"], case["request_id"])])
    if not any(case["csrf_vulnerable"] for case in cases):
        raise ValueError("At least one hand-labeled vulnerable request is required.")
    return cases


def score_cases(cases, model):
    probabilities = model.predict_proba(
        np.asarray([case["features"] for case in cases], dtype=float)
    )[:, 1]
    for case, score in zip(cases, probabilities):
        case["score"] = float(score)
        case["ml_flagged"] = case["score"] >= 0.24
        case["selected_with_override"] = (
            case["ml_flagged"] or bool(case["override_hints"])
        )


def selected(case, stage):
    if stage == "ml_only":
        return case["ml_flagged"]
    if stage in ("ml_override", "full_system"):
        return case["selected_with_override"]
    return stage == "replay_everything"


def run_stage(stage, cases, resolvers, request_counter):
    start = time.perf_counter()
    selected_cases = [case for case in cases if selected(case, stage)]
    positives = sum(case["csrf_vulnerable"] for case in cases)
    found = false_positives = inconclusive = policy_assessments = 0

    for case in cases:
        case.setdefault("stage_results", {})[stage] = {
            "selected": selected(case, stage),
            "replay_verdict": None,
            "policy_verdict": None,
        }

    for case in selected_cases:
        result_row = case["stage_results"][stage]
        if stage in ("ml_only", "ml_override"):
            if case["csrf_vulnerable"]:
                found += 1
            else:
                false_positives += 1
            continue
        if not case["is_state_changing"]:
            result_row["replay_verdict"] = "NOT_STATE_CHANGING"
            continue

        resolver = resolvers[case["app"]]
        resolved = resolver(case)
        if resolved is None:
            result_row["replay_verdict"] = "INCONCLUSIVE"
            inconclusive += 1
            continue

        adapter, target = resolved
        replay = audit_target(adapter, target)
        verdict = replay["verdict"]
        result_row["replay_verdict"] = verdict
        if verdict == "INCONCLUSIVE":
            inconclusive += 1
        if verdict in VULNERABLE_VERDICTS:
            if case["csrf_vulnerable"]:
                found += 1
            else:
                false_positives += 1

        if stage == "full_system":
            policy = audit_module.audit_security_policies(
                case, None, replay, target
            )
            result_row["policy_verdict"] = policy["verdict"]
            result_row["policy_token_present"] = policy["token_present"]
            result_row["policy_token_enforced"] = policy["token_enforced"]
            result_row["policy_header_rejected"] = policy["header_rejected"]
            policy_assessments += 1

    if stage in ("ml_only", "ml_override"):
        missed = positives - found
    else:
        confirmed = sum(
            case["csrf_vulnerable"]
            and case["stage_results"][stage]["replay_verdict"] in VULNERABLE_VERDICTS
            for case in selected_cases
        )
        found = confirmed
        missed = positives - confirmed

    elapsed = time.perf_counter() - start
    return {
        "stage": stage,
        "requests_flagged_for_audit": len(selected_cases),
        "true_vulnerabilities_found": found,
        "false_positives": false_positives,
        "missed_vulnerabilities": missed,
        "http_requests_sent": request_counter["count"],
        "runtime_seconds": round(elapsed, 6),
        "vulnerability_recall": found / positives,
        "inconclusive": inconclusive,
        "policy_assessments": policy_assessments,
        "finding_semantics": (
            "Screening candidates compared to hand labels; no replay."
            if stage in ("ml_only", "ml_override")
            else "Replay verdicts on hand-labeled state-changing requests only. "
            "Other captured requests are selected/counted but not replayed."
        ),
    }


def build_markdown(report):
    rows = []
    for stage in report["stages"]:
        rows.append(
            f'| {stage["label"]} | {stage["requests_flagged_for_audit"]} | '
            f'{stage["true_vulnerabilities_found"]} | {stage["false_positives"]} | '
            f'{stage["missed_vulnerabilities"]} | {stage["http_requests_sent"]} | '
            f'{stage["runtime_seconds"]:.3f}s | {stage["vulnerability_recall"]:.1%} |'
        )
    labels_display = report["labels_file"]
    return f"""# Noisy-Session Ablation

This report uses two local browser-session captures and request-by-request
labels in `{labels_display}`. The assistant populated the labels from the
capture and recorded actions; the user checked them against the actions
performed. They were not independently authored or generated from scanner
output. All captures and replay targets are restricted to the configured local
DVWA and bWAPP origins.

| Variant | Requests flagged for audit | True vulnerabilities found / surfaced | False positives | Missed vulnerabilities | HTTP requests sent | Runtime | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|
{chr(10).join(rows)}

## Interpretation and constraints

- The first two rows are screening-only candidate counts against the
  hand-written `csrf_vulnerable` labels.
- Replay rows run the auditor only for requests hand-labeled
  `is_state_changing=yes`; non-action traffic is counted as selected but is not
  replayed. This avoids replaying static assets and page views.
- A selected state-changing request without a supported local app adapter is
  `INCONCLUSIVE`; inconclusive positive cases count as missed.
- The full-system policy summary reuses state-verified header/token trials and
  sends no separate request. Policy outcomes are reported per request in the
  JSON but do not change the primary replay verdict.
- Browser captures omit Cookie and Authorization headers and mask
  password-like values. CSRF token values may remain; do not share raw captures.
- Ground-truth labels must include written evidence before running this
  command. Scanner predictions are not evidence for either label.

The JSON contains case-level scores, selections, replay outcomes, and state-
verified policy assessments without request bodies or session tokens.
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dvwa", type=Path, default=DEFAULT_DVWA_CAPTURE)
    parser.add_argument("--bwapp", type=Path, default=DEFAULT_BWAPP_CAPTURE)
    parser.add_argument("--labels", type=Path, default=DEFAULT_LABELS)
    parser.add_argument("--out-json", type=Path, default=DEFAULT_JSON)
    parser.add_argument("--out-md", type=Path, default=DEFAULT_MARKDOWN)
    args = parser.parse_args()

    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    with META_PATH.open(encoding="utf-8") as file:
        meta = json.load(file)
    if meta.get("features") != FEATURE_NAMES:
        raise ValueError("Feature order mismatch between the model and features.py.")
    if meta.get("threshold") != 0.24:
        raise ValueError(f"Expected trained threshold 0.24, got {meta.get('threshold')!r}.")

    cases = load_capture(args.dvwa, "dvwa") + load_capture(args.bwapp, "bwapp")
    cases = read_labels(args.labels, cases)
    model = joblib.load(MODEL_PATH)
    score_cases(cases, model)

    dvwa = dvwa_resolver("low")
    bwapp = bwapp_resolver(str(args.bwapp), APP_URLS["bwapp"])
    resolvers = {"dvwa": dvwa, "bwapp": bwapp}
    request_counter = {"count": 0}
    original_request = requests.sessions.Session.request

    def counted_local_request(session, method, url, *args, **kwargs):
        parts = urlsplit(url)
        if (
            parts.scheme != "http"
            or parts.hostname not in ("localhost", "127.0.0.1")
            or parts.port not in (8080, 8081)
        ):
            raise RuntimeError(f"Refusing to send replay traffic outside local targets: {url}")
        request_counter["count"] += 1
        return original_request(session, method, url, *args, **kwargs)

    request_counter["count"] = 0
    previous_log_dir = audit_module.REPLAY_LOG_DIR
    previous_log_path = audit_module._REPLAY_LOG_PATH
    stages = []
    try:
        with tempfile.TemporaryDirectory() as temp_dir:
            audit_module.REPLAY_LOG_DIR = Path(temp_dir)
            audit_module._REPLAY_LOG_PATH = None
            requests.sessions.Session.request = counted_local_request
            for key, label in [
                ("ml_only", "ML only (0.24)"),
                ("ml_override", "ML + override"),
                ("replay_everything", "Replay everything"),
                ("full_system", "Full system (ML + override + replay + policy audit)"),
            ]:
                request_counter["count"] = 0
                stages.append(
                    run_stage(key, cases, resolvers, request_counter) | {"label": label}
                )
    finally:
        requests.sessions.Session.request = original_request
        audit_module.REPLAY_LOG_DIR = previous_log_dir
        audit_module._REPLAY_LOG_PATH = previous_log_path

    report = {
        "experiment": "Hand-labeled local noisy-session ablation",
        "threshold": 0.24,
        "capture_files": [
            display_path(args.dvwa),
            display_path(args.bwapp),
        ],
        "labels_file": display_path(args.labels),
        "captures_and_labels": {
            "requests": len(cases),
            "hand_labeled_vulnerabilities": sum(case["csrf_vulnerable"] for case in cases),
            "state_changing_requests": sum(case["is_state_changing"] for case in cases),
            "labels_derived_from_scanner": False,
            "allowed_origins": list(APP_URLS.values()),
        },
        "stages": stages,
        "cases": [
            {
                "app": case["app"],
                "request_id": case["request_id"],
                "method": case["method"],
                "path": case["path"],
                "score": round(case["score"], 6),
                "ml_flagged": case["ml_flagged"],
                "override_hints": case["override_hints"],
                "is_state_changing": case["is_state_changing"],
                "csrf_vulnerable": case["csrf_vulnerable"],
                "stage_results": case["stage_results"],
            }
            for case in cases
        ],
    }
    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_md.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    args.out_md.write_text(build_markdown(report), encoding="utf-8")
    for stage in stages:
        print(
            f'{stage["label"]}: candidates={stage["requests_flagged_for_audit"]}, '
            f'found={stage["true_vulnerabilities_found"]}, '
            f'false_positives={stage["false_positives"]}, '
            f'missed={stage["missed_vulnerabilities"]}, '
            f'http={stage["http_requests_sent"]}, '
            f'runtime={stage["runtime_seconds"]:.3f}s'
        )
    print(f"Saved {args.out_json}")
    print(f"Saved {args.out_md}")


if __name__ == "__main__":
    main()
