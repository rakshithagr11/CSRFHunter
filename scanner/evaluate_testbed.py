"""Evaluate token and header verdicts against the testbed's independent ground truth."""
import argparse
import csv
import json
import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)
sys.path.insert(0, os.path.join(SCRIPT_DIR, "..", "testbed"))
from audit import (
    TOKEN_NAME_HINTS,
    Target,
    audit_target,
    find_token_header,
    find_token_param,
)
from testbed_app import Testbed, NEW_PW

BASE_MODES = ("none", "referer", "token", "token_ignored", "token_unbound")
TOKEN_NAMES = ["user_token", "csrf", "authenticity_token", "k"]
SHAPES = [("GET", "form"), ("POST", "form"), ("POST", "json")]
LABELS = [
    "NO_SERVER_PROTECTION",
    "HEADER_CHECK_ONLY",
    "WEAK_TOKEN",
    "TOKEN_PROTECTED",
    "INCONCLUSIVE",
]


def config_id(mode, method, body, token_name, suffix=None):
    base = f"{mode}__{method.lower()}__{body}__{token_name or 'none'}"
    return f"{base}__{suffix}" if suffix else base


def make_configs():
    configs = []
    for mode in BASE_MODES:
        for method, body in SHAPES:
            if mode.startswith("token"):
                configs.extend(
                    {
                        "mode": mode,
                        "method": method,
                        "body": body,
                        "token_name": name,
                        "hidden_token": True,
                        "is_new": False,
                    }
                    for name in TOKEN_NAMES
                )
            else:
                configs.append(
                    {
                        "mode": mode,
                        "method": method,
                        "body": body,
                        "token_name": None,
                        "hidden_token": True,
                        "is_new": False,
                    }
                )
    configs.extend(
        [
            {"mode": "token", "method": "GET", "body": "form",
             "token_name": "x", "hidden_token": True, "is_new": True},
            {"mode": "token", "method": "POST", "body": "form",
             "token_name": "_t", "hidden_token": False, "is_new": True},
            {"mode": "token", "method": "POST", "body": "json",
             "token_name": "nonce", "hidden_token": False, "is_new": True},
            {"mode": "token", "method": "GET", "body": "form",
             "token_name": "a1b2", "hidden_token": False, "is_new": True},
        ]
    )
    configs.extend(
        [
            {
                "mode": "none", "method": "POST", "body": "form",
                "token_name": None, "hidden_token": False, "include_token_field": False,
                "extra_hidden_fields": {"action": "update"},
                "adversarial_name": "hidden_constant_field",
            },
            {
                "mode": "token_static", "method": "POST", "body": "form",
                "token_name": "x", "hidden_token": True,
                "adversarial_name": "static_shared_token",
            },
            {
                "mode": "origin_absent_allow", "method": "POST", "body": "form",
                "token_name": None, "hidden_token": False,
                "adversarial_name": "origin_check_allows_absent",
            },
            {
                "mode": "referer_substring", "method": "POST", "body": "form",
                "token_name": None, "hidden_token": False,
                "foreign_referer": "http://evil.test/?target.test",
                "adversarial_name": "referer_substring_bypass",
            },
            {
                "mode": "token_rotating", "method": "POST", "body": "form",
                "token_name": "_rotate", "hidden_token": True,
                "adversarial_name": "per_request_rotating_token",
            },
            {
                "mode": "custom_header", "method": "POST", "body": "form",
                "token_name": "header_token", "hidden_token": False,
                "token_header": "X-CSRF-Token",
                "adversarial_name": "custom_header_token",
            },
            {
                "mode": "token_short", "method": "POST", "body": "form",
                "token_name": "x", "hidden_token": False,
                "adversarial_name": "short_opaque_token",
            },
            {
                "mode": "token_low_entropy", "method": "POST", "body": "form",
                "token_name": "low", "hidden_token": False,
                "adversarial_name": "low_entropy_opaque_token",
            },
        ]
    )
    for config in configs:
        config["config_id"] = config_id(
            config["mode"], config["method"], config["body"], config["token_name"],
            config.get("adversarial_name"),
        )
        config.setdefault("hidden_token", True)
        config.setdefault("extra_hidden_fields", {})
        config.setdefault("token_header", None)
        config.setdefault("foreign_referer", None)
        config.setdefault("include_token_field", True)
        config.setdefault("is_new", True if config.get("adversarial_name") else False)
    return configs


def read_ground_truth(configs, path):
    expected_ids = {config["config_id"] for config in configs}
    if len(expected_ids) != len(configs):
        raise ValueError("Generated testbed configuration IDs are not unique.")

    labels = {}
    with open(path, newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        if reader.fieldnames != ["config_id", "expected_verdict"]:
            raise ValueError(
                "Ground-truth CSV must have exactly the columns "
                "'config_id,expected_verdict'."
            )
        for line_number, row in enumerate(reader, start=2):
            config_id = (row["config_id"] or "").strip()
            verdict = (row["expected_verdict"] or "").strip()
            if not config_id or not verdict:
                raise ValueError(f"Ground-truth row {line_number} has a blank ID or verdict.")
            if config_id in labels:
                raise ValueError(f"Ground truth contains duplicate config ID {config_id!r}.")
            if verdict not in LABELS:
                raise ValueError(
                    f"Ground-truth row {line_number} has unknown verdict {verdict!r}."
                )
            labels[config_id] = verdict

    missing = sorted(expected_ids - labels.keys())
    unexpected = sorted(labels.keys() - expected_ids)
    if missing or unexpected:
        details = []
        if missing:
            details.append(f"missing labels for: {', '.join(missing)}")
        if unexpected:
            details.append(f"unknown config IDs: {', '.join(unexpected)}")
        raise ValueError("Ground-truth configuration mismatch; " + "; ".join(details))
    return labels


def evaluation_exit_code(rows):
    if any(row["outcome"] == "WRONG" for row in rows):
        return 1
    if any(row["outcome"] == "inconclusive" for row in rows):
        return 2
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="results/testbed_adversarial_after.json")
    parser.add_argument("--ground-truth", default="testbed/ground_truth.csv")
    parser.add_argument("--baseline", default="results/testbed_after_token_detection.json")
    args = parser.parse_args()

    configs = make_configs()
    try:
        ground_truth = read_ground_truth(configs, args.ground_truth)
    except (OSError, ValueError) as error:
        print(f"Ground-truth validation failed: {error}", file=sys.stderr)
        raise SystemExit(3) from error
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    rows = []
    port = 5300
    for config in configs:
        port += 1
        tb = Testbed(
            config["mode"], config["method"], port,
            token_name=config["token_name"] or "user_token",
            body=config["body"], hidden_token=config["hidden_token"],
            extra_hidden_fields=config["extra_hidden_fields"],
            include_token_field=config["include_token_field"],
        )
        try:
            captured = {"new_pw": [NEW_PW]}
            hidden_fields, other_params = [], {}
            alice_headers, bob_headers = {}, {}
            alice_bob_differ = False
            if (config["mode"].startswith("token") or config["mode"] == "custom_header"
                    or config.get("extra_hidden_fields")):
                alice = tb.capture_form("alice")
                bob = tb.capture_form("bob")
                captured.update({name: [value] for name, value in alice["params"].items()})
                hidden_fields = alice["hidden_fields"]
                other_params = bob["params"]
                alice_headers = alice["headers"]
                bob_headers = bob["headers"]
                alice_bob_differ = (
                    config["token_name"] in alice["params"]
                    and config["token_name"] in bob["params"]
                    and alice["params"][config["token_name"]] != bob["params"][config["token_name"]]
                    if config["token_name"] in alice["params"] else False
                )
            detected = find_token_param(captured, hidden_fields, other_params)
            detected_header = find_token_header(alice_headers, bob_headers)
            if detected is None:
                detection_evidence = "none"
            elif any(hint in detected.lower() for hint in TOKEN_NAME_HINTS):
                detection_evidence = "parameter_name"
            elif detected in hidden_fields:
                detection_evidence = "hidden_field"
            else:
                detection_evidence = "different_high_entropy_alice_bob_values"
            if detected_header:
                detection_evidence = "recognized_custom_header"
            plain = {key: value[0] for key, value in captured.items() if key != detected}
            same_referer = tb.url + "/form"
            if config["mode"] == "referer_substring":
                same_referer += "?target.test"
            target = Target(
                name=config["config_id"], method=config["method"],
                url=tb.url + "/change", params=plain,
                same_origin=tb.url, same_referer=same_referer,
                token_param=detected, body_format=config["body"],
                token_header=detected_header,
                foreign_referer=config["foreign_referer"],
                token_candidate_value=(
                    captured[detected][0] if detected and captured.get(detected) else None
                ),
            )
            got = audit_target(tb, target)["verdict"]
            token_name = config["token_name"]
            expected = ground_truth[config["config_id"]]
            row = {
                "config_id": config["config_id"],
                "mode": config["mode"],
                "shape": f'{config["method"]}/{config["body"]}',
                "token_name": token_name or "-",
                "token_setting": {
                    "server_mode": config["mode"],
                    "hidden_field": bool(set(hidden_fields) & set(captured)),
                    "alice_bob_values_differ": alice_bob_differ,
                    "token_header": config["token_header"],
                },
                "detected": detected,
                "detected_header": detected_header,
                "detection_evidence": detection_evidence,
                "expected": expected,
                "got": got,
                "ok": got == expected,
                "is_new": config["is_new"],
            }
            rows.append(row)
        finally:
            tb.stop()

    for row in rows:
        row["outcome"] = "correct" if row["ok"] else (
            "inconclusive" if row["got"] == "INCONCLUSIVE" else "WRONG"
        )

    matrix = {expected: {predicted: 0 for predicted in LABELS} for expected in LABELS}
    for row in rows:
        matrix[row["expected"]][row["got"]] += 1
    decided = [row for row in rows if row["got"] != "INCONCLUSIVE"]
    legacy_name_hint_configs = [
        row for row in rows
        if not row["is_new"] and (
            row["mode"] in ("none", "referer")
            or row["token_name"] in ("user_token", "csrf", "authenticity_token")
        )
    ]
    if any(not row["ok"] for row in legacy_name_hint_configs):
        raise AssertionError("A configuration previously passing with name matching changed verdict.")
    baseline_comparison = None
    if os.path.exists(args.baseline):
        with open(args.baseline, encoding="utf-8") as file:
            baseline_rows = json.load(file)["configurations"]
        current_by_id = {row["config_id"]: row for row in rows}
        missing_ids = [row["config_id"] for row in baseline_rows
                       if row["config_id"] not in current_by_id]
        changed_verdicts = [
            {
                "config_id": row["config_id"],
                "baseline": row["got"],
                "current": current_by_id[row["config_id"]]["got"],
            }
            for row in baseline_rows
            if row["config_id"] in current_by_id
            and row["got"] != current_by_id[row["config_id"]]["got"]
        ]
        if missing_ids or changed_verdicts:
            raise AssertionError(
                f"Prior configuration regression: {len(missing_ids)} missing, "
                f"{len(changed_verdicts)} changed verdicts."
            )
        baseline_comparison = {
            "baseline_file": args.baseline,
            "baseline_count": len(baseline_rows),
            "preserved_count": len(baseline_rows) - len(missing_ids),
            "missing_config_ids": missing_ids,
            "changed_verdicts": changed_verdicts,
        }

    baseline_got = {
        "token": "INCONCLUSIVE",
        "token_ignored": "NO_SERVER_PROTECTION",
        "token_unbound": "INCONCLUSIVE",
    }
    baseline_nine = [
        {
            "config_id": row["config_id"],
            "expected_verdict": row["expected"],
            "scanner_verdict_before_detection_change": baseline_got[row["mode"]],
            "scanner_verdict_after_detection_change": row["got"],
            "token_setting": row["token_setting"],
        }
        for row in rows
        if not row["is_new"] and row["token_name"] == "k"
    ]
    report = {
        "test": "scanner/evaluate_testbed.py",
        "configuration_count": len(rows),
        "summary": {
            "correct": sum(row["ok"] for row in rows),
            "inconclusive": sum(row["got"] == "INCONCLUSIVE" for row in rows),
            "wrong": sum(not row["ok"] and row["got"] != "INCONCLUSIVE" for row in rows),
        },
        "accuracy_all": sum(row["ok"] for row in rows) / len(rows),
        "accuracy_decided_only": (
            sum(row["ok"] for row in decided) / len(decided) if decided else None
        ),
        "confusion_matrix": {
            "rows": "expected verdict",
            "columns": "scanner verdict (INCONCLUSIVE retained as its own column)",
            "labels": LABELS,
            "counts": matrix,
        },
        "previously_correct_configurations_preserved": (
            baseline_comparison["preserved_count"] if baseline_comparison else None
        ),
        "name_hint_regression_check_count": len(legacy_name_hint_configs),
        "baseline_comparison": baseline_comparison,
        "new_opaque_name_configurations": [row for row in rows if row["is_new"]],
        "new_name_note": (
            "nonce was already present in TOKEN_NAME_HINTS; x, _t, and a1b2 exercise "
            "hidden-field or cross-account entropy evidence without a recognized name."
        ),
        "ground_truth_note": (
            "Ground truth comes from testbed server configuration. WEAK_TOKEN denotes a "
            "recognized token that is bypassable; NO_SERVER_PROTECTION denotes an unprotected "
            "endpoint, including a low-entropy hidden non-token field that the server ignores."
        ),
        "known_limitations": [
            {
                "config_id": row["config_id"],
                "expected": row["expected"],
                "got": row["got"],
                "reason": (
                    "Opaque value is shorter than 8 characters or has insufficient entropy; "
                    "it is not a hidden field and its name is not a token hint."
                ),
            }
            for row in rows
            if row["got"] == "INCONCLUSIVE" and row["mode"] in ("token_short", "token_low_entropy")
        ],
        "adversarial_configurations": [
            row for row in rows if row["config_id"].endswith((
                "hidden_constant_field", "static_shared_token", "origin_check_allows_absent",
                "referer_substring_bypass", "per_request_rotating_token",
                "custom_header_token", "short_opaque_token", "low_entropy_opaque_token",
            ))
        ],
        "baseline_nine_opaque_k_cases": baseline_nine,
        "configurations": rows,
    }
    with open(args.out, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)

    print(f'{len(rows)} configurations')
    print(f'  correct: {report["summary"]["correct"]}')
    print(f'  inconclusive: {report["summary"]["inconclusive"]}')
    print(f'  wrong: {report["summary"]["wrong"]}')
    print(f'  accuracy (all): {report["accuracy_all"]:.3f}')
    print(f'  accuracy (decided): {report["accuracy_decided_only"]:.3f}')
    print(f'  previously correct configurations preserved: '
          f'{report["previously_correct_configurations_preserved"]}')
    print("\nConfusion matrix (rows=expected, columns=predicted):")
    print("expected\\predicted," + ",".join(LABELS))
    for expected in LABELS:
        print(expected + "," + ",".join(str(matrix[expected][predicted]) for predicted in LABELS))
    print(f"\nSaved {args.out}")
    print(f"Read and validated {len(ground_truth)} labels from {args.ground_truth}")
    wrong_rows = [row for row in rows if row["outcome"] == "WRONG"]
    inconclusive_rows = [row for row in rows if row["outcome"] == "inconclusive"]
    exit_code = evaluation_exit_code(rows)
    if exit_code == 1:
        for row in wrong_rows:
            print(f'  WRONG        {row["config_id"]}: expected={row["expected"]} got={row["got"]}')
    elif exit_code == 2:
        for row in inconclusive_rows:
            print(f'  INCONCLUSIVE {row["config_id"]}: expected={row["expected"]} got={row["got"]}')
    if exit_code:
        raise SystemExit(exit_code)


if __name__ == "__main__":
    main()
