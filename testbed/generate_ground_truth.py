"""Manually regenerate labels from declared testbed server configurations.

Run from the repository root with:
    python testbed/generate_ground_truth.py

This generator is intentionally separate from scanner/evaluate_testbed.py.
Review the resulting CSV before using it as evaluation ground truth.
"""
import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scanner.evaluate_testbed import make_configs


EXPECTED_BY_MODE = {
    "none": "NO_SERVER_PROTECTION",
    "referer": "HEADER_CHECK_ONLY",
    "token": "TOKEN_PROTECTED",
    "token_ignored": "WEAK_TOKEN",
    "token_unbound": "WEAK_TOKEN",
    "token_static": "WEAK_TOKEN",
    "token_rotating": "TOKEN_PROTECTED",
    "custom_header": "TOKEN_PROTECTED",
    "token_short": "TOKEN_PROTECTED",
    "token_low_entropy": "TOKEN_PROTECTED",
    "origin_absent_allow": "NO_SERVER_PROTECTION",
    "referer_substring": "NO_SERVER_PROTECTION",
}


def main():
    configs = make_configs()
    path = ROOT / "testbed" / "ground_truth.csv"
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=["config_id", "expected_verdict"])
        writer.writeheader()
        writer.writerows(
            {
                "config_id": config["config_id"],
                "expected_verdict": EXPECTED_BY_MODE[config["mode"]],
            }
            for config in configs
        )
    print(f"Wrote {len(configs)} labels to {path}")
    print("Review the CSV before running scanner/evaluate_testbed.py.")


if __name__ == "__main__":
    main()
