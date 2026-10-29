"""Threshold-only sweep over scored ablation cases; sends no HTTP requests."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "results" / "ablation.json"
OUTPUT_JSON = ROOT / "results" / "threshold_sweep.json"
OUTPUT_MD = ROOT / "results" / "threshold_sweep.md"


def main():
    report = json.loads(INPUT.read_text(encoding="utf-8"))
    cases = report["candidates"]
    positives = sum(case["known_vulnerable"] for case in cases)
    if not cases or not positives:
        raise ValueError("A threshold sweep requires cases and positive labels.")

    thresholds = sorted({round(i / 100, 2) for i in range(5, 51, 5)} | {0.24})
    rows = []
    for threshold in thresholds:
        selected = [
            case for case in cases
            if case["score"] >= threshold
        ]
        surfaced = sum(case["known_vulnerable"] for case in selected)
        rows.append({
            "threshold": threshold,
            "cases_selected": len(selected),
            "vulnerabilities_surfaced": surfaced,
            "false_positive_candidates": len(selected) - surfaced,
            "vulnerabilities_missed": positives - surfaced,
            "recall": surfaced / positives,
            "cases_skipped": len(cases) - len(selected),
        })

    operating_points = [
        row for row in rows
        if row["recall"] >= 0.95 and row["cases_skipped"] > 0
    ]
    operating_point = max(operating_points, key=lambda row: row["threshold"]) if operating_points else None
    baseline = next(row for row in rows if row["threshold"] == 0.24)

    output = {
        "experiment": "Threshold sweep over stored ablation scores",
        "source": "results/ablation.json",
        "http_requests_sent": 0,
        "cases": len(cases),
        "ground_truth_vulnerabilities": positives,
        "thresholds": rows,
        "mitch_threshold_point": baseline,
        "highest_threshold_at_or_above_95_percent_recall_while_skipping_cases": operating_point,
        "scope_note": (
            "This is a post-hoc operating point on a 58-case, project-built "
            "testbed plus four manually labeled real-app requests, not a held-out "
            "threshold estimate."
        ),
    }
    OUTPUT_JSON.write_text(json.dumps(output, indent=2), encoding="utf-8")

    table = "\n".join(
        f'| {row["threshold"]:.2f} | {row["cases_selected"]} | '
        f'{row["vulnerabilities_surfaced"]} | {row["false_positive_candidates"]} | '
        f'{row["vulnerabilities_missed"]} | {row["recall"]:.1%} | '
        f'{row["cases_skipped"]} |'
        for row in rows
    )
    op_text = (
        "No threshold in the sweep reached 95% recall while skipping cases."
        if operating_point is None else
        f'Threshold **{operating_point["threshold"]:.2f}** selected '
        f'**{operating_point["cases_selected"]}/{len(cases)}** cases and surfaced '
        f'**{operating_point["vulnerabilities_surfaced"]}/{positives}** '
        f'vulnerabilities (**{operating_point["recall"]:.1%} recall**), skipping '
        f'**{operating_point["cases_skipped"]}** case.'
    )
    markdown = f"""# Threshold Sweep

Computed from the stored scores in `results/ablation.json`; this sweep does
not perform replay or send HTTP requests. It includes the 54 testbed cases and
four hand-labeled DVWA/bWAPP requests (58 total, {positives} labeled
vulnerable).

| Threshold | Cases selected | Vulnerabilities surfaced | False-positive candidates | Vulnerabilities missed | Recall | Cases skipped |
|---:|---:|---:|---:|---:|---:|---:|
{table}

## Candidate operating point

{op_text}

At the existing Mitch-derived threshold of 0.24, the sweep selects
**{baseline["cases_selected"]}** cases, surfaces
**{baseline["vulnerabilities_surfaced"]}/{positives}** vulnerabilities
(**{baseline["recall"]:.1%} recall**), and skips
**{baseline["cases_skipped"]}** cases.

This is a post-hoc curve on a small evaluation pool, not a held-out estimate.
After replacing the DVWA page-view example with its captured state-changing
request (score 0.296), thresholds at or below 0.10 select the entire pool and
therefore save no cases. No swept threshold reaches 95% recall while skipping
any cases.

See `results/threshold_sweep.json` for machine-readable values.
"""
    OUTPUT_MD.write_text(markdown, encoding="utf-8")
    print(markdown)
    print(f"Saved {OUTPUT_JSON}")
    print(f"Saved {OUTPUT_MD}")


if __name__ == "__main__":
    main()
