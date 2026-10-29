# Threshold Sweep

Computed from the stored scores in `results/ablation.json`; this sweep does
not perform replay or send HTTP requests. It includes the 54 testbed cases and
four hand-labeled DVWA/bWAPP requests (58 total, 35 labeled
vulnerable).

| Threshold | Cases selected | Vulnerabilities surfaced | False-positive candidates | Vulnerabilities missed | Recall | Cases skipped |
|---:|---:|---:|---:|---:|---:|---:|
| 0.05 | 58 | 35 | 23 | 0 | 100.0% | 0 |
| 0.10 | 58 | 35 | 23 | 0 | 100.0% | 0 |
| 0.15 | 51 | 31 | 20 | 4 | 88.6% | 7 |
| 0.20 | 51 | 31 | 20 | 4 | 88.6% | 7 |
| 0.24 | 47 | 29 | 18 | 6 | 82.9% | 11 |
| 0.25 | 47 | 29 | 18 | 6 | 82.9% | 11 |
| 0.30 | 46 | 28 | 18 | 7 | 80.0% | 12 |
| 0.35 | 46 | 28 | 18 | 7 | 80.0% | 12 |
| 0.40 | 46 | 28 | 18 | 7 | 80.0% | 12 |
| 0.45 | 42 | 25 | 17 | 10 | 71.4% | 16 |
| 0.50 | 42 | 25 | 17 | 10 | 71.4% | 16 |

## Candidate operating point

No threshold in the sweep reached 95% recall while skipping cases.

At the existing Mitch-derived threshold of 0.24, the sweep selects
**47** cases, surfaces
**29/35** vulnerabilities
(**82.9% recall**), and skips
**11** cases.

This is a post-hoc curve on a small evaluation pool, not a held-out estimate.
After replacing the DVWA page-view example with its captured state-changing
request (score 0.296), thresholds at or below 0.10 select the entire pool and
therefore save no cases. No swept threshold reaches 95% recall while skipping
any cases.

See `results/threshold_sweep.json` for machine-readable values.
