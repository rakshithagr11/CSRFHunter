# Ablation Post-Hoc Corrections

These are explicitly post-hoc corrections to the prior ablation setup. The
54 expected labels in `testbed/ground_truth.csv` were not edited.

1. Replaced `dvwa_password_change_page` (a page-view GET, score 0.036) with
   `dvwa_password_change`, the captured state-changing GET (score 0.296). The
   expected label remains vulnerable; only the mislabeled sample/request
   identity was corrected. The captured report confirms the change parameters
   `password_new`, `password_conf`, and `Change`. Secret values are redacted.
2. Expanded the parameter-name substring override with `pw`, `pwd`, `pass`,
   `passwd`, and `secret`, in addition to the prior hints. This is a generic
   parameter-name rule, not a rule for a particular testbed config ID.
3. The earlier corrected run treated the selected bWAPP secret-change request
   as `INCONCLUSIVE` because it predated the state oracle. In the current
   stored 58-case run, `BwappSecret` verifies the stored secret through the
   read-only `secret.php` page and records `NO_SERVER_PROTECTION`. The
   independent hand-labeled ground truth remains vulnerable.

The current implementation has a bWAPP secret-change oracle that checks the
authenticated user's secret through the read-only `secret.php` page and
restores the original value after each trial. The historical metrics below
predate this adapter and are retained for provenance; historical HTTP request
counts are omitted to avoid confusion with the current results in
`results/ablation.json` and `results/ablation.md`.

## Before

The following is the prior result in `results/ablation.json`, before the
corrections above:

| Variant | Cases selected | Vulnerabilities found / surfaced | False positives | Missed | Inconclusive | Unresolved | Historical HTTP requests (omitted) | Runtime |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ML only (0.24) | 46 | 28 | 18 | 7 | 0 | 0 | 0 | 0.157s |
| ML + override | 47 | 29 | 18 | 6 | 0 | 0 | 0 | 0.041s |
| Replay everything | 58 | 34 | 0 | 1 | 2 | 1 | omitted | 22.401s |
| Full system | 47 | 28 | 0 | 7 | 2 | 1 | 1,954 | 17.214s |

## After

| Variant | Cases selected | Vulnerabilities found / surfaced | False positives | Missed | Inconclusive | Unresolved | Historical HTTP requests (omitted) | Runtime |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ML only (0.24) | 47 | 29 | 18 | 6 | 0 | 0 | 0 | 0.113s |
| ML + override | 58 | 35 | 23 | 0 | 0 | 0 | 0 | 0.002s |
| Replay everything | 58 | 34 | 0 | 1 | 3 | 0 | omitted | 12.191s |
| Full system | 58 | 34 | 0 | 1 | 3 | 0 | 2,481 | 14.084s |

These values record an earlier corrected run and are superseded by the current
results in `results/ablation.json`, which confirm all four real-app cases,
including bWAPP Change Secret. Runtime is machine/load dependent. The expanded
substring hints selected all 54 testbed configurations because each includes
the parameter `new_pw`; this surfaced every testbed-positive but also selected
all 23 testbed negatives. That is a measurable false-positive cost of the
requested generic `pw` substring, not a change to their expected labels. In
this small pool the override eliminates candidate misses but also removes
all ML triage savings. Full-system policy probes make its HTTP total 2.4%
higher than replay-everything.

The existing testbed CSV still supplies the same 54 IDs and expected verdicts.
The only corrected positive among the real-app examples replaces the
page-view row with the actual DVWA state-changing request; its expected
vulnerable label did not change.

The score-only threshold sweep is also post hoc on the corrected pool. At
threshold 0.10 it selects all 58 cases; no threshold in the 0.05–0.50 sweep
reaches 95% recall while skipping any cases. See
`results/threshold_sweep.md`.
