# Component Ablation

Ground truth is read from the existing `testbed/ground_truth.csv` (54 testbed
configurations). The script checks IDs against the evaluator and does not
regenerate the labels. Four manually labeled cases from
`results/ml_on_real_apps.md` are also included, for 58 cases total.

| Variant | Requests flagged for audit | True vulnerabilities found / surfaced | False positives | Missed vulnerabilities | Inconclusive | HTTP requests sent | Runtime | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ML only (0.24) | 47 | 29 | 18 | 6 | 0 | 0 | 0.113s | 82.9% |
| ML + override | 58 | 35 | 23 | 0 | 0 | 0 | 0.002s | 100.0% |
| Replay everything | 58 | 34 | 0 | 1 | 3 | 2423 | 12.191s | 97.1% |
| Full system (ML + override + replay + policy audit) | 58 | 34 | 0 | 1 | 3 | 2481 | 14.084s | 97.1% |

ML-only selects **19.0% fewer cases for
replay** than replay-everything while surfacing **82.9%**
of ground-truth vulnerabilities. The override raises screening recall to
**100.0%**, recovering
**6 additional known-vulnerable candidates**.
In this pool, however, the added `pw` substring matches `new_pw` in every
testbed case: ML + override selects all 58 cases and has 23 screening
false-positive candidates. Thus the override restores screening recall here
but removes ML's candidate-reduction benefit on this testbed.
Full-system replay confirms
**97.1%** of known vulnerabilities, with
**2.4% more HTTP requests** than replay-everything.

## Measurement and labels

- Total denominator: 58 cases, of which
  35 are labeled vulnerable.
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
