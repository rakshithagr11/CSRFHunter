# CSRFHunter Evaluation Report

## 1. Problem and pipeline diagram

CSRFHunter ranks captured browser requests for audit and, where a supported
application adapter exists, replays selected state-changing requests to test
whether cross-site requests can change server state. The classifier is a
triage step; an HTTP success code alone is not evidence of an exploitable
request.

```mermaid
flowchart LR
    A["Browser session capture"] --> B["Normalize and deduplicate requests"]
    B --> C["Extract 52 request features"]
    C --> D["XGBoost classifier<br/>SMOTE applied inside training folds"]
    D --> E["Sensitive-parameter override<br/>supported hints only"]
    E --> F["App-specific adapter"]
    F --> G["Controlled replay<br/>token and Origin/Referer variants"]
    G --> H["Verify state change; reset between trials"]
    H --> I["Exploitable, weak, protected, or inconclusive"]
    J["Production training data: 5,914 labeled y/n requests (all methods)<br/>Separate comparison: 5,726 GET/POST"] -.-> D
```

The training counts above distinguish the filtered GET/POST subset from the
all-method labeled set; 5,828 is an original-workbook count, not the training
JSON count. The production model is **SMOTE + XGBoost**; Extra Trees is not
part of the shipped model.

## 2. ML evaluation

The production evaluation is leave-websites-out: five-fold `GroupKFold`
grouped by website, with seeds 0–4, on all labeled HTTP methods. SMOTE is
fitted only on each training fold. The filtered GET/POST comparison is a
separate, no-SMOTE experiment.

| Evaluation | Data / split | Model setup | PR-AUC or data result |
|---|---|---|---:|
| Leave-websites-out production setup | 5,914 labeled requests, all HTTP methods, 51 sites; grouped by website | SMOTE + XGBoost; SMOTE inside folds | **0.706 ± 0.014** |
| Leave-websites-out comparison | 5,726 GET/POST rows; grouped by website | XGBoost, no SMOTE | 0.681 ± 0.014 |
| Random-split comparison | 5,726 GET/POST rows | XGBoost, no SMOTE | 0.803 ± 0.001 |
| Duplicate-feature analysis | Filtered GET/POST rows | Identical feature rows | 46% duplicate rows |

The random split and duplicate rate show why random-row evaluation can
overstate generalization to unseen websites. The production threshold metrics
were selected and measured on the same pooled grouped out-of-fold predictions,
so they are not an independent held-out threshold evaluation. Dataset and
training details are in [ml_eval_notes.md](./ml_eval_notes.md).

## 3. Replay hardening

| Safeguard | Behavior and evidence |
|---|---|
| State verification | A replay is successful only when an application oracle verifies a state change; HTTP 200 alone does not count. |
| Per-trial reset | Normal trials reset before and after each request. Cross-account replay also resets around its request. |
| Replay evidence | Sanitized JSONL records include the request, HTTP status, response length, state-change result, and verdict. Password-, token-, cookie-, and credential-like values are redacted. |
| Inconclusive handling | If a valid control or required state check cannot establish a change, the result remains `INCONCLUSIVE`, not a pass or failure. |
| Verification tests | `scanner/test_replay_audit.py` exercises logging, resets, and state-verification behavior. The testbed audit independently checks configured replay verdicts. |

See [replay_audit_notes.md](./replay_audit_notes.md) for the recorded
implementation checks. The current bWAPP Change Secret adapter checks the
value using the read-only `secret.php` page. The ablation table below uses the
current stored run in `results/ablation.json`; earlier figures in
`results/ablation_posthoc_corrections.md` are historical.
Replay verdicts are `NO_SERVER_PROTECTION`, `WEAK_TOKEN`,
`HEADER_CHECK_ONLY`, `TOKEN_PROTECTED`, or `INCONCLUSIVE`.
`POLICY_PROTECTED` is a separate cookie-policy-stage verdict and is not mixed
into the replay confusion matrix.

## 4. Testbed evaluation

The final evaluator uses 54 fixed configurations and retains inconclusive as a
separate predicted outcome. Ground-truth labels were reviewed and refined
after error analysis, then validated against the configuration IDs before the
final audit.

| Expected verdict ↓ / Scanner verdict → | NO_SERVER_PROTECTION | HEADER_CHECK_ONLY | WEAK_TOKEN | TOKEN_PROTECTED | INCONCLUSIVE |
|---|---:|---:|---:|---:|---:|
| NO_SERVER_PROTECTION | 6 | 0 | 0 | 0 | 0 |
| HEADER_CHECK_ONLY | 0 | 3 | 0 | 0 | 0 |
| WEAK_TOKEN | 0 | 0 | 25 | 0 | 0 |
| TOKEN_PROTECTED | 0 | 0 | 0 | 18 | 2 |
| INCONCLUSIVE | 0 | 0 | 0 | 0 | 0 |

Of 54 configurations, **52 were correct, 2 were inconclusive, and 0 were
wrong**. All 52 decided cases matched their expected verdict (100% decided-case
accuracy; 96.3% when inconclusive outcomes remain in the denominator). The
two inconclusive cases use short or low-entropy opaque tokens. This is a
project-built test suite, not an independent benchmark.

## 5. Ablation results

The testbed component ablation contains 54 testbed configurations plus four
real-app requests. Its ground-truth labels were refined after error analysis.
The noisy-session experiment is a separate evaluation over 946 requests from
the two local lab apps, DVWA and bWAPP, including five vulnerable positives.
The assistant populated the 946 request labels from the capture and recorded
actions; the user checked them against the actions performed. These labels
were not independently authored. Screening-only stages count selected audit
candidates; replay stages count only state-oracle-confirmed findings.

| Evaluation / variant | Selected / total | Found or surfaced | False positives | Missed | Inconclusive | HTTP requests | Runtime |
|---|---:|---:|---:|---:|---:|---:|---:|
| Testbed + real apps: ML only (0.24) | 47 / 58 | 29 | 18 | 6 | 0 | 0 | 0.113 s |
| Testbed + real apps: ML + override | 58 / 58 | 35 | 23 | 0 | 0 | 0 | 0.002 s |
| Testbed + real apps: replay everything | 58 / 58 | 35 | 0 | 0 | 2 | 2,487 | 4.855 s |
| Testbed + real apps: full system | 58 / 58 | 35 | 0 | 0 | 2 | 2,488 | 4.452 s |
| Noisy session: ML only (0.24) | 29 / 946 | 4 | 25 | 1 | 0 | 0 | 0.003 s |
| Noisy session: ML + override | 30 / 946 | 5 | 25 | 0 | 0 | 0 | 0.001 s |
| Noisy session: replay everything | 946 / 946 | 4 | 0 | 1 | 5 | 235 | 4.048 s |
| Noisy session: full system | 30 / 946 | 4 | 0 | 1 | 5 | 252 | 4.125 s |

On the testbed pool, ML-only selected 19% fewer candidates than replaying
everything but surfaced only 29 of 35 positives. The override recovered the
remaining six, but its `pw` substring matches `new_pw` in every testbed case,
so it selected all 58 cases and removed the triage savings.

On the 946-request noisy-session result, ML + override selected 30 audit
candidates (a 96.8% reduction from 946) and surfaced all five labeled
positives at screening time. The override was developed and evaluated using
these same two lab apps; it has not been validated on held-out applications.
After rerunning with the bWAPP secret-state oracle, full-system replay
confirmed all five positives. The Change Secret request (`bwapp-000631`,
`POST /csrf_3.php`, score 0.809109) returned `NO_SERVER_PROTECTION`; the
adapter verified the changed value through the read-only `secret.php` page.
The four remaining inconclusives are non-vulnerable login or
password-restoration requests without supported replay oracles. The candidate
reduction is not an HTTP-request reduction: full system and replay-everything
each sent 319 HTTP requests in this run.
Both ablation datasets are controlled lab/testbed evidence, not evidence of
performance on production sites.

The testbed ablation details are in [ablation.md](./ablation.md), and the
noisy-session metrics and case-level results are in
[noisy_session_ablation.md](./noisy_session_ablation.md).

## 6. Limitations

| Limitation | Scope / consequence |
|---|---|
| Small positive sample and two lab apps | The noisy-session capture has five vulnerable positives across DVWA and bWAPP; these two local lab apps do not establish performance on production sites. |
| Account and authentication coverage | App adapters rely on session-cookie authentication and support at most two account identities (Alice/Bob); the bWAPP demo uses one account and cannot exercise a two-account token comparison. |
| Override scope | The override is a parameter-name substring heuristic developed and evaluated on the same two lab apps, not semantic intent analysis or a held-out-app result; `pw` can create substantial over-selection. |
| Inconclusive outcomes | In the 58-case component ablation, two opaque-token testbed configurations were inconclusive; all four real-app cases, including bWAPP Change Secret, were state-verified. In the rerun 946-request noisy replay, four selected state-changing records were inconclusive; all were non-vulnerable login or restoration requests. |
| Self-built testbed | Its 54 configurations test declared behaviors and error-analysis refinements, not the diversity of independently maintained web applications. |
| Lab-specific state oracle | The Change Secret replay was confirmed using bWAPP's read-only `secret.php` page. This oracle supports the local bWAPP result only and does not generalize to other applications. |

## 7. Responsible use

Use CSRFHunter only against systems you own or have explicit permission to
test. The reported experiments target the local DVWA and bWAPP containers;
they are not authorization to scan third-party systems.
