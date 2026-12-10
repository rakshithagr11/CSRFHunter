# CSRFHunter

A prototype that looks for CSRF-vulnerable requests in a captured browsing session in two stages:

1. **Classifier.** A model trained on the public Mitch dataset (Calzavara et al., IEEE EuroS&P 2019) scores each request for whether it looks security-sensitive.
2. **Auditor.** Flagged requests are replayed against the app to see whether the server accepts them without a valid token, and with a foreign `Origin` or `Referer`. The cookie flags are read from the raw `Set-Cookie` headers.

**Status: research prototype.** It has been run on two deliberately vulnerable training apps (DVWA, bWAPP), with action-specific oracles for password change and security-level change in DVWA and password change, secret change, and transfer in bWAPP, plus a small test app I wrote. These narrow local fixtures are not evidence that it works on real websites. See "Known limitations".

Every test below targets `localhost` containers.

See [docs/architecture.md](docs/architecture.md) for the architecture diagram and a map from each box to the code.

## Setup

- Python 3.12 (3.15 was avoided because some libraries may not have releases for it yet), Docker Desktop.
- Create the environment and install the libraries:

```
python -m venv .venv
source .venv/Scripts/activate          # Windows with a bash-style terminal; in PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
playwright install chromium
mkdir -p data train scanner testbed reports
```

- Download the Mitch repository (the paper links to it) and copy `dataset/dataset.json` into `data/`.
- Feature extraction has one implementation in `scanner/features.py`. `train/features.py` re-exports it so existing training commands can keep importing `features`; do not duplicate or edit feature logic there.

Direct dependencies are pinned in `requirements.txt`. `requirements-lock.txt`
records a full environment snapshot, including transitive dependencies, for
reproducing the environment in which it was generated.

## Layout

| File | Purpose |
| --- | --- |
| `scanner/features.py` | Python port of Mitch's 52 request features (follows the CSV's convention of ignoring the hostname when matching path keywords) |
| `train/compare_splits.py` | Compares random, duplicate-grouped and leave-websites-out evaluation on the same data over several seeds; writes `reports/split_comparison.csv` |
| `train/train_raw.py` | Trains from the raw requests with leave-websites-out cross-validation; writes `train/model_raw.joblib` and `train/model_raw_meta.json` |
| `train/final_model.py` | Legacy experiment (XGBoost, no SMOTE, threshold 0.15); output archived in `train/legacy/`, not used by the scanner |
| `scanner/audit.py` | The auditor: replays a request and returns a verdict |
| `scanner/pipeline.py` | Capture -> classifier -> auditor -> `report.json` / `report.html` |
| `scanner/dvwa_app.py`, `scanner/bwapp_app.py` | Per-app adapters: login and "did something change?" check |
| `scanner/capture2.py` / `scanner/capture_manual.py` | Record a browsing session (scripted for DVWA / by hand for any app) |
| `scanner/record_session.py` | Capture local DVWA/bWAPP requests with stable IDs and sensitive-value masking |
| `eval/create_session_labels.py`, `eval/noisy_session_ablation.py` | Create blank hand labels and evaluate a full noisy-session capture |
| `testbed/testbed_app.py`, `testbed/mock_bwapp.py` | A test app with known defenses, and a mock of bWAPP's observed behaviour for tests |

## Reproduce

Run everything from the project root. The vulnerable target apps are intended for local testing only.

Start both Docker-based target apps together:

```
docker compose up -d
```

The first run downloads the images if needed. The apps are available at `http://localhost:8080` (DVWA) and `http://localhost:8081` (bWAPP). Docker Compose binds both ports to `127.0.0.1`, so they are only published on the host's IPv4 loopback interface. Stop the apps with `docker compose down`.

**1. Train**

```
python train/train_raw.py
```

Prints a comparison of six models (Random Forest, Extra Trees (ET), and XGBoost, each with and without SMOTE) and saves the best by PR-AUC.

**1b. Evaluation under different splits (same data, several seeds)**

```
python train/compare_splits.py --seeds 5
```

**2. Tests that need no app**

```
python scanner/test_pipeline.py          # ends with PIPELINE TEST PASSED
python scanner/test_replay_audit.py      # replay logging, reset, and state-verification checks
python scanner/test_token_detection.py   # hidden fields and Alice/Bob token evidence
python scanner/run_testbed_audit.py      # ends with ALL MATCH GROUND TRUTH
python scanner/evaluate_testbed.py       # 54 configurations; reads fixed labels, writes JSON only
python testbed/generate_ground_truth.py  # hand-run only; regenerates labels from declared modes
python scanner/test_bwapp_adapter.py     # ends with ADAPTER TEST PASSED
python eval/test_noisy_session_workflow.py
```

`scanner/evaluate_testbed.py` requires exactly one valid ground-truth row for
each current config ID and never modifies the CSV. It exits 0 when all verdicts
match, 1 when any verdict is wrong (takes priority over inconclusive results),
and 2 when there are inconclusive results but no wrong verdicts. Invalid or
incomplete ground truth exits 3 before any scanner audit runs.

Token detection retains parameter-name hints and also accepts hidden form fields or
high-entropy values of at least eight characters that differ between matching Alice
and Bob requests. Capture each account separately with `capture_manual.py`; use the
Alice capture as `--capture` and Bob's capture as `--bob-capture`. Captures record
hidden field names where browser access is available. The comparison pairs requests
by method, URL, and parameter names; it does not save either account's token values
in the evaluation report.

The pipeline also audits supported oracle-backed requests below the ML
threshold when non-empty parameter names contain `password`, `email`, `amount`,
`delete`, `pw`, `pwd`, `pass`, `passwd`, or `secret`. This generic substring
override does not raise classifier scores and cannot dispatch unsupported
requests to an app adapter. The additional name hints are a post-hoc change
documented in [results/ablation_posthoc_corrections.md](results/ablation_posthoc_corrections.md).

**3. DVWA**

```
docker compose up -d dvwa
```

Open `localhost:8080/setup.php`, click Create / Reset Database, log in with `admin` / `password`, then:

```
python scanner/capture2.py
python scanner/pipeline.py --capture data/captured_alice2.json --level low
python scanner/run_dvwa_audit.py
python scanner/cross_site_test.py
```

Fixed: the DVWA dual-account stage uses `admin` for Alice and `gordonb` for Bob,
with an assertion that their usernames differ. The report checks both Alice's
state and whether the replay changed Bob's password. The state files are
ignored by Git. bWAPP dual-account auditing is not set up; its password oracle
does not yet verify the replay-session user's state.
Historical replay verdicts are labeled as cross-session results; they do not
prove that a request changed another account unless the account identities
were independently verified.

**4. bWAPP**

```
docker compose up -d bwapp
```

Open `localhost:8081/install.php` and click the link that creates the database, log in with `bee` / `bug`, then record a session by hand (log in, submit the Change Password, Change Secret and Transfer Amount pages once, open a few read-only pages):

```
python scanner/capture_manual.py --url http://localhost:8081/login.php --out data/bwapp_capture2.json
python scanner/list_requests.py --capture data/bwapp_capture2.json
python scanner/pipeline.py --app bwapp --capture data/bwapp_capture2.json --out reports_bwapp
python scanner/pipeline.py --app bwapp --capture data/bwapp_capture2.json --out reports_bwapp_eval --audit-unflagged
python scanner/run_bwapp_audit.py --capture data/bwapp_capture2.json
python scanner/run_bwapp_transfer_audit.py --capture data/bwapp_capture2.json
python scanner/cross_site_bwapp.py --capture data/bwapp_capture2.json
```

`--audit-unflagged` is an evaluation mode: it also audits requests the classifier did not flag when an oracle exists, and marks them in the report. The default mode audits only flagged requests.

**Full noisy-session experiment**

Start both local targets with `docker compose up -d`, then record each app in
its own Chromium window. Log in and browse normally, including menus, searches,
read-only pages, static assets, and the known CSRF actions. Close the Chromium
window, return to the terminal, and press Enter to save:

```
python scanner/record_session.py --app dvwa --out data/sessions/dvwa_session_full.json
python scanner/record_session.py --app bwapp --out data/sessions/bwapp_session_full.json
python eval/create_session_labels.py
```

In `data/sessions/session_labels.csv`, manually fill `is_state_changing` and
`csrf_vulnerable` with `yes` or `no` and provide independent evidence for every
request. Do not use classifier or scanner output to assign labels. `csrf_vulnerable=yes`
requires `is_state_changing=yes`. Then run:

```
python eval/noisy_session_ablation.py
```

The recorder captures only the selected local app origin, includes all
resource types, omits Cookie/Authorization headers, and masks password-, token-,
and session-like values while preserving their lengths. Captures may still
contain session-specific data; keep them local and do not commit them. The
ablation validates that every capture request has a hand label and only sends
replay traffic to `localhost:8080` or `localhost:8081`. Replay-everything
replays only requests manually labeled state-changing; non-actions such as
assets and page views are counted but not replayed.

The older `scanner/capture_manual.py` format retains session cookies; keep
those captures private as well.

## Demo output

```
python demo/run_demo.py              # steps that need no Docker apps
python demo/run_demo.py --with-apps  # also the DVWA steps (docker compose up -d first)
```

Each step's console output is saved under `demo_output/` (one file per step plus a combined `demo_output.txt`, and copies of the key result files in `demo_output/saved_results/`). Error output is discarded, and a step that fails saves nothing.

## Verdicts and evaluation label mapping

The auditor's main replay verdicts are:

| Verdict | Meaning / evaluation mapping |
| --- | --- |
| `NO_SERVER_PROTECTION` | Normal control changes state and tested no-token Origin/Referer requests are accepted. Counted as vulnerable. |
| `WEAK_TOKEN` | A recognized token exists, but at least one invalid/missing/other-user token replay changes state. Counted as vulnerable. |
| `HEADER_CHECK_ONLY` | No token is recognized and at least one tested header case is blocked. Counted as non-vulnerable for the strict replay metric; accepted header cases are still listed. |
| `TOKEN_PROTECTED` | Control succeeds and missing, empty, and other-account tokens are rejected. Counted as non-vulnerable. |
| `INCONCLUSIVE` | A valid control or required state check cannot establish a state change. Kept separate, not silently counted as a correct/incorrect verdict. |

`POLICY_PROTECTED` is a separate cookie-policy-stage result and is not mixed
into the replay confusion matrix. `NOT_AUDITED` means no supported oracle was
available. `CRITICAL_CSRF_VULNERABLE` is not emitted by `scanner/audit.py`.
See [results/verdict_definitions.md](results/verdict_definitions.md) for the
implemented rules and [results/ablation.md](results/ablation.md) for the
ground-truth mapping used in the ablation.

## Evaluation results

### Dataset counts

The original feature workbook has 6,312 data rows; 5,828 are GET/POST rows
labeled `y` or `n` (901 positive). The raw JSON used here contains 6,204
requests from 51 sites: 5,914 labeled `y`/`n` across all methods, of which
5,726 are GET/POST (886 positive). Thus 5,828 is the original-workbook count,
5,726 is the filtered training-JSON GET/POST count, and 5,914 is the
training-JSON all-method count; these numbers describe different files and
filters. The raw JSON also has 241 `u` and 49 `m` labels, which are excluded
from the labeled classifier rows.

### Classifier

`train/compare_splits.py` evaluates GET/POST only, without SMOTE, on 5,726
labeled requests from 51 sites. PR-AUC is mean +/- standard deviation over
five seeds:

| Split | XGBoost | Random Forest | Extra Trees (ET) |
| --- | --- | --- | --- |
| Random split | 0.803 +/- 0.001 | 0.787 +/- 0.006 | 0.737 +/- 0.010 |
| Identical rows grouped | 0.773 +/- 0.007 | 0.717 +/- 0.016 | 0.662 +/- 0.023 |
| Leave websites out | 0.681 +/- 0.014 | 0.621 +/- 0.009 | 0.561 +/- 0.013 |

The reported **0.681 +/- 0.014** is the GET/POST, no-SMOTE,
leave-websites-out XGBoost result. The production model uses XGBoost + SMOTE on
all labeled HTTP methods. Its grouped five-seed PR-AUC is **0.706 +/- 0.014**.
At threshold 0.24, production precision is **0.480 +/- 0.029** and recall is
**0.820 +/- 0.013**; at 0.50, precision is **0.612 +/- 0.022** and recall is
**0.676 +/- 0.010**. The 0.24 cutoff maximized F2 on the same pooled grouped
out-of-fold predictions used for these threshold metrics, so these are not
held-out threshold results. Details are in
[results/ml_eval_notes.md](results/ml_eval_notes.md).

### Replay, testbed, and real applications

**Evaluation rerun: 2026-11-06.** The ablation and threshold-sweep numbers
below were rerun after the new application adapters.

The evaluation pool contains 58 cases: 54 project-built testbed configurations
and four manually labeled real-app requests (one DVWA and three bWAPP); 35 are
labeled vulnerable. The testbed evaluation matched the expected verdict for
52 configurations; two short/low-entropy opaque-token cases remain
`INCONCLUSIVE`, with no other decided-case mismatches. This is a self-built
test suite, not an independent benchmark. The evaluator exits 1 for a definite
wrong verdict, 2 for inconclusive results without wrong verdicts, and 0 only
when every expected verdict is decided and correct.

The rerun ablation results are:

| Variant | Cases selected | Vulnerabilities surfaced / confirmed | False positives | Vulnerabilities missed | Inconclusive | HTTP requests | Runtime | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ML only (0.24) | 47 | 29 surfaced | 18 | 6 | 0 | 0 | 0.058s | 82.9% |
| ML + override | 58 | 35 surfaced | 23 | 0 | 0 | 0 | 0.004s | 100.0% |
| Replay everything | 58 | 35 confirmed | 0 | 0 | 2 | 2,487 | 4.855s | 100.0% |
| Full system (ML + override + replay + policy audit) | 58 | 35 confirmed | 0 | 0 | 2 | 2,488 | 4.452s | 100.0% |

ML-only selects 19.0% fewer cases for replay than replay-everything and
surfaces 82.9% of known vulnerabilities. The override raises screening recall
to 100.0%; full-system replay confirms all 35 known vulnerabilities. The
ablation's “surfaced” counts are screening results for the first two rows and
replay-confirmed results for the latter two; see
[results/ablation.md](results/ablation.md) for the label mapping and
measurement details.

The threshold sweep is post-hoc on this small evaluation pool, not a held-out
operating-point estimate:

| Threshold | Cases selected | Vulnerabilities surfaced | False-positive candidates | Vulnerabilities missed | Recall | Cases skipped |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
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

No swept threshold reaches 95% recall while skipping cases. At the existing
0.24 threshold, 47 cases are selected, 29/35 vulnerabilities are surfaced
(82.9% recall), and 11 cases are skipped. See
[results/threshold_sweep.md](results/threshold_sweep.md) and
[results/ablation.json](results/ablation.json) for the full results.

### Known limitations

- The real-app sample consists of four requests from only DVWA and bWAPP; it
  does not support broad claims about production websites.
- The supported oracles are explicit local-app actions, not general endpoint
  coverage. DVWA login and unrelated endpoints remain unaudited unless an
  action-specific state oracle is implemented.
- Authentication in these adapters uses session cookies and at most two
  account identities (Alice and Bob); the bWAPP adapter supports only its
  single demo account and cannot run a two-account token comparison. Other
  authentication and multi-user behaviors are untested.
- Two testbed cases are inconclusive; this is distinct from a confirmed
  vulnerability or protection.
- The testbed was built for this project and may not represent the diversity
  of real applications. Only endpoint types with state oracles can be
  replay-confirmed; unsupported requests remain unresolved or unaudited.
- The sensitive-parameter override covers a small set of names and supported
  adapters. It is not a general semantic understanding of request intent.
- Browser behavior was checked with Chromium only; Firefox and Safari were
  not tested. Both real applications were evaluated at their weakest security
  levels.
