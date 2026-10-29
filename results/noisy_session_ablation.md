# Noisy-Session Ablation

This report uses two local browser-session captures and the independent,
request-by-request labels in `/mnt/c/Users/raksh/OneDrive/Desktop/CSRFHunter/data/sessions/session_labels.csv`. The label CSV is never
generated from scanner output. All captures and replay targets are restricted
to the configured local DVWA and bWAPP origins.

| Variant | Requests flagged for audit | True vulnerabilities found / surfaced | False positives | Missed vulnerabilities | HTTP requests sent | Runtime | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| ML only (0.24) | 29 | 4 | 25 | 1 | 0 | 0.003s | 80.0% |
| ML + override | 30 | 5 | 25 | 0 | 0 | 0.001s | 100.0% |
| Replay everything | 946 | 4 | 0 | 1 | 235 | 4.048s | 80.0% |
| Full system (ML + override + replay + policy audit) | 30 | 4 | 0 | 1 | 252 | 4.125s | 80.0% |

## Interpretation and constraints

- The first two rows are screening-only candidate counts against the
  hand-written `csrf_vulnerable` labels.
- Replay rows run the auditor only for requests hand-labeled
  `is_state_changing=yes`; non-action traffic is counted as selected but is not
  replayed. This avoids replaying static assets and page views.
- A selected state-changing request without a supported local app adapter is
  `INCONCLUSIVE`; inconclusive positive cases count as missed.
- The full-system policy probe sends an empty request with foreign Origin and
  Referer headers after an action replay. It does not repeat the captured action
  parameters. Policy outcomes are reported per request in the JSON but do not
  change the primary replay verdict.
- Browser captures omit Cookie and Authorization headers and mask
  password-like values. CSRF token values may remain; do not share raw captures.
- Ground-truth labels must be completed from independent manual evidence before
  running this command. A scanner prediction is not evidence for either label.

The JSON contains case-level scores, selections, replay outcomes, and policy
probe outcomes without request bodies or session tokens.
