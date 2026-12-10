# Noisy-Session Ablation

This report uses two local browser-session captures and request-by-request
labels in `data/sessions/session_labels.csv`. The assistant populated the labels from the
capture and recorded actions; the user checked them against the actions
performed. They were not independently authored or generated from scanner
output. All captures and replay targets are restricted to the configured local
DVWA and bWAPP origins.

| Variant | Requests flagged for audit | True vulnerabilities found / surfaced | False positives | Missed vulnerabilities | HTTP requests sent | Runtime | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| ML only (0.24) | 29 | 4 | 25 | 1 | 0 | 0.003s | 80.0% |
| ML + override | 30 | 5 | 25 | 0 | 0 | 0.002s | 100.0% |
| Replay everything | 946 | 5 | 0 | 0 | 319 | 3.693s | 100.0% |
| Full system (ML + override + replay + policy audit) | 30 | 5 | 0 | 0 | 319 | 3.322s | 100.0% |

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
