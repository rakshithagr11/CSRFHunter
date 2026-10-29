# Step 24: Corrected Full-System Miss Analysis

After the post-hoc sample correction and override update, the full system
confirms 34 of 35 ground-truth-positive cases. Its one missed vulnerable case
is:

| Case ID | Method | Body / encoding | Parameter names | Score | Outcome |
|---|---|---|---|---:|---|
| `bwapp_secret_change` | POST | Form data in the hand-labeled sample | `secret`, `login`, `action` | 0.734 | Selected by ML; no adapter/state oracle, so the replay result is `INCONCLUSIVE` |

This is not a classifier-screening miss: the 0.734 score exceeds the 0.24
threshold. The missing bWAPP secret-change oracle prevents replay confirmation.
The aggregate full-system result counts it as both one inconclusive replay and
one missed ground-truth vulnerability.

The other two `INCONCLUSIVE` outcomes are the short- and low-entropy opaque
token testbed cases. Their independent expected labels are protected, so they
are not missed vulnerabilities under the ablation mapping.

The earlier DVWA page-view sample (`dvwa_password_change_page`, score 0.036) is
no longer in the ablation positives. It was replaced post hoc with the
state-changing DVWA password request (`dvwa_password_change`, score 0.296).
That request is selected at threshold 0.24 and replay-confirmed. This correction
is recorded in [ablation_posthoc_corrections.md](ablation_posthoc_corrections.md).
