# Step 24: Corrected Full-System Miss Analysis

In the current stored 58-case run, the full system confirms all 35
ground-truth-positive cases. The bWAPP Change Secret case is no longer a miss:
the current adapter verifies the stored value through the read-only
`secret.php` page and records `NO_SERVER_PROTECTION` for
`bwapp_secret_change` (score 0.734).

The two `INCONCLUSIVE` outcomes are the short- and low-entropy opaque-token
testbed cases. Their independent expected labels are protected, so they are
not missed vulnerabilities under the ablation mapping.

The earlier DVWA page-view sample (`dvwa_password_change_page`, score 0.036) is
no longer in the ablation positives. It was replaced post hoc with the
state-changing DVWA password request (`dvwa_password_change`, score 0.296).
That request is selected at threshold 0.24 and replay-confirmed. This correction
is recorded in [ablation_posthoc_corrections.md](ablation_posthoc_corrections.md).

The separate noisy-session evaluation also state-verifies the captured bWAPP
Change Secret request `bwapp-000631` (score 0.809109) as
`NO_SERVER_PROTECTION`. Its score differs because it is a separate captured
request in a separate evaluation pool.
