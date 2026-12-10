# Noisy-Session Ablation Status

## Status: completed for the current captures and hand labels

The current full-session captures and reviewed labels contain 946 requests
across the local DVWA and bWAPP targets, including five hand-labeled
vulnerable actions. The noisy-session evaluation has been rerun with the
bWAPP Change Secret state oracle enabled. It confirms all five positives;
`bwapp-000631` (`POST /csrf_3.php`) now has the `NO_SERVER_PROTECTION` replay
verdict instead of `INCONCLUSIVE`.

The regenerated results are in
[`noisy_session_ablation.json`](./noisy_session_ablation.json) and
[`noisy_session_ablation.md`](./noisy_session_ablation.md). These are
controlled local-lab results, not a held-out evaluation or evidence about
production applications.

## Capture and label workflow

Run these commands from the repository root with both local apps running:

```text
python scanner/record_session.py --app dvwa --out data/sessions/dvwa_session_full.json
python scanner/record_session.py --app bwapp --out data/sessions/bwapp_session_full.json
python eval/create_session_labels.py
```

The recorder opens Chromium for each app; manually log in and browse the whole
session. Close the browser and press Enter in the terminal to save it. It
records all resource types on the fixed local origin, omits cookie
and authorization headers, and masks password-, token-, and session-like
values. It still may contain session-specific CSRF data, so keep captures
local.

Fill `data/sessions/session_labels.csv` by hand. For each request, label
`is_state_changing` and `csrf_vulnerable` as `yes` or `no`, and write
independent evidence. A vulnerable label requires a state-changing request.
Never derive these labels from classifier scores or scanner verdicts.

Then run:

```text
python eval/noisy_session_ablation.py
```

The evaluator requires complete one-to-one labels for every captured request.
It restricts active requests to the two local apps and replays only requests
hand-labeled as state-changing; non-action traffic is counted but not replayed.
It writes the four-row report to `results/noisy_session_ablation.json` and
`results/noisy_session_ablation.md`. When refreshing captures, retain
request-by-request evidence and never substitute scanner output for missing
ground truth.
