# Noisy-Session Ablation Status

## Status: workflow implemented; experiment awaiting captures and hand labels

The workspace does not contain the requested full DVWA and bWAPP browsing
sessions, so a four-row noisy-pool ablation cannot yet be reported without
inventing requests or labels.

The available captures are small and incomplete for this experiment:

- `data/captured_alice2.json` contains 14 DVWA request records across eight
  paths; it is not a few-hundred-request whole-session capture.
- `data/bwapp_capture2.json` contains 12 bWAPP request records (11 unique
  method/URL pairs); it is not a few-hundred-request whole-session capture.
- Existing notes hand-label a few known CSRF actions and some read-only pages,
  but do not label every request in a full-session pool.

Step 26 requires fresh captures made during normal authenticated browsing and
a request-level, hand-reviewed ground-truth label for each captured request.
Until those inputs exist, the testbed ablation and the four-case real-app
sample remain separate results; neither is presented as a realistic noisy
session.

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
The four-row report is written to `results/noisy_session_ablation.json` and
`results/noisy_session_ablation.md`.

Until fresh captures and completed human labels exist, the four-row noisy
session experiment remains unrun. Do not substitute scanner output for missing
ground truth.
