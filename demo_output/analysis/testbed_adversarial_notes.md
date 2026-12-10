# Adversarial Testbed Results

At the time of the original adversarial run, the evaluator generated expected
labels from the declared server modes before running scanner audits. This
coupled label generation to evaluation. Step 28 corrected that: the checked-in
`testbed/ground_truth.csv` is now read and validated, the evaluator never writes
it, and `testbed/generate_ground_truth.py` is a separate hand-run generator.
The testbed has 54 configurations: the 46 existing cases, plus four
opaque-name token cases and eight adversarial cases.

| Run | Correct | Inconclusive | Wrong | Accuracy, all | Accuracy, decided |
|---|---:|---:|---:|---:|---:|
| Before | 52 | 2 | 0 | 52/54 (96.3%) | 52/52 (100%) |
| After | 52 | 2 | 0 | 52/54 (96.3%) | 52/52 (100%) |

The previous 46 configuration IDs retained their verdicts. The before and
after JSON records are `testbed_adversarial_before.json` and
`testbed_adversarial_after.json`.
The evaluator exits 0 when all results are correct, 1 when any verdict is
definitely wrong (takes priority), and 2 when results are inconclusive but none
are definitely wrong. Invalid or incomplete ground truth exits 3 before audits.
Evaluation JSON is written before a result-status exit.

| Adversarial case | Expected | Result |
|---|---|---|
| Hidden constant `action=update`, no protection | `NO_SERVER_PROTECTION` | Passed |
| Shared static token across users | `WEAK_TOKEN` | Passed |
| Origin validation that allows an absent Origin | `NO_SERVER_PROTECTION` | Passed |
| Referer substring check bypassed by `http://evil.test/?target.test` | `NO_SERVER_PROTECTION` | Passed |
| Per-request rotating token | `TOKEN_PROTECTED` | Passed |
| Token supplied through `X-CSRF-Token` | `TOKEN_PROTECTED` | Passed |
| Opaque short token, `alice1` / `bob222` | `TOKEN_PROTECTED` | `INCONCLUSIVE` |
| Opaque low-entropy token, `1111` / `2222` | `TOKEN_PROTECTED` | `INCONCLUSIVE` |

The two inconclusive cases are known detection limitations, not decisive
misclassifications: their visible values differ between accounts but fail the
minimum length / entropy gate, and neither field is hidden nor has a recognized
token name. Lowering that gate would broaden false-positive risk, so these
cases remain unresolved rather than being guessed as token-protected.

The tested header verdict logic now treats acceptance with no Origin/Referer or
with a foreign Referer as `NO_SERVER_PROTECTION`, rather than calling that
partial header validation. A detected low-entropy hidden field that is ignored
by the server likewise does not earn a token verdict.
