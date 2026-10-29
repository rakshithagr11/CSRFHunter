# Auditor Verdict Definitions

These are the verdict strings emitted by `scanner/audit.py`. Verdicts are scoped to the function that emits them; the same label can describe different evidence in separate audit stages.

| Verdict | Exists in `audit.py`? | Rule implemented |
|---|---|---|
| `NO_SERVER_PROTECTION` | Yes | In `audit_target`, the normal control changes state and all four no-token Origin/Referer variants (foreign Origin, foreign Referer, both foreign, and neither header) also change state. In `audit_security_policies`, the cookie has no `SameSite=Lax` or `SameSite=Strict` attribute and the foreign-Origin/Referer POST is not rejected with HTTP 400 or 403. The policy-stage label is a header/cookie inference, not a state-change verification. |
| `CRITICAL_CSRF_VULNERABLE` | **No** | This string is not emitted by `scanner/audit.py`. Other code may check for it, but it is not an implemented auditor verdict. |
| `HEADER_CHECK_ONLY` | Yes | In `audit_target`, there is no recognized token parameter and at least one of the four Origin/Referer variants fails to change state. The label means header checks block at least some tested requests; the returned result lists which variants were accepted. In `audit_security_policies`, no recognized SameSite protection was found and its foreign-header request was rejected with HTTP 400 or 403. |
| `POLICY_PROTECTED` | Yes | In `audit_security_policies`, the captured session cookie has `SameSite=Lax` or `SameSite=Strict`. The code assigns this label based on the cookie attribute, whether or not its separate header probe was rejected. |
| `TOKEN_PROTECTED` | Yes | The control request changes state, a token parameter was recognized, and the request is rejected when the token is omitted, empty, or fetched from the other account. |
| `INCONCLUSIVE` | Yes | In `audit_target`, the valid control request does not change state, so the header/token trials cannot be interpreted. The cross-account stage also uses this result when required state/cookie evidence is unavailable or an execution/state check errors. |

Other `audit_target` verdicts relevant to labeling are `WEAK_TOKEN` (at least one of the missing, empty, or other-account token tests still changes state) and `NO_SERVER_PROTECTION`/`HEADER_CHECK_ONLY` as defined above. Cross-account outcomes are reported separately as `CROSS_ACCOUNT_EXECUTABLE`, `USER_ISOLATED`, or `INCONCLUSIVE`; replay log test outcomes such as `ACCEPTED` and `REJECTED` are not `audit_target` verdicts.

`POLICY_PROTECTED` and the policy-stage variants must not be mixed into a confusion matrix for `audit_target` without first defining a common label mapping: they are emitted by a separate cookie/header inspection stage and do not require the control-and-state-change test used by `audit_target`.

## Mapping used for the ablation

The existing `testbed/ground_truth.csv` is reused as-is. For the replay-confirmed
vulnerability metric, `NO_SERVER_PROTECTION` and `WEAK_TOKEN` are positive;
`HEADER_CHECK_ONLY` and `TOKEN_PROTECTED` are non-vulnerable. `INCONCLUSIVE`
remains a separate outcome and counts as a missed vulnerability only when the
independent ground truth says the case is vulnerable. `POLICY_PROTECTED` is
excluded because it is not an `audit_target` verdict. The four DVWA/bWAPP
requests in the ablation are separately hand-labeled from the recorded
observations; they are not labels inferred from classifier scores.
