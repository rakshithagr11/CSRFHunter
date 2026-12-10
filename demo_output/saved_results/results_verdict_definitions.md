# Auditor Verdict Definitions

These are the verdict strings emitted by `scanner/audit.py`. Verdicts are scoped to the function that emits them; the same label can describe different evidence in separate audit stages.

| Verdict | Exists in `audit.py`? | Rule implemented |
|---|---|---|
| `NO_SERVER_PROTECTION` | Yes | In `audit_target`, the normal control changes state and all four no-token Origin/Referer variants (foreign Origin, foreign Referer, both foreign, and neither header) also change state. In `audit_security_policies`, the successful control is followed by state-verified header trials that all change state, with no request-effective SameSite or enforced token evidence. |
| `CRITICAL_CSRF_VULNERABLE` | **No** | This string is not emitted by `scanner/audit.py`. Other code may check for it, but it is not an implemented auditor verdict. |
| `HEADER_CHECK_ONLY` | Yes | In `audit_target`, there is no recognized token parameter and at least one of the four Origin/Referer variants fails to change state. In `audit_security_policies`, the same state-verified trials show at least one header variant that does not change state. |
| `POLICY_PROTECTED` | Yes | In `audit_security_policies`, the captured cookie policy covers the request method (`SameSite=Strict`, or `SameSite=Lax` for an unsafe method), or state-verified trials reject all missing, empty, and other-user tokens. |
| `TOKEN_PROTECTED` | Yes | The control request changes state, a token parameter was recognized, and the request is rejected when the token is omitted, empty, or fetched from the other account. |
| `INCONCLUSIVE` | Yes | In `audit_target`, the valid control request does not change state, so the header/token trials cannot be interpreted. The cross-account stage also uses this result when required state/cookie evidence is unavailable or an execution/state check errors. |

Other `audit_target` verdicts relevant to labeling are `WEAK_TOKEN` (at least one of the missing, empty, or other-account token tests still changes state) and `NO_SERVER_PROTECTION`/`HEADER_CHECK_ONLY` as defined above. Cross-account outcomes are reported separately as `CROSS_ACCOUNT_EXECUTABLE`, `USER_ISOLATED`, or `INCONCLUSIVE`; replay log test outcomes such as `ACCEPTED` and `REJECTED` are not `audit_target` verdicts.

`audit_security_policies` summarizes `audit_target`'s successful control, header, and token state-oracle trials; it sends no separate probe. An unsuccessful control or incomplete required trial set is `INCONCLUSIVE`. The policy result also reports token presence/enforcement and per-case header evidence. `POLICY_PROTECTED` and the policy-stage variants must not be mixed into a confusion matrix for `audit_target` without first defining a common label mapping.

## Mapping used for the ablation

The existing `testbed/ground_truth.csv` is reused as-is. For the replay-confirmed
vulnerability metric, `NO_SERVER_PROTECTION` and `WEAK_TOKEN` are positive;
`HEADER_CHECK_ONLY` and `TOKEN_PROTECTED` are non-vulnerable. `INCONCLUSIVE`
remains a separate outcome and counts as a missed vulnerability only when the
independent ground truth says the case is vulnerable. `POLICY_PROTECTED` is
excluded because it is not an `audit_target` verdict. The four DVWA/bWAPP
requests in the ablation are separately hand-labeled from the recorded
observations; they are not labels inferred from classifier scores.
