# Real-App Check After Token Detection

The existing local DVWA and bWAPP captures were rerun through the normal
pipeline after behavioral token detection and the sensitive-parameter audit
override were added. Both local Docker targets were running.

| Target request | Score | Classifier flagged | Audit trigger | Verdict |
|---|---:|---:|---|---|
| DVWA password change | 0.296 | Yes | Classifier | `NO_SERVER_PROTECTION` |
| bWAPP password change | 0.402 | Yes | Classifier | `NO_SERVER_PROTECTION` |
| bWAPP transfer amount | 0.105 | No | Sensitive-parameter override (`amount`) | `NO_SERVER_PROTECTION` |

The DVWA password-change verdict matches the prior `NO_SERVER_PROTECTION`
result. Its earlier **0.036** score was for a page-view request; the captured
state-changing request includes `password_new` and scored 0.296 in this run.
The bWAPP password-change verdict also matches its prior result. The transfer
request is now audited below the 0.24 classifier threshold, demonstrating the
Step 22 override without changing its ML score.

To check the hidden-field false-positive risk, the current DVWA CSRF page was
inspected in the browser and the current bWAPP password form was fetched using
the local adapter. Neither form contains named hidden inputs. The saved
captures also have no hidden-field metadata, so this run does not claim that a
fresh browser capture exercised hidden-field evidence on either real app.

Both adapters reported their state restored after the run: the DVWA admin
password was restored, and the bWAPP password was restored. The transfer
adapter uses a fresh authenticated session for each balance check.

Artifacts: `reports_step21_dvwa/report.json` and
`reports_step21_bwapp/report.json`.
