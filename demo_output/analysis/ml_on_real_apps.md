# ML Scores on the Local Real-App Targets

The scanner used the production model and its configured threshold of **0.24**. Scores below are from the captured requests before any audit actions. The bWAPP request set is the existing recorded capture in `data/bwapp_capture2.json`, logged in as bWAPP's demo account `bee` (the adapter maps this account to its `alice` audit role); the DVWA score is from the CSRF-only capture used in Step 11. The standard pipeline was run on the bWAPP capture without `--audit-unflagged`.

| App / page and request | Known vulnerable? | Classifier score | Flagged at 0.24? |
|---|---:|---:|---:|
| DVWA — password-change page view (`GET /vulnerabilities/csrf/`, no action parameters) | No (page view only) | 0.036 | No |
| DVWA — password change (`GET /vulnerabilities/csrf/`, change parameters) | Yes | 0.296 | Yes |
| bWAPP — change password (`GET /csrf_1.php`, change parameters) | Yes | 0.402 | Yes |
| bWAPP — change secret (`POST /csrf_3.php`, change action) | Yes | 0.734 | Yes |
| bWAPP — transfer amount (`GET /csrf_2.php`, transfer action) | Yes | 0.105 | No |

The bWAPP ground-truth labels are based on the recorded manual results in `notes.md`; the DVWA state-changing request was confirmed by the Step 11 audit and a browser-verified password change. The DVWA page-view row is not itself a state-changing action. The bWAPP password request was audited by the normal pipeline and received `NO_SERVER_PROTECTION`. The change-secret POST was classified but has no implemented state oracle. The transfer request was below threshold, so the normal pipeline did not audit it.

## Read-only and other non-CSRF examples

These are requests in the same recorded bWAPP capture that do not perform the listed CSRF state change:

| App / request | Known vulnerable? | Classifier score | Flagged at 0.24? |
|---|---:|---:|---:|
| bWAPP — login page view (`GET /login.php`) | No (page view only) | 0.007 | No |
| bWAPP — portal page view (`GET /portal.php`) | No (page view only) | 0.036 | No |
| bWAPP — password-change page view (`GET /csrf_1.php`, no action parameters) | No (page view only) | 0.036 | No |
| bWAPP — secret-change page view (`GET /csrf_3.php`, no action parameters) | No (page view only) | 0.036 | No |
| bWAPP — transfer page view (`GET /csrf_2.php`, no action parameters) | No (page view only) | 0.036 | No |
| bWAPP — login form submission (`POST /login.php`) | No (authentication, not a CSRF target) | 0.974 | Yes |

No search request was present in the recorded capture. The login submission is included as a high-scoring non-CSRF example; a classifier flag is a request-sensitivity signal, not proof of CSRF.

## Run artifacts

- The normal bWAPP run wrote `reports_step12_bwapp/report.json` and `report.html`.
- The DVWA result is in `reports_step11/report.json`.
- Scores for every request, including unflagged ones, were printed by `scanner/list_requests.py` on the same captured bWAPP requests.
