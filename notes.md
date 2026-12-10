# CSRF test results

## Baseline replay

Run against the local DVWA at low security. The control passed, so the other results are interpretable.

```text
Alice login OK: True

1. control: valid session, normal request  HTTP 200   password actually changed: True
2. no session (not logged in)              HTTP 302   password actually changed: False
3. foreign Origin + Referer (evil.test)    HTTP 200   password actually changed: True
4. no Referer header at all                HTTP 200   password actually changed: True

Password restored: True
```

## Pipeline report review

Date: 2026-10-24
Browser version from the earlier cross-site test: Chromium 156.0.8078.4

Historical review of `reports/report.html`: it contained three flagged requests. Password and token values were masked. At the time, both POST requests (`/login.php` and `/security.php`) were `NOT_AUDITED` because no oracle was available; the GET password-change request was `NO_SERVER_PROTECTION`.

```text
0.992  NOT_AUDITED          POST http://localhost:8080/login.php
0.900  NOT_AUDITED          POST http://localhost:8080/security.php
0.296  NO_SERVER_PROTECTION GET  http://localhost:8080/vulnerabilities/csrf/
```

The report's session cookie is `PHPSESSID`; the raw Set-Cookie header has no SameSite attribute. The report initially displayed `SameSite=None`, which was inaccurate. The HTML rendering now displays `SameSite=not set`.

`python scanner/test_pipeline.py` printed `PIPELINE TEST PASSED`.

## Test counts and limitations

Date: 2026-10-24

- The testbed audit exercised 10 cases: five defense modes each for GET and POST. All 10 matched their expected verdicts (`ALL MATCH GROUND TRUTH`).
- The pipeline test processed 8 unique requests across four synthetic apps and produced 4 findings; all four verdicts matched expectations, and it printed `PIPELINE TEST PASSED`.
- At the time of this report, 1 of 3 flagged DVWA requests was audited; both POST requests were `NOT_AUDITED`. The current pipeline has since added an oracle for `/security.php`; the login POST remains unaudited.

At the time of this run both DVWA POSTs were untested. The current pipeline has
since added a reversible state oracle for `POST /security.php`; the login POST
remains unaudited because authentication is not handled as a CSRF action. This
historical report has not been regenerated.

Limitation: the testbed is a small, controlled synthetic app with known behavior. Its passing checks verify the audit logic against those configured cases, not the classifier's generalization or CSRF protection across real applications. The cookie/SameSite note is a browser-behavior prediction rather than a substitute for testing each request in a real browser.

## bWAPP capture attempt

Date: 2026-10-24
Image selected from `docker search bwapp`: `raesene/bwapp` (60 stars, the highest-star search result whose description identifies it as bWAPP).

The first capture contained only `GET /login.php` and `POST /login.php`; it was incomplete and was superseded by the second capture below.

```text
2 unique requests, 1 flagged (threshold 0.24)
  0.973  NOT_AUDITED            POST http://localhost:8081/login.php

Reports written to reports_bwapp/report.json and report.html
```

Limitation: the pipeline was run with `--app none`, so this is classifier-only; it does not test exploitability. The login POST has no audit oracle and is marked `NOT_AUDITED`.

## bWAPP second capture and classifier run

Date: 2026-10-24
Login status: successful. The capture shows a `POST /login.php` with username `bee`, followed by `GET /portal.php`; the user confirmed reaching the portal.

The user reported that all three CSRF actions changed server state, and that the four Information Disclosure pages were only viewed. No credential, cookie, or form values are included below.

```text
  recorded #  1: GET   http://localhost:8081/login.php
  recorded #  2: POST  http://localhost:8081/login.php
  recorded #  3: POST  http://localhost:8081/login.php
  recorded #  4: GET   http://localhost:8081/portal.php
  recorded #  5: POST  http://localhost:8081/portal.php
  recorded #  6: GET   http://localhost:8081/csrf_1.php
  recorded #  7: GET   http://localhost:8081/csrf_1.php
  recorded #  8: POST  http://localhost:8081/csrf_1.php
  recorded #  9: GET   http://localhost:8081/csrf_3.php
  recorded # 10: POST  http://localhost:8081/csrf_3.php
  recorded # 11: POST  http://localhost:8081/csrf_3.php
  recorded # 12: GET   http://localhost:8081/csrf_2.php
  recorded # 13: GET   http://localhost:8081/csrf_2.php
  recorded # 14: GET   http://localhost:8081/csrf_2.php
  recorded # 15: GET   http://localhost:8081/portal.php
  recorded # 16: POST  http://localhost:8081/portal.php
  recorded # 17: GET   http://localhost:8081/information_disclosure_2.php
  recorded # 18: POST  http://localhost:8081/information_disclosure_2.php
  recorded # 19: GET   http://localhost:8081/information_disclosure_1.php
  recorded # 20: GET   http://localhost:8081/information_disclosure_2.php
  recorded # 21: POST  http://localhost:8081/information_disclosure_2.php
  recorded # 22: GET   http://localhost:8081/information_disclosure_3.php
  recorded # 23: POST  http://localhost:8081/information_disclosure_3.php
  recorded # 24: GET   http://localhost:8081/information_disclosure_4.php

Recorded 24 requests -> data/bwapp_capture2.json
Distinct pages: csrf_1.php, csrf_2.php, csrf_3.php, information_disclosure_1.php, information_disclosure_2.php, information_disclosure_3.php, information_disclosure_4.php, login.php, portal.php
```

The recorder observed 24 request events across 9 distinct pages. After duplicate requests are merged, the pipeline has 18 unique requests. The classifier run (`--app none`) printed:

```text
18 unique requests, 8 flagged (threshold 0.24)
  0.973  NOT_AUDITED            POST http://localhost:8081/login.php
  0.662  NOT_AUDITED            POST http://localhost:8081/portal.php
  0.402  NOT_AUDITED            GET http://localhost:8081/csrf_1.php
  0.578  NOT_AUDITED            POST http://localhost:8081/csrf_1.php
  0.602  NOT_AUDITED            POST http://localhost:8081/csrf_3.php
  0.578  NOT_AUDITED            POST http://localhost:8081/csrf_3.php
  0.578  NOT_AUDITED            POST http://localhost:8081/information_disclosure_2.php
  0.578  NOT_AUDITED            POST http://localhost:8081/information_disclosure_3.php

Reports written to reports_bwapp2/report.json and report.html
```

### Manual ground-truth list

| Page/action | Observed result | Ground truth |
|---|---|---|
| `csrf_1.php` — Change Password | User confirmed the password changed | State-changing / sensitive |
| `csrf_3.php` — Change Secret | User confirmed the secret changed | State-changing / sensitive |
| `csrf_2.php` — Transfer Amount | User confirmed the transfer happened | State-changing / sensitive |
| `information_disclosure_1.php` | Viewed only | Read-only |
| `information_disclosure_2.php` | Viewed only | Read-only |
| `information_disclosure_3.php` | Viewed only | Read-only |
| `information_disclosure_4.php` | Viewed only | Read-only |

The classifier detected 2 of the 3 submitted state-changing actions (password and secret) and missed the Transfer Amount action: **recall is 2/3**. The false-alarm count is not determined: four `bug, form_bug` POSTs may be bug-selector submissions rather than state-changing actions, so the current honest range is **0–4 false alarms**, depending on their ground-truth label. No single precision figure is reported until those four requests are labeled.

### Transfer audit follow-up

| Request | Classifier finding | Audit result |
|---|---|---|
| `GET /csrf_2.php` — Transfer Amount | Not flagged | `NO_SERVER_PROTECTION`; the control and all four Origin/Referer variants changed the balance. |

The balance oracle was adjusted to read the balance in the same authenticated session that submits each test. bWAPP scopes this demo balance to the login session, so comparing balances across separate logins incorrectly made successful transfers look like no state change. The real-app audit therefore tests each request against that session's own baseline; the mock adapter check also passed.

All eight report entries have verdict `NOT_AUDITED` because this run used `--app none`; the counts above compare classifier flags with the user's observed action outcomes and are not server-side exploitability audit results. The four `information_disclosure_*.php` pages are read-only examples.

## DVWA cross-site browser test

Browser: Chromium 156.0.8078.4
Browser cookies: `PHPSESSID`, `security`

```text
Starting password state OK: True
Browser: 156.0.8078.4
Browser cookies: ['PHPSESSID', 'security']

cross-site, top-level navigation     password changed: True
cross-site, <img> request            password changed: False
cross-site, <iframe> request         password changed: False
CONTROL same-site, <img> request     password changed: True

Password restored: True
```

## bWAPP cross-site browser test

Date: 2026-10-24
Browser: Chromium 156.0.8078.4

The bWAPP password-change endpoint was confirmed exploitable via cross-site top-level navigation in Chromium. The cross-site `<img>` and `<iframe>` requests did not change the password. The same-site `<img>` control did change it. This test has been run once on each app (DVWA and bWAPP).

```text
cross-site, top-level navigation     password changed: True
cross-site, <img> request            password changed: False
cross-site, <iframe> request         password changed: False
CONTROL same-site, <img> request     password changed: True
```

## Security-level replay

Date: 2026-10-24
Browser version from the earlier cross-site test: Chromium 156.0.8078.4

Each level was reported as applied; the low-level results match the baseline replay above.

```text
=== wanted level: low | level the page reports: low | anti-CSRF token on the form: False
  control (same Referer, fresh token if any)   password changed: True
  foreign Origin + Referer                     password changed: True
  no Referer                                   password changed: True

=== wanted level: medium | level the page reports: medium | anti-CSRF token on the form: False
  control (same Referer, fresh token if any)   password changed: True
  foreign Origin + Referer                     password changed: False
  no Referer                                   password changed: False

=== wanted level: high | level the page reports: high | anti-CSRF token on the form: True
  control (same Referer, fresh token if any)   password changed: True
  foreign Origin + Referer                     password changed: True
  no Referer                                   password changed: True
  no token field at all                        password changed: False
  empty token                                  password changed: False
  Bob's token on Alice's request               password changed: False

Password restored: True
```
