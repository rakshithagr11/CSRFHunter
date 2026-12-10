# CSRFHunter architecture

![CSRFHunter architecture](architecture.png)

## Diagram-to-code map

| Diagram box | Code / artifact |
| --- | --- |
| Mitch dataset (5,914 labelled requests) | `data/` (not shipped); counts in `results/research_report.md` |
| Balance and train | `train/compare.py`, `compare2.py`, `train_raw.py` (SMOTE + XGBoost; RF and ExtraTrees compared) |
| Trained model (threshold 0.24) | `train/model_raw.joblib`, `train/model_raw_meta.json` |
| Local test apps | `scanner/dvwa_app.py`, `scanner/bwapp_app.py`, `testbed/testbed_app.py` (Flask), `docker-compose.yml` |
| Traffic capture | `scanner/capture.py`, `capture2.py`, `capture_manual.py`, `record_session.py` |
| Feature extraction (52) | `scanner/features.py` |
| Sensitivity classifier | `classify()` in `scanner/pipeline.py` |
| Dual-account replay (Alice/Bob) | `scanner/dual_auth.py`, `audit_dual_account_replay()` in `scanner/audit.py` (DVWA and bWAPP) |
| Policy auditor | `audit_security_policies()` in `scanner/audit.py` |
| Decision engine and report | `pipeline.run()`, `to_html()` -> `report.json` / `report.html` |
| Evaluation | `eval/`, `results/` |

## Diagram verdicts vs. code verdicts

The diagram uses four simplified outcome groups. The code emits finer labels
(see `results/verdict_definitions.md`):

| Diagram | Code verdicts |
| --- | --- |
| Exploitable | `NO_SERVER_PROTECTION`, `CROSS_ACCOUNT_EXECUTABLE` |
| Weak | `WEAK_TOKEN`, `HEADER_CHECK_ONLY` |
| Protected | `TOKEN_PROTECTED`, `POLICY_PROTECTED`, `USER_ISOLATED` |
| Undetermined | `INCONCLUSIVE`, `NOT_AUDITED` |

## Notes
- The scanner uses `train/model_raw.joblib` (threshold 0.24). The older
  XGBoost-without-SMOTE model (threshold 0.15) is archived in `train/legacy/`.
- Evaluation re-runs the pipeline components itself (`eval/*.py` import
  `pipeline` and `audit`); it does not read the report files.
- Online/offline is conceptual: the only link is the saved model file.
