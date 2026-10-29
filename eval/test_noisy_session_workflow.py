import csv
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scanner"))

import create_session_labels
import noisy_session_ablation as noisy
from record_session import (
    allowed_local_url,
    redact_post_data,
    redact_url,
    safe_request_headers,
)


class RecorderTests(unittest.TestCase):
    def test_masks_sensitive_query_and_form_values_preserving_length(self):
        url = redact_url(
            "http://localhost:8080/action?password_new=abc123&csrf_token=longtoken&action=update"
        )
        self.assertIn("password_new=xxxxxx", url)
        self.assertIn("csrf_token=xxxxxxxxx", url)
        self.assertIn("action=update", url)

        body = redact_post_data(
            "password=secret&pw=pass123&name=alice",
            "application/x-www-form-urlencoded",
        )
        self.assertIn("password=xxxxxx", body)
        self.assertIn("pw=xxxxxx", body)
        self.assertIn("name=alice", body)

    def test_omits_authentication_headers_and_masks_token_header(self):
        request = SimpleNamespace(
            all_headers=lambda: {
                "cookie": "sid=private",
                "authorization": "Bearer private",
                "x-csrf-token": "token-value",
                "accept": "text/html",
            }
        )
        headers = safe_request_headers(request)
        self.assertNotIn("cookie", headers)
        self.assertNotIn("authorization", headers)
        self.assertEqual(headers["x-csrf-token"], "xxxxxxxxxxx")
        self.assertEqual(headers["accept"], "text/html")

    def test_recorder_is_scoped_to_app_localhost(self):
        self.assertTrue(allowed_local_url("http://localhost:8080/a", 8080))
        self.assertTrue(allowed_local_url("http://127.0.0.1:8080/a", 8080))
        self.assertFalse(allowed_local_url("https://localhost:8080/a", 8080))
        self.assertFalse(allowed_local_url("http://example.test:8080/a", 8080))
        self.assertFalse(allowed_local_url("http://localhost:8081/a", 8080))


class NoisySessionTests(unittest.TestCase):
    def _capture_file(self, path, app, requests):
        path.write_text(
            json.dumps(
                {
                    "app": app,
                    "origin": noisy.APP_URLS[app],
                    "requests": requests,
                }
            ),
            encoding="utf-8",
        )

    def test_load_capture_parses_form_and_json_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "dvwa.json"
            self._capture_file(
                path,
                "dvwa",
                [
                    {
                        "request_id": "dvwa-000001",
                        "method": "POST",
                        "url": "http://localhost:8080/action",
                        "headers": {"content-type": "application/x-www-form-urlencoded"},
                        "post_data": "action=update&password_new=xxxx",
                        "type": "document",
                    },
                    {
                        "request_id": "dvwa-000002",
                        "method": "POST",
                        "url": "http://localhost:8080/api",
                        "headers": {"content-type": "application/json"},
                        "post_data": '{"email":"a@example.test","enabled":true}',
                        "type": "fetch",
                    },
                ],
            )
            cases = noisy.load_capture(path, "dvwa")
            self.assertEqual(cases[0]["params"]["action"], ["update"])
            self.assertEqual(cases[1]["params"]["email"], ["a@example.test"])
            self.assertEqual(cases[1]["params"]["enabled"], [True])

    def test_load_capture_rejects_non_local_requests(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "dvwa.json"
            self._capture_file(
                path,
                "dvwa",
                [
                    {
                        "request_id": "dvwa-000001",
                        "method": "GET",
                        "url": "http://example.test/action",
                        "headers": {},
                        "type": "document",
                    }
                ],
            )
            with self.assertRaisesRegex(ValueError, "Refusing non-local"):
                noisy.load_capture(path, "dvwa")

    def test_blank_label_rows_are_not_inferred(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.json"
            self._capture_file(
                path,
                "dvwa",
                [
                    {
                        "request_id": "dvwa-000001",
                        "method": "GET",
                        "url": "http://localhost:8080/",
                    }
                ],
            )
            rows = create_session_labels.read_capture(path, "dvwa")
            self.assertEqual(rows[0]["is_state_changing"], "")
            self.assertEqual(rows[0]["csrf_vulnerable"], "")
            self.assertEqual(rows[0]["evidence"], "")

    def test_hand_labels_require_complete_evidence(self):
        cases = [{"app": "dvwa", "request_id": "dvwa-000001"}]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "labels.csv"
            with path.open("w", newline="", encoding="utf-8") as file:
                writer = csv.DictWriter(
                    file,
                    fieldnames=[
                        "app",
                        "request_id",
                        "is_state_changing",
                        "csrf_vulnerable",
                        "evidence",
                    ],
                )
                writer.writeheader()
                writer.writerow(
                    {
                        "app": "dvwa",
                        "request_id": "dvwa-000001",
                        "is_state_changing": "yes",
                        "csrf_vulnerable": "yes",
                        "evidence": "manual state check",
                    }
                )
            labeled = noisy.read_labels(path, cases)
            self.assertTrue(labeled[0]["csrf_vulnerable"])
            self.assertTrue(labeled[0]["is_state_changing"])

            path.write_text(
                "app,request_id,is_state_changing,csrf_vulnerable,evidence\n"
                "dvwa,dvwa-000001,no,yes,invalid inconsistent label\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "not state-changing"):
                noisy.read_labels(path, cases)

    def test_screening_counts_use_hand_labels(self):
        cases = [
            {
                "app": "dvwa",
                "request_id": "dvwa-000001",
                "csrf_vulnerable": True,
                "is_state_changing": True,
                "ml_flagged": True,
                "selected_with_override": True,
                "stage_results": {},
            },
            {
                "app": "bwapp",
                "request_id": "bwapp-000001",
                "csrf_vulnerable": False,
                "is_state_changing": False,
                "ml_flagged": False,
                "selected_with_override": False,
                "stage_results": {},
            },
        ]
        result = noisy.run_stage("ml_only", cases, {}, {"count": 0})
        self.assertEqual(result["true_vulnerabilities_found"], 1)
        self.assertEqual(result["missed_vulnerabilities"], 0)
        self.assertEqual(result["requests_flagged_for_audit"], 1)

    def test_replay_does_not_send_non_action_traffic(self):
        cases = [
            {
                "app": "dvwa",
                "request_id": "dvwa-000001",
                "csrf_vulnerable": True,
                "is_state_changing": True,
                "ml_flagged": True,
                "selected_with_override": True,
                "stage_results": {},
            },
            {
                "app": "dvwa",
                "request_id": "dvwa-000002",
                "csrf_vulnerable": False,
                "is_state_changing": False,
                "ml_flagged": True,
                "selected_with_override": True,
                "stage_results": {},
            },
        ]
        adapter, target = object(), object()
        counter = {"count": 4}
        with patch.object(noisy, "audit_target", return_value={"verdict": "NO_SERVER_PROTECTION"}) as audit:
            result = noisy.run_stage(
                "replay_everything",
                cases,
                {"dvwa": lambda case: (adapter, target)},
                counter,
            )
        audit.assert_called_once_with(adapter, target)
        self.assertEqual(result["requests_flagged_for_audit"], 2)
        self.assertEqual(result["true_vulnerabilities_found"], 1)
        self.assertEqual(result["http_requests_sent"], 4)
        self.assertEqual(
            cases[1]["stage_results"]["replay_everything"]["replay_verdict"],
            "NOT_STATE_CHANGING",
        )


if __name__ == "__main__":
    unittest.main()
