import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import audit
import pipeline
from audit import Target


HEADER_CASES = (
    "foreign Origin only",
    "foreign Referer only",
    "foreign Origin + Referer",
    "no Origin, no Referer",
)
TOKEN_CASES = ("no token", "empty token", "other user's token")


class SecurityPolicyAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.candidate = {
            "method": "GET",
            "url": "http://example.test/change",
            "params": {},
        }

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_policy_is_inconclusive_without_successful_control(self):
        result = audit.audit_security_policies(
            self.candidate,
            None,
            {"results": {"control": False}},
        )

        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertIsNone(result["header_rejected"])

    def test_get_uses_state_oracle_results_not_a_post_status(self):
        tests = {"control": True, **dict.fromkeys(HEADER_CASES, True)}
        with (
            patch.object(audit.requests, "post") as post,
            patch.object(audit.requests, "get") as get,
        ):
            result = audit.audit_security_policies(
                self.candidate, None, {"results": tests}
            )

        self.assertEqual(result["verdict"], "NO_SERVER_PROTECTION")
        self.assertFalse(result["header_rejected"])
        post.assert_not_called()
        get.assert_not_called()

    def test_header_and_token_findings_use_state_change_trials(self):
        target = Target(
            name="token-protected GET",
            method="GET",
            url="http://example.test/change",
            params={"password_new": "test"},
            same_origin="http://example.test",
            same_referer="http://example.test/form",
            token_param="csrf_token",
        )
        tests = {
            "control": True,
            **dict.fromkeys(HEADER_CASES, True),
            "foreign Referer only": False,
            **dict.fromkeys(TOKEN_CASES, False),
        }
        result = audit.audit_security_policies(
            self.candidate, "lax", {"results": tests}, target
        )

        self.assertEqual(result["verdict"], "POLICY_PROTECTED")
        self.assertTrue(result["token_present"])
        self.assertTrue(result["token_enforced"])
        self.assertTrue(result["header_protection"])
        self.assertFalse(result["header_rejected"])
        self.assertFalse(result["samesite_protection"])

    def test_lax_does_not_protect_state_changing_get_navigation(self):
        tests = {"control": True, **dict.fromkeys(HEADER_CASES, True)}

        result = audit.audit_security_policies(
            self.candidate, "Lax", {"results": tests}
        )

        self.assertTrue(result["samesite_enforced"])
        self.assertFalse(result["samesite_protection"])
        self.assertEqual(result["verdict"], "NO_SERVER_PROTECTION")

    def test_lax_protects_cross_site_post(self):
        tests = {"control": True, **dict.fromkeys(HEADER_CASES, True)}
        candidate = {**self.candidate, "method": "POST"}

        result = audit.audit_security_policies(
            candidate, "Lax", {"results": tests}
        )

        self.assertTrue(result["samesite_protection"])
        self.assertEqual(result["verdict"], "POLICY_PROTECTED")

    def test_incomplete_token_trials_are_not_reported_as_protected(self):
        target = Target(
            name="token GET",
            method="GET",
            url="http://example.test/change",
            params={},
            same_origin="http://example.test",
            same_referer="http://example.test/form",
            token_param="csrf_token",
        )
        tests = {"control": True, **dict.fromkeys(HEADER_CASES, False)}
        tests["no token"] = False

        result = audit.audit_security_policies(
            self.candidate, None, {"results": tests}, target
        )

        self.assertIsNone(result["token_enforced"])
        self.assertEqual(result["verdict"], "HEADER_CHECK_ONLY")

    def test_pipeline_completes_when_state_files_are_missing(self):
        item = {
            "method": "POST",
            "url": "http://example.test/change",
            "url_noquery": "http://example.test/change",
            "clean_url": "http://example.test/change",
            "origin": "http://example.test",
            "path": "/change",
            "params": {"password": ["new-value"]},
            "probability": 0.9,
            "flagged": True,
            "referer": "http://example.test/form",
        }
        meta_path = Path(self.temp_dir.name) / "meta.json"
        meta_path.write_text(
            json.dumps({"features": pipeline.FEATURE_NAMES, "threshold": 0.5}),
            encoding="utf-8",
        )
        report_dir = Path(self.temp_dir.name) / "report"
        original_cwd = Path.cwd()
        previous_log_dir = audit.REPLAY_LOG_DIR
        previous_log_path = audit._REPLAY_LOG_PATH
        audit.REPLAY_LOG_DIR = Path(self.temp_dir.name) / "logs"
        audit._REPLAY_LOG_PATH = None

        try:
            os.chdir(self.temp_dir.name)
            with (
                patch.object(pipeline.joblib, "load", return_value=object()),
                patch.object(pipeline, "load_items", return_value=([item], [])),
                patch.object(pipeline, "classify"),
                patch.object(pipeline, "audit_target", return_value={
                    "verdict": "INCONCLUSIVE",
                    "why": "control failed",
                    "results": {},
                }),
            ):
                report = pipeline.run(
                    "unused-capture.json",
                    "unused-model.joblib",
                    str(meta_path),
                    lambda _: (object(), Target(
                        name="test",
                        method="POST",
                        url="http://example.test/change",
                        params={},
                        same_origin="http://example.test",
                        same_referer="http://example.test/form",
                    )),
                    str(report_dir),
                )
        finally:
            os.chdir(original_cwd)
            audit.REPLAY_LOG_DIR = previous_log_dir
            audit._REPLAY_LOG_PATH = previous_log_path

        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual(finding["dual_account_verdict"], "INCONCLUSIVE")
        self.assertEqual(finding["policy_verdict"], "INCONCLUSIVE")
        self.assertTrue((report_dir / "report.json").is_file())


if __name__ == "__main__":
    unittest.main()
