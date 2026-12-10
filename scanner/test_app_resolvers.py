import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import audit
from audit import Target, audit_target
from bwapp_app import BwappSecret
from pipeline import bwapp_resolver, dvwa_resolver
from dvwa_app import DvwaSecurityApp


class FakeResponse:
    status_code = 200
    content = b"ok"

    def __init__(self, text=""):
        self.text = text

    def raise_for_status(self):
        pass


class SecretSession:
    def __init__(self, app):
        self.app = app

    def get(self, url, **kwargs):
        if url.endswith("/secret.php"):
            return FakeResponse(f"Your secret: {self.app.current_secret}")
        return FakeResponse()

    def post(self, url, data, **kwargs):
        if url.endswith("/csrf_3.php"):
            self.app.current_secret = data["secret"]
        return FakeResponse()


class AppResolverTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.previous_log_dir = audit.REPLAY_LOG_DIR
        self.previous_log_path = audit._REPLAY_LOG_PATH
        audit.REPLAY_LOG_DIR = Path(self.temp_dir.name) / "logs"
        audit._REPLAY_LOG_PATH = None
        self.capture_path = Path(self.temp_dir.name) / "capture.json"
        capture = {
            "requests": [
                {
                    "method": "POST",
                    "url": "http://localhost:8081/login.php",
                    "post_data": "login=bee&password=bug&form=submit",
                },
                {
                    "method": "POST",
                    "url": "http://localhost:8081/csrf_3.php",
                    "post_data": "secret=observed&login=bee&action=change",
                },
            ],
            "set_cookie": [],
        }
        self.capture_path.write_text(json.dumps(capture), encoding="utf-8")

    def tearDown(self):
        audit.REPLAY_LOG_DIR = self.previous_log_dir
        audit._REPLAY_LOG_PATH = self.previous_log_path
        self.temp_dir.cleanup()

    @staticmethod
    def item(method, url, params):
        return {
            "method": method,
            "url": url,
            "url_noquery": url,
            "origin": "http://localhost:8081" if ":8081" in url else "http://localhost:8080",
            "referer": url,
            "path": "/" + url.rsplit("/", 1)[-1],
            "params": {key: [value] for key, value in params.items()},
            "headers": {},
        }

    def test_bwapp_secret_post_is_resolved_and_restored_by_state_oracle(self):
        item = self.item(
            "POST",
            "http://localhost:8081/csrf_3.php",
            {"secret": "observed", "login": "bee", "action": "change"},
        )
        resolved = bwapp_resolver(str(self.capture_path), "http://localhost:8081")(item)
        self.assertIsNotNone(resolved)
        app, target = resolved
        self.assertIsInstance(app, BwappSecret)
        self.assertEqual(target.method, "POST")
        self.assertNotEqual(target.params["secret"], "observed")

        app.current_secret = "original-secret"
        session = SecretSession(app)
        with patch.object(app, "_login", return_value=(session, True)):
            app.login("alice")
            replay = audit_target(app, target)
            self.assertEqual(replay["verdict"], "NO_SERVER_PROTECTION")
            self.assertTrue(app.restored())

    def test_dvwa_security_post_has_a_reversible_state_oracle(self):
        item = self.item(
            "POST",
            "http://localhost:8080/security.php",
            {"security": "low", "seclev_submit": "Submit", "user_token": "captured"},
        )
        resolved = dvwa_resolver("low")(item)
        self.assertIsNotNone(resolved)
        app, target = resolved
        self.assertIsInstance(app, DvwaSecurityApp)
        self.assertEqual(target.method, "POST")
        self.assertEqual(target.params["security"], "medium")
        self.assertEqual(target.token_param, "user_token")

    def test_dvwa_security_oracle_detects_a_level_change(self):
        item = self.item(
            "POST",
            "http://localhost:8080/security.php",
            {"security": "low", "seclev_submit": "Submit"},
        )
        app, target = dvwa_resolver("low")(item)
        session = type("Session", (), {"level": "low"})()
        with (
            patch("dvwa_app._login", return_value=(session, True)),
            patch(
                "dvwa_app._set_level",
                side_effect=lambda s, level: (setattr(s, "level", level), level)[1],
            ),
            patch("dvwa_app._level", side_effect=lambda s: s.level),
        ):
            app.login("alice")
            self.assertFalse(app.state_changed())
            session.level = target.params["security"]
            self.assertTrue(app.state_changed())

    def test_authentication_post_and_unknown_actions_are_not_given_false_oracles(self):
        dvwa_login = self.item(
            "POST", "http://localhost:8080/login.php",
            {"username": "admin", "password": "masked"},
        )
        bwapp_disclosure = self.item(
            "POST", "http://localhost:8081/information_disclosure_2.php",
            {"bug": "1", "form_bug": "submit"},
        )

        self.assertIsNone(dvwa_resolver("low")(dvwa_login))
        self.assertIsNone(
            bwapp_resolver(str(self.capture_path), "http://localhost:8081")(
                bwapp_disclosure
            )
        )

    def test_secret_capture_without_secret_change_post_is_not_resolved(self):
        incomplete_capture = Path(self.temp_dir.name) / "incomplete.json"
        incomplete_capture.write_text(
            json.dumps({
                "requests": [
                    {
                        "method": "POST",
                        "url": "http://localhost:8081/login.php",
                        "post_data": "login=bee&password=bug&form=submit",
                    },
                ],
                "set_cookie": [],
            }),
            encoding="utf-8",
        )
        item = self.item(
            "POST",
            "http://localhost:8081/csrf_3.php",
            {"secret": "observed", "login": "bee", "action": "change"},
        )

        with self.assertRaisesRegex(SystemExit, "no csrf_3.php secret-change POST"):
            bwapp_resolver(str(incomplete_capture), "http://localhost:8081")(item)


if __name__ == "__main__":
    unittest.main()
