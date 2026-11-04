import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import audit
from audit import Target, audit_dual_account_replay, audit_target
from bwapp_app import BwappTransfer
from dvwa_app import DvwaApp


class FakeResponse:
    status_code = 200
    content = b"response body"
    url = "http://example.test/change"


class FakeSession:
    def __init__(self, app=None):
        self.app = app
        self.cookies = {}

    def get(self, *args, **kwargs):
        if self.app is not None:
            self.app.changed = True
        return FakeResponse()

    def post(self, *args, **kwargs):
        if self.app is not None:
            self.app.changed = True
        return FakeResponse()


class FakeApp:
    def __init__(self):
        self.changed = False
        self.reset_count = 0

    def reset(self):
        self.reset_count += 1
        self.changed = False

    def login(self, user):
        return FakeSession(self)

    def state_changed(self):
        return self.changed

    def replay_state_before(self, session, target):
        return False

    def replay_state_changed(self, session, target, baseline):
        return self.changed and baseline is False


class ReplayAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.log_dir = Path(self.temp_dir.name) / "logs"
        self.previous_log_dir = audit.REPLAY_LOG_DIR
        self.previous_log_path = audit._REPLAY_LOG_PATH
        audit.REPLAY_LOG_DIR = self.log_dir
        audit._REPLAY_LOG_PATH = None

    def tearDown(self):
        audit.REPLAY_LOG_DIR = self.previous_log_dir
        audit._REPLAY_LOG_PATH = self.previous_log_path
        self.temp_dir.cleanup()

    def records(self):
        log_path = next(self.log_dir.glob("replay_*.jsonl"))
        return [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]

    def test_audit_trials_log_request_response_and_state_verdict(self):
        app = FakeApp()
        target = Target(
            name="test password change",
            method="GET",
            url="http://example.test/change",
            params={"password_new": "do-not-log", "new_pw": "Changed#1", "action": "change"},
            same_origin="http://example.test",
            same_referer="http://example.test/form",
        )

        result = audit_target(app, target)

        self.assertEqual(result["verdict"], "NO_SERVER_PROTECTION")
        records = self.records()
        self.assertEqual(len(records), 5)
        for record in records:
            self.assertEqual(record["status_code"], 200)
            self.assertEqual(record["response_length"], len(b"response body"))
            self.assertEqual(record["state_changed"], True)
            self.assertEqual(record["verdict"], "ACCEPTED")
            self.assertEqual(record["request"]["params"]["password_new"], "***")
            self.assertEqual(record["request"]["params"]["new_pw"], "***")
        self.assertNotIn("do-not-log", json.dumps(records))
        self.assertNotIn("Changed#1", json.dumps(records))

    def test_cross_account_replay_resets_and_requires_state_change(self):
        bob_path = Path(self.temp_dir.name) / "bob.json"
        bob_path.write_text(json.dumps({"cookies": [{"name": "sid", "value": "bob-session"}]}),
                            encoding="utf-8")
        app = FakeApp()
        candidate = {
            "method": "POST",
            "url": "http://example.test/change",
            "params": {"password_new": "do-not-log", "action": "change"},
        }
        target = Target(
            name="test password change",
            method="POST",
            url="http://example.test/change",
            params={"password_new": "do-not-log-either", "action": "change"},
            same_origin="http://example.test",
            same_referer="http://example.test/form",
        )
        session = FakeSession(app)
        with patch.object(audit.requests, "Session", return_value=session):
            result = audit_dual_account_replay(candidate, "alice.json", bob_path, app=app, target=target)

        self.assertEqual(result["verdict"], "CROSS_ACCOUNT_EXECUTABLE")
        self.assertTrue(result["state_changed"])
        self.assertEqual(app.reset_count, 2)
        record = self.records()[-1]
        self.assertEqual(record["test"], "cross-account replay")
        self.assertEqual(record["status_code"], 200)
        self.assertEqual(record["response_length"], len(b"response body"))
        self.assertEqual(record["state_changed"], True)
        self.assertEqual(record["request"]["data"]["password_new"], "***")
        self.assertNotIn("do-not-log", json.dumps(record))

    def test_cross_account_without_oracle_is_inconclusive(self):
        bob_path = Path(self.temp_dir.name) / "bob.json"
        bob_path.write_text(json.dumps({"cookies": []}), encoding="utf-8")
        with patch.object(audit.requests, "Session", return_value=FakeSession()):
            result = audit_dual_account_replay(
                {"method": "GET", "url": "http://example.test/change"},
                "alice.json",
                bob_path,
            )

        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertFalse(result["cross_account_accepted"])

    def test_dvwa_replay_oracle_requires_a_known_unchanged_alice_baseline(self):
        app = DvwaApp("low")
        target = Target(
            name="test password change",
            method="GET",
            url="http://example.test/change",
            params={"password_new": "Changed#1"},
            same_origin="http://example.test",
            same_referer="http://example.test/form",
        )
        with patch("dvwa_app._login", return_value=(None, True)) as login:
            self.assertEqual(
                app.replay_state_changed(None, target, None),
                {"alice_state_changed": None, "session_user_state_changed": None},
            )
            self.assertEqual(
                app.replay_state_changed(
                    None, target, {"alice": True, "session_user": True}
                ),
                {"alice_state_changed": None, "session_user_state_changed": None},
            )
            login.assert_not_called()

    def test_dvwa_replay_oracle_checks_alice_and_bobs_account_state(self):
        app = DvwaApp("low")
        target = Target(
            name="test password change",
            method="GET",
            url="http://example.test/change",
            params={"password_new": "Changed#1"},
            same_origin="http://example.test",
            same_referer="http://example.test/form",
        )
        passwords = {"admin": "password", "gordonb": "abc123"}

        def fake_login(username, password):
            return None, passwords[username] == password

        with patch("dvwa_app._login", side_effect=fake_login):
            baseline = app.replay_state_before(None, target)
            passwords["gordonb"] = "Changed#1"
            changed = app.replay_state_changed(None, target, baseline)

        self.assertEqual(
            baseline, {"alice": False, "session_user": False}
        )
        self.assertEqual(
            changed,
            {"alice_state_changed": False, "session_user_state_changed": True},
        )

    def test_cross_session_verdict_includes_session_owner_effect(self):
        bob_path = Path(self.temp_dir.name) / "bob.json"
        bob_path.write_text(json.dumps({"cookies": [{"name": "sid", "value": "bob"}]}),
                            encoding="utf-8")
        app = DvwaApp("low")
        target = Target(
            name="test password change",
            method="POST",
            url="http://example.test/change",
            params={"password_new": "Changed#1"},
            same_origin="http://example.test",
            same_referer="http://example.test/form",
        )
        passwords = {"admin": "password", "gordonb": "abc123"}
        session = FakeSession()
        session.post = lambda *args, **kwargs: (
            passwords.__setitem__("gordonb", "Changed#1") or FakeResponse()
        )

        def fake_login(username, password):
            return None, passwords[username] == password

        with patch("dvwa_app._login", side_effect=fake_login), \
                patch.object(app, "reset"), \
                patch.object(audit.requests, "Session", return_value=session):
            result = audit_dual_account_replay(
                {"method": "POST", "url": target.url}, "alice.json", bob_path,
                app=app, target=target,
            )

        self.assertEqual(result["verdict"], "USER_ISOLATED")
        self.assertFalse(result["alice_state_changed"])
        self.assertTrue(result["session_user_state_changed"])
        self.assertEqual(
            result["identity_note"], "Alice (victim)=admin; Bob (replay session)=gordonb"
        )

    def test_bwapp_transfer_oracle_preserves_unknown_baseline(self):
        app = BwappTransfer.__new__(BwappTransfer)
        with patch.object(app, "balance", return_value=900):
            self.assertIsNone(app.replay_state_changed(None, None, None))
            self.assertTrue(app.replay_state_changed(None, None, 1000))


if __name__ == "__main__":
    unittest.main()
