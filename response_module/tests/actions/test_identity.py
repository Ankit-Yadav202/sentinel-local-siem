from app.errors import AuthorizationError
from tests.support import BaseCase, PASSWORD


class ManagedIdentityTests(BaseCase):
    def setUp(self):
        super().setUp()
        self.set_mode("live")
        self.system.identities.create(self.admin, "student", PASSWORD, ["user", "operator"])
        self.credential = self.system.identities.issue("student", PASSWORD)

    def test_lock_and_rollback_restore_access(self):
        self.system.identities.check_token(self.credential["token"])
        result = self.execute(self.manual("IAM-01", "student"))
        self.assertEqual(result["status"], "succeeded")
        with self.assertRaises(AuthorizationError):
            self.system.identities.check_token(self.credential["token"])
        request = self.system.rollback.request(self.analyst, result["id"], "Restore")
        self.system.approvals.decide(self.admin, request["approval_id"], True, "Review")
        self.assertEqual(self.system.executor.run(self.analyst, result["id"])["status"], "rolled_back")
        self.system.identities.check_token(self.credential["token"])

    def test_logout_revokes_all_sessions(self):
        second = self.system.identities.issue("student", PASSWORD)
        result = self.execute(self.manual("IAM-03", "student"))
        self.assertEqual(result["status"], "succeeded")
        for credential in (self.credential, second):
            with self.assertRaises(AuthorizationError):
                self.system.identities.check_token(credential["token"])

    def test_revoke_one_session_preserves_other_session(self):
        second = self.system.identities.issue("student", PASSWORD)
        result = self.execute(self.manual("IAM-04", self.credential["id"]))
        self.assertEqual(result["status"], "succeeded")
        with self.assertRaises(AuthorizationError):
            self.system.identities.check_token(self.credential["token"])
        self.system.identities.check_token(second["token"])

    def test_disable_prevents_new_sessions(self):
        self.assertEqual(self.execute(self.manual("IAM-05", "student"))["status"], "succeeded")
        with self.assertRaises(AuthorizationError):
            self.system.identities.issue("student", PASSWORD)

    def test_force_password_reset_and_change_revokes_old_tokens(self):
        self.assertEqual(self.execute(self.manual("IAM-06", "student"))["status"], "succeeded")
        with self.assertRaises(AuthorizationError):
            self.system.identities.issue("student", PASSWORD)
        self.system.identities.change_password("student", PASSWORD, PASSWORD + "new")
        self.system.identities.issue("student", PASSWORD + "new")
        with self.assertRaises(AuthorizationError):
            self.system.identities.check_token(self.credential["token"])

    def test_remove_role_is_enforced_by_token_check(self):
        result = self.execute(self.manual("IAM-07", "student", {"role": "operator"}))
        self.assertEqual(result["status"], "succeeded")
        with self.assertRaises(AuthorizationError):
            self.system.identities.check_token(self.credential["token"], "operator")
        self.system.identities.check_token(self.credential["token"], "user")

    def test_revoke_api_key(self):
        credential = self.system.identities.issue("student", PASSWORD, "api_key")
        result = self.execute(self.manual("IAM-08", credential["id"]))
        self.assertEqual(result["status"], "succeeded")
        with self.assertRaises(AuthorizationError):
            self.system.identities.check_token(credential["token"])
        self.system.identities.check_token(self.credential["token"])

    def test_missing_external_identity_does_not_fake_success(self):
        result = self.execute(self.manual("IAM-01", "missing-person"))
        self.assertEqual(result["status"], "failed")
