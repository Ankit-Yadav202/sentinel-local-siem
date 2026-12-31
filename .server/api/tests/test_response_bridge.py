import shutil
import tempfile
from pathlib import Path

from django.test import SimpleTestCase

from app.runtime import ResponseSystem
from app.security.secrets import hash_password
from app.utils import now
from api.response_bridge import principal
from app.errors import ConflictError


PROJECT_ROOT = Path(__file__).resolve().parents[3]


class ResponseBridgePrincipalTests(SimpleTestCase):
    def make_system(self, directory):
        shutil.copytree(PROJECT_ROOT / "response_module" / "config", Path(directory) / "config")
        return ResponseSystem(directory)

    def test_internal_service_principal_is_created_and_reused(self):
        with tempfile.TemporaryDirectory(prefix="siem-bridge-") as td:
            system = self.make_system(td)
            with principal(system, "service-ai", "admin") as actor:
                self.assertEqual(actor.username, "web-service-ai")
                row = system.db.one("SELECT password_hash,role,disabled FROM users WHERE username=?", (actor.username,))
                self.assertEqual(row["password_hash"], "!django-delegation-only")
                self.assertEqual(row["role"], "admin")
                self.assertEqual(row["disabled"], 0)
            with principal(system, "service-ai", "analyst") as actor:
                self.assertEqual(actor.role, "analyst")
            row = system.db.one("SELECT password_hash,role FROM users WHERE username='web-service-ai'")
            self.assertEqual(row["password_hash"], "!django-delegation-only")
            self.assertEqual(row["role"], "analyst")

    def test_normal_operator_cannot_be_repurposed_as_internal_principal(self):
        with tempfile.TemporaryDirectory(prefix="siem-bridge-collision-") as td:
            system = self.make_system(td)
            with system.db.transaction() as conn:
                conn.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",
                             ("web-service-ai", hash_password("Strong-test-password-42!"), "viewer", now()))
            with self.assertRaises(ConflictError):
                with principal(system, "service-ai", "admin"):
                    self.fail("a normal account must never be delegated as a service principal")
            row = system.db.one("SELECT role,disabled FROM users WHERE username='web-service-ai'")
            self.assertEqual(row["role"], "viewer")
            self.assertEqual(row["disabled"], 0)
