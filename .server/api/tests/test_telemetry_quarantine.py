import json
import tempfile
from pathlib import Path

from django.test import SimpleTestCase, override_settings

from api import telemetry


class TelemetryQuarantineTests(SimpleTestCase):
    def test_invalid_event_is_a_distinct_permanent_error(self):
        with self.assertRaises(telemetry.InvalidTelemetryEvent):
            telemetry.enqueue_many([{"src_port": 70000}], source="test-source")

    def test_invalid_event_is_written_to_local_quarantine(self):
        with tempfile.TemporaryDirectory(prefix="siem-quarantine-") as td:
            with override_settings(LOCAL_DATA=Path(td)):
                telemetry.reject_invalid_event({"message": "invalid fixture"}, "test-source", "bad port")
            path = Path(td) / "collector" / "rejected-events.jsonl"
            self.assertTrue(path.exists())
            record = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(record["source"], "test-source")
            self.assertEqual(record["error"], "bad port")
            self.assertEqual(record["event"]["message"], "invalid fixture")
