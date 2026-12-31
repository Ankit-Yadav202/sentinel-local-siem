import copy
import json
import os
import platform
import stat
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from app.actions.endpoint.native import NativeEndpointAdapter, file_hash
from app.actions.network.nftables import NftablesAdapter
from app.actions.process_runner import run_bounded
from app.errors import AdapterError
from tests.support import BaseCase, PROJECT


class AdapterTests(BaseCase):
    def test_fixed_argv_does_not_interpret_shell_metacharacters(self):
        value = "literal; $(echo not-run) `echo not-run`"
        output = run_bounded([sys.executable, "-c", "import sys; print(sys.argv[1])", value], "", 3)
        self.assertEqual(output.strip(), value)

    def test_adapter_timeout(self):
        with self.assertRaises(AdapterError):
            run_bounded([sys.executable, "-c", "import time; time.sleep(10)"], "", 0.1)

    def test_adapter_that_does_not_read_stdin_is_bounded(self):
        with self.assertRaises(AdapterError):
            run_bounded([sys.executable, "-c", "import time; time.sleep(10)"], "x" * 131072, 0.1)

    def test_adapter_output_limit(self):
        with self.assertRaises(AdapterError):
            run_bounded([sys.executable, "-c", "print('x' * 100000)"], "", 3, maximum=4096)

    def test_adapter_error_does_not_leak_stderr(self):
        with self.assertRaises(AdapterError) as error:
            run_bounded([sys.executable, "-c", "import sys; print('secret-token', file=sys.stderr); sys.exit(1)"], "", 3)
        self.assertNotIn("secret-token", str(error.exception))

    def test_live_plugin_protocol_full_workflow(self):
        self.set_mode("live")
        self.system.settings.values["plugins"]["NET-04"] = {
            "argv": [sys.executable, str(PROJECT / "tests/fixtures/state_adapter.py"), str(self.root / "target-state.json")]}
        action = self.execute(self.manual("NET-04", "https://bad.example/a"))
        self.assertEqual(action["status"], "succeeded", action)
        self.assertTrue((self.root / "target-state.json").exists())
        request = self.system.rollback.request(self.analyst, action["id"], "Restore fixture")
        self.system.approvals.decide(self.admin, request["approval_id"], True, "Reviewed fixture")
        result = self.system.executor.run(self.analyst, action["id"])
        self.assertEqual(result["status"], "rolled_back", result)

    def test_plugin_integrity_pin_is_enforced(self):
        self.set_mode("live")
        self.system.settings.values["plugins"]["NET-04"] = {
            "argv": [sys.executable, str(PROJECT / "tests/fixtures/state_adapter.py"), str(self.root / "state.json")],
            "pinned_files": [{"path": sys.executable, "sha256": "0" * 64}]}
        result = self.execute(self.manual("NET-04", "https://bad.example/a"))
        self.assertEqual(result["status"], "failed")
        self.assertFalse((self.root / "state.json").exists())

    def test_real_local_forensic_file(self):
        self.set_mode("live")
        result = self.execute(self.manual("END-05", "local-host"))
        self.assertEqual(result["status"], "succeeded", result)
        path = Path(result["result"]["evidence"]["report_path"])
        self.assertEqual(json.loads(path.read_text())["action_id"], result["id"])

    def test_remote_host_is_not_claimed_as_local(self):
        self.set_mode("live")
        self.system.settings.policy["allowed_host_ids"].append("remote-host")
        result = self.execute(self.manual("END-05", "remote-host"))
        self.assertEqual(result["status"], "failed")

    def test_protected_process_is_refused_before_signalling(self):
        self.set_mode("live")
        result = self.execute(self.manual("END-01", os.getpid(), {"process_start": "123"}))
        self.assertEqual(result["status"], "failed")

    def test_real_quarantine_and_rollback_on_disposable_file(self):
        if platform.system() != "Linux":
            self.skipTest("Native quarantine is Linux-only")
        candidates = [PROJECT, Path.home()]
        parent = next((p for p in candidates if all(not (q.stat().st_mode & 0o022) and q.stat().st_uid in {0, os.geteuid()}
                                                  for q in [p, *p.parents])), None)
        if parent is None:
            self.skipTest("No trusted private parent directory is available for native quarantine test")
        with tempfile.TemporaryDirectory(prefix="siem-native-test-", dir=parent) as directory:
            folder = Path(directory)
            if any(p.stat().st_mode & 0o022 for p in folder.parents):
                self.skipTest("Checkout has writable ancestors; native quarantine correctly requires trusted directories")
            self.set_mode("live")
            self.system.settings.policy["allowed_quarantine_roots"] = [str(folder)]
            self.system.settings.data = folder / "data"
            sample = folder / "harmless.bin"
            sample.write_bytes(b"Harmless unit-test fixture, not executable code.")
            sample.chmod(0o700)
            checksum = file_hash(sample)
            result = self.execute(self.manual("END-02", str(sample), {"sha256": checksum}))
            self.assertEqual(result["status"], "succeeded", result)
            quarantined = Path(result["result"]["evidence"]["quarantine_path"])
            self.assertFalse(sample.exists())
            self.assertEqual(stat.S_IMODE(quarantined.stat().st_mode), 0o600)
            request = self.system.rollback.request(self.analyst, result["id"], "Restore harmless fixture")
            self.system.approvals.decide(self.admin, request["approval_id"], True, "Approved fixture restoration")
            restored = self.system.executor.run(self.analyst, result["id"])
            self.assertEqual(restored["status"], "rolled_back", restored)
            self.assertEqual(file_hash(sample), checksum)
            self.assertEqual(stat.S_IMODE(sample.stat().st_mode), 0o700)


class NftablesTests(BaseCase):
    def setUp(self):
        super().setUp()
        self.set_mode("live")
        self.system.settings.policy["allowed_live_cidrs"] = ["192.0.2.0/24", "2001:db8::/32"]
        self.rules = [{"family": "inet", "table": "siem_response", "chain": "input", "handle": 1,
                       "comment": "sr:other-resource:owned", "expr": [{"drop": None}]}]
        self.sequence = 10
        test = self

        def call(adapter, args, input_text=""):
            if args == ["-j", "-n", "list", "table", "inet", "siem_response"]:
                metadata = [{"table": {"family": "inet", "name": "siem_response"}}]
                metadata += [{"chain": {"name": name, "hook": name, "type": "filter", "prio": -10}}
                             for name in ("input", "output", "forward")]
                return json.dumps({"nftables": metadata + [{"rule": x} for x in test.rules]})
            if args == ["-j", "-f", "-"]:
                updated = copy.deepcopy(test.rules)
                for command in json.loads(input_text)["nftables"]:
                    if "delete" in command:
                        handle = command["delete"]["rule"]["handle"]
                        updated = [r for r in updated if r["handle"] != handle]
                    else:
                        test.sequence += 1
                        rule = command["add"]["rule"]
                        rule["handle"] = test.sequence
                        updated.append(rule)
                test.rules = updated
                return ""
            raise AssertionError(args)

        self.mock = patch.object(NftablesAdapter, "_call", new=call)
        self.mock.start()
        self.addCleanup(self.mock.stop)

    def test_block_unblock_and_rollback_preserve_unrelated_rules(self):
        blocked = self.execute(self.manual())
        self.assertEqual(blocked["status"], "succeeded", blocked)
        self.assertEqual(len(self.rules), 5)
        unblocked = self.execute(self.manual("NET-02", "192.0.2.45"))
        self.assertEqual(unblocked["status"], "succeeded", unblocked)
        self.assertEqual(len(self.rules), 1)
        request = self.system.rollback.request(self.analyst, unblocked["id"], "Restore previous block")
        self.system.approvals.decide(self.admin, request["approval_id"], True, "Approved")
        restored = self.system.executor.run(self.analyst, unblocked["id"])
        self.assertEqual(restored["status"], "rolled_back", restored)
        self.assertEqual(len(self.rules), 5)
        self.assertEqual(self.rules[0]["comment"], "sr:other-resource:owned")

    def test_unmanaged_firewall_rule_refuses_false_verification(self):
        self.rules[0]["comment"] = "unmanaged"
        self.rules[0]["expr"] = [{"accept": None}]
        result = self.execute(self.manual())
        self.assertEqual(result["status"], "failed")

    def test_dormant_table_is_not_verified_as_enforcement(self):
        with patch.object(NftablesAdapter, "_call", return_value=json.dumps({"nftables": [
            {"table": {"family": "inet", "name": "siem_response", "flags": ["dormant"]}}]})):
            result = self.execute(self.manual())
        self.assertEqual(result["status"], "failed")

    def test_ipv6_block_uses_ip6_payload(self):
        result = self.execute(self.manual(target="2001:db8::45"))
        self.assertEqual(result["status"], "succeeded", result)
        self.assertEqual(self.rules[1]["expr"][0]["match"]["left"]["payload"]["protocol"], "ip6")

    def test_rate_limit_has_explicit_drop_over_limit(self):
        result = self.execute(self.manual("NET-06", "192.0.2.45", {"packets_per_second": 50}))
        self.assertEqual(result["status"], "succeeded", result)
        self.assertTrue(self.rules[1]["expr"][1]["limit"]["inv"])
        self.assertEqual(self.rules[1]["expr"][-1], {"drop": None})

    def test_port_block_has_protocol_and_destination_port(self):
        result = self.execute(self.manual("NET-05", 4444, {"protocol": "udp"}))
        self.assertEqual(result["status"], "succeeded", result)
        self.assertEqual(self.rules[1]["expr"][0]["match"]["right"], "udp")
        self.assertEqual(self.rules[1]["expr"][1]["match"]["right"], 4444)
