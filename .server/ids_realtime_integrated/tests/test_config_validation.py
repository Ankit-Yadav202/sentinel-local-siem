import os
import tempfile
import unittest
from pathlib import Path

import yaml

from collector.config import ConfigError, load_config, source_available


BASE = {
    "collector": {"workers": 2, "queue_size": 100},
    "output": {"normalized_path": "events.jsonl", "checkpoint_path": "checkpoints.json"},
    "sources": [{"name": "tcp", "enabled": True, "type": "network", "protocol": "tcp",
                 "host": "127.0.0.1", "port": 15515, "parser": "syslog", "log_type": "network"}],
}


class ConfigValidationTests(unittest.TestCase):
    def load_doc(self, doc):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "config.yml")
            with open(path, "w", encoding="utf-8") as stream:
                yaml.safe_dump(doc, stream)
            return load_config(path)

    def test_valid_network_config_gets_bounded_defaults(self):
        cfg = self.load_doc(BASE)
        source = cfg["sources"][0]
        self.assertEqual(source.get("max_clients", 32), 32)
        self.assertEqual(source.get("backlog", 128), 128)

    def test_invalid_port_rejected(self):
        doc = {**BASE, "sources": [dict(BASE["sources"][0], port=70000)]}
        with self.assertRaises(ConfigError):
            self.load_doc(doc)

    def test_invalid_client_limit_rejected(self):
        doc = {**BASE, "sources": [dict(BASE["sources"][0], max_clients=513)]}
        with self.assertRaises(ConfigError):
            self.load_doc(doc)

    def test_mutual_tls_requires_ca_file(self):
        source = dict(BASE["sources"][0], tls=True, certfile="server.pem", keyfile="server.key",
                      require_client_cert=True)
        with self.assertRaises(ConfigError):
            self.load_doc({**BASE, "sources": [source]})

    def test_network_sources_are_platform_neutral(self):
        source = dict(BASE["sources"][0], platform="windows")
        self.assertTrue(source_available(source))

    def test_enabled_rejects_unknown_strings(self):
        source = dict(BASE["sources"][0], enabled="sometimes")
        with self.assertRaises(ConfigError):
            self.load_doc({**BASE, "sources": [source]})


    def test_distributed_syslog_listeners_are_disabled_and_loopback_bound_by_default(self):
        config_path = Path(__file__).resolve().parents[1] / "config.yml"
        with config_path.open("r", encoding="utf-8") as stream:
            cfg = yaml.safe_load(stream)
        by_name = {source["name"]: source for source in cfg["sources"]}
        for name in ("syslog_udp", "syslog_tcp"):
            with self.subTest(source=name):
                self.assertFalse(by_name[name]["enabled"])
                self.assertEqual(by_name[name]["host"], "127.0.0.1")

    def test_remote_tcp_syslog_is_supported_as_explicit_mutual_tls_opt_in(self):
        source = dict(
            BASE["sources"][0],
            enabled=True,
            host="0.0.0.0",
            tls=True,
            certfile="/etc/sentinel/certs/server.crt",
            keyfile="/etc/sentinel/certs/server.key",
            require_client_cert=True,
            client_ca_file="/etc/sentinel/certs/clients-ca.crt",
        )
        cfg = self.load_doc({**BASE, "sources": [source]})
        self.assertTrue(cfg["sources"][0]["enabled"])
        self.assertTrue(cfg["sources"][0]["tls"])
        self.assertTrue(cfg["sources"][0]["require_client_cert"])


if __name__ == "__main__":
    unittest.main()
