import socket
import threading
import time
import unittest

from collector.sources import LineSource


class SourceLimitTests(unittest.TestCase):
    def test_tcp_source_rejects_connections_above_limit(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()

        stop = threading.Event()
        source = LineSource({"name": "test_tcp", "type": "network", "protocol": "tcp",
                             "parser": "syslog", "log_type": "network", "max_clients": 1,
                             "idle_timeout_seconds": 2, "client_timeout_seconds": 0.1,
                             "max_message_bytes": 4096}, lambda *_: None, stop, None)
        thread = threading.Thread(target=source._network_tcp, args=("127.0.0.1", port), daemon=True)
        thread.start()
        first = second = None
        try:
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and source.stats.state != "running":
                time.sleep(0.02)
            first = socket.create_connection(("127.0.0.1", port), timeout=2)
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline and source.stats.clients < 1:
                time.sleep(0.02)
            second = socket.create_connection(("127.0.0.1", port), timeout=2)
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline and source.stats.errors < 1:
                time.sleep(0.02)
            self.assertEqual(source.stats.clients, 1)
            self.assertGreaterEqual(source.stats.errors, 1)
            self.assertIn("client limit", source.stats.detail)
        finally:
            stop.set()
            for conn in (first, second):
                if conn:
                    conn.close()
            thread.join(timeout=4)
        self.assertFalse(thread.is_alive())


if __name__ == "__main__":
    unittest.main()
