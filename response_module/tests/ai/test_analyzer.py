import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.ai.action_parser import parse_analysis
from app.ai.analyzer import Analyzer
from app.errors import UnavailableError, ValidationError
from app.models.alert import Alert
from tests.support import BaseCase, alert


def response():
    return {"summary": "Authentication failures need review", "severity": "high", "confidence": 0.93,
            "actions": [{"code": "NET-01", "target": "192.0.2.45", "parameters": {}, "reason": "Source in evidence"}]}


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.alert = Alert.parse(alert()).to_dict()

    def test_valid_response(self):
        self.assertEqual(parse_analysis(json.dumps(response()), self.alert)["source"], "ollama")

    def test_rejects_hallucinated_target(self):
        raw = response()
        raw["actions"][0]["target"] = "192.0.2.99"
        with self.assertRaises(ValidationError):
            parse_analysis(json.dumps(raw), self.alert)

    def test_rejects_shell_action(self):
        raw = response()
        raw["actions"][0]["code"] = "execute_shell"
        with self.assertRaises(ValidationError):
            parse_analysis(json.dumps(raw), self.alert)

    def test_rejects_markdown_wrapped_output(self):
        with self.assertRaises(ValidationError):
            parse_analysis("```json\n" + json.dumps(response()) + "\n```", self.alert)

    def test_rejects_nan_confidence(self):
        raw = response()
        raw["confidence"] = float("nan")
        with self.assertRaises(ValidationError):
            parse_analysis(json.dumps(raw), self.alert)

    def test_rejects_extra_ai_parameters(self):
        raw = response()
        raw["actions"][0]["parameters"] = {"shell": "anything"}
        with self.assertRaises(ValidationError):
            parse_analysis(json.dumps(raw), self.alert)

    def test_rejects_more_than_six_actions(self):
        raw = response()
        raw["actions"] *= 7
        with self.assertRaises(ValidationError):
            parse_analysis(json.dumps(raw), self.alert)

    def test_rejects_invented_process_start(self):
        raw = response()
        raw["actions"] = [{"code": "END-01", "target": 45678,
                           "parameters": {"process_start": "wrong"}, "reason": "test"}]
        with self.assertRaises(ValidationError):
            parse_analysis(json.dumps(raw), self.alert)


class HTTPTests(BaseCase):
    def setUp(self):
        super().setUp()
        self.requests = []
        self.status_code = 200
        self.body = {"done": True, "done_reason": "stop", "message": {"content": json.dumps(response())}}
        test = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                test.requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(test.status_code)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(test.body).encode())

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.system.settings.values["ollama_url"] = f"http://127.0.0.1:{self.server.server_port}"
        self.client = Analyzer(self.system.settings)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        super().tearDown()

    def test_real_http_protocol_against_mock_ollama(self):
        result = self.client.analyze(Alert.parse(alert()).to_dict(), [])
        self.assertEqual(result["source"], "ollama")
        sent = self.requests[0]
        self.assertEqual(sent["model"], "qwen3:4b")
        self.assertFalse(sent["stream"])
        self.assertFalse(sent["think"])
        self.assertEqual(sent["format"]["type"], "object")

    def test_http_error_retries_are_bounded(self):
        self.status_code = 404
        with self.assertRaises(UnavailableError):
            self.client.analyze(Alert.parse(alert()).to_dict(), [])
        self.assertEqual(len(self.requests), 2)

    def test_redirect_is_not_followed(self):
        self.status_code = 302
        with self.assertRaises(UnavailableError):
            self.client.analyze(Alert.parse(alert()).to_dict(), [])

    def test_bad_model_json_falls_back_in_worker(self):
        self.body["message"]["content"] = "not JSON"
        self.system.analyzer = self.client
        self.system.tick(self.analyst)
        self.assertEqual(self.system.logs.get("test-001")["analysis"]["source"], "fallback")

    def test_truncated_model_output_rejected(self):
        self.body["done_reason"] = "length"
        with self.assertRaises(UnavailableError):
            self.client.analyze(Alert.parse(alert()).to_dict(), [])
