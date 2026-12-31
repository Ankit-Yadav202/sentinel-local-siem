"""Loopback-only Ollama client with no proxy, redirects or internet fallback."""

import http.client
import json
import socket
from urllib.parse import urlsplit

from app.ai.action_parser import ANALYSIS_SCHEMA, parse_analysis
from app.ai.context_builder import build_context
from app.errors import UnavailableError, ValidationError
from app.utils import canonical, strict_json


class Analyzer:
    def __init__(self, settings):
        self.settings = settings

    def request(self, path, body=None):
        url = urlsplit(self.settings["ollama_url"])
        host = "127.0.0.1" if url.hostname == "localhost" else url.hostname
        conn = http.client.HTTPConnection(host, url.port or 80, timeout=self.settings["ollama_timeout_seconds"])
        try:
            conn.request("POST" if body is not None else "GET", path,
                         body=canonical(body).encode() if body is not None else None,
                         headers={"Content-Type": "application/json"})
            response = conn.getresponse()
            data = response.read(262145)
            if response.status != 200:
                raise UnavailableError(f"Ollama returned HTTP {response.status}; check model availability")
            if len(data) > 262144:
                raise UnavailableError("Ollama response exceeded the size limit")
            return strict_json(data.decode(), 262144)
        except (OSError, socket.timeout, http.client.HTTPException, UnicodeError) as exc:
            raise UnavailableError("Local Ollama is unavailable or timed out") from exc
        finally:
            conn.close()

    def analyze(self, alert, related):
        errors = []
        for _ in range(self.settings["ollama_attempts"]):
            try:
                result = self.request("/api/chat", {
                    "model": self.settings["ollama_model"], "messages": build_context(alert, related),
                    "stream": False, "think": False, "format": ANALYSIS_SCHEMA,
                    "options": {"temperature": 0, "num_ctx": 8192, "num_predict": 1800}, "keep_alive": "10m"
                })
                if not isinstance(result, dict) or result.get("done") is not True:
                    raise ValidationError("Incomplete Ollama response")
                if result.get("done_reason") == "length":
                    raise ValidationError("Ollama output was truncated")
                return parse_analysis(result["message"]["content"], alert, related)
            except (UnavailableError, ValidationError, KeyError, TypeError) as exc:
                errors.append(type(exc).__name__)
        raise UnavailableError("AI analysis failed after bounded attempts: " + ", ".join(errors))

    def health(self):
        result = self.request("/api/tags")
        names = [m.get("name") for m in result.get("models", [])]
        return {"reachable": True, "model": self.settings["ollama_model"],
                "model_available": self.settings["ollama_model"] in names}
