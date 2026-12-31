"""Optional real-qwen3:4b integration check in an isolated simulation project."""

import json
import secrets
import shutil
import sys
import tempfile
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

from app.errors import SIEMError, UnavailableError
from app.runtime import ResponseSystem
from app.utils import read_json


def main():
    with tempfile.TemporaryDirectory(prefix="siem-ollama-smoke-") as folder:
        root = Path(folder)
        shutil.copytree(PROJECT / "config", root / "config")
        path = root / "config/settings.json"
        settings = read_json(path)
        settings["mode"] = "simulation"
        path.write_text(json.dumps(settings))
        system = ResponseSystem(root)
        health = system.analyzer.health()
        if not health["model_available"]:
            raise UnavailableError("qwen3:4b is not downloaded; run ollama pull qwen3:4b while online")
        secret = secrets.token_urlsafe(30)
        system.auth.bootstrap("smoke-admin", secret)
        actor = system.auth.authenticate(system.auth.login("smoke-admin", secret))
        system.submit(actor, read_json(PROJECT / "examples/alert_bruteforce.json"))
        result = system.tick(actor)
        analysis = result["analysis"]
        if not analysis or analysis.get("analysis", {}).get("source") != "ollama":
            raise UnavailableError("Real model did not produce a valid analysis: " + json.dumps(result))
        for approval in system.db.rows("SELECT id FROM approvals WHERE status='pending'"):
            system.approvals.decide(actor, approval["id"], True, "Approved only inside temporary simulation project")
        executed = system.tick(actor)
        print(json.dumps({"real_ollama": True, "mode": "simulation", "analysis": analysis,
                          "execution": executed["completed"], "audit": system.db.verify_audit()}, indent=2))


if __name__ == "__main__":
    try:
        main()
    except SIEMError as error:
        print(json.dumps({"real_ollama": False, "error": str(error)}))
        raise SystemExit(1)
