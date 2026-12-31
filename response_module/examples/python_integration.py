"""Existing backend integration example; no HTTP server is created here."""

import getpass
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))

from app.api.alerts import submit_alert
from app.runtime import ResponseSystem
from app.utils import read_json


def main():
    system = ResponseSystem(PROJECT)
    username = input("Existing operator username: ").strip()
    token = system.auth.login(username, getpass.getpass("Operator password: "))
    try:
        result = submit_alert(system, token, read_json(PROJECT / "examples/alert_bruteforce.json"))
        print(result)
        print("The separate worker terminal will analyze this queued alert.")
    finally:
        system.auth.logout(system.auth.authenticate(token))


if __name__ == "__main__":
    main()
