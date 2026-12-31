"""Test-only JSON adapter. Changes a disposable fixture file, never a real control.

DO NOT configure this as a production adapter: it intentionally has fixture semantics.
"""

import json
import os
import sys
from pathlib import Path

path = Path(sys.argv[1])
request = json.loads(sys.stdin.read(262144))
phase, action, receipt = request["phase"], request["action"], request["receipt"]
current = json.loads(path.read_text()) if path.exists() else None
desired = {"owner": action["id"], "target": action["target"]}
response = {"ok": True, "evidence": {"scope": "test_fixture_only"}}
if phase == "prepare":
    response["receipt"] = {"before": current, "after": desired}
elif phase == "execute":
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(receipt["after"]))
    os.replace(temporary, path)
elif phase == "verify":
    response["verified"] = current == receipt["after"]
elif phase == "rollback":
    if current != receipt["after"]:
        response["ok"] = False
    elif receipt["before"] is None:
        path.unlink()
    else:
        path.write_text(json.dumps(receipt["before"]))
elif phase == "verify_rollback":
    response["verified"] = current == receipt["before"]
else:
    response["ok"] = False
print(json.dumps(response))
