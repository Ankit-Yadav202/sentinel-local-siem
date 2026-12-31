# Response operations

The response module is integrated into Sentinel Local. Run `python start.py init` and `python start.py run` from the project root. The browser and terminal commands operate on the same `response_module/data/response.json` journal.

The default mode is simulation. External actions use deterministic policy, a separate administrator approval, an execution receipt, and independent verification. The live executor must be started explicitly with `python start.py execute --live`; it only calls fixed local adapters and never runs model text as a command.

Back up after stopping workers with `python start.py backup backups/response.json`. The backup is an atomic JSON snapshot; preserve configuration and both JSON stores together for a complete local case record. Do not blindly retry `uncertain` or `rollback_uncertain` actions. Inspect and reconcile them from the terminal after the bounded adapter window.
