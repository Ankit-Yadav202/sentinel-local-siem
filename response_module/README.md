# Response module

This is the Python response core used by the Sentinel Local Django service. It keeps the original action lifecycle and 34-code catalogue while the integrated edition stores authoritative state in `data/response.json`. The browser and terminal call the same authentication, policy, approval, execution, verification, rollback, and audit code.

## What the module does

- Validates a strict alert contract and bounds model context.
- Calls loopback Ollama `qwen3:4b` with structured output when available.
- Converts model recommendations into the fixed action catalogue; model text cannot create commands.
- Records AI and manual proposals with request-key idempotency, resource locks, approval expiry, receipts, verification, rollback checks, and a hash-linked audit trail.
- Supports simulation and local-host live adapters. Missing target-specific integrations fail clearly.
- Retains notifications, incident records, IOC records, reports, and operator sessions locally.

## JSON persistence

The public persistence file is `data/response.json`. `app/storage/json_file.py` performs atomic replacement, keeps a previous snapshot, validates a SHA-256 envelope, and uses an OS lock for concurrent terminals. `app/storage/json_database.py` loads the existing SQL-shaped state machine into a short-lived in-memory connection only; it never creates a SQLite file. The JSON snapshot is written only after a successful transaction.

The response module must be run from its project root or through the integrated `start.py` launcher. Stop workers before copying a backup.

## Terminal use

The integrated project normally starts with `python start.py init` and `python start.py run`. For direct response-only work:

```text
python -m app.main --project response_module init
python -m app.main --project response_module --user admin login
python -m app.main --project response_module --user admin catalog
python -m app.main --project response_module --user admin doctor
```

The complete terminal command reference remains in `START_HERE.md`.

## Boundaries

The response module receives structured alerts, never the full telemetry store. Live target-system actions are host-bound and require configured scopes and approval unless an explicit time-limited authority grant applies. The default is simulation. Native Windows operations use the integrated fixed PowerShell adapter; Linux account operations use fixed system utilities. IAM session/API-key revocation and endpoint operations without a safe native adapter return an unavailable error until a reviewed connector is supplied.
