# Operations

## Worker topology

Run one launcher per project directory. It supervises a waitress WSGI process plus separate detector, delivery, AI, and executor processes. The worker lock prevents two copies of the same lane from operating concurrently. If a lane exits, its log is in `data/runtime/`; restart that lane after correcting the reported configuration or permission error.

The detector commits an accepted event before a collector checkpoint advances. Event fingerprints suppress replayed records. Detector snapshots are restored from `data/telemetry.json`; queued records are drained in event-time order so canonical JSON key ordering cannot create false late-arrival behavior.

## JSON retention and backup

`SIEM_LOG_LIMIT` defaults to 25,000 retained normalized events. The API rejects a batch before writing if it would exceed that limit. Archive or copy state only with the workers stopped. A JSON envelope contains a revision and digest; `.previous.json` is kept as the last successful snapshot. If a digest or schema is invalid, the process refuses to mutate the file and reports the error. Keep backups on a local, access-controlled disk.

## AI

Only persisted detector alerts are delivered to the response module. The context builder bounds alert evidence and related alert count; it never reads `data/telemetry.json` logs directly. The analyzer accepts loopback Ollama only, ignores proxies and redirects, uses bounded attempts/timeouts, and requires the structured response schema. Unavailable or invalid output creates a fallback analysis and keeps the original alert available for human review.

## Detection

Custom YAML rules, local Sigma rules, correlation, and the frozen anomaly baseline run in the detector process. The baseline command requires an analyst-reviewed JSONL file and `--confirm-clean`. Simulation baselines must be marked `simulation: true`. Rules are deterministic project signatures, not a claim of universal threat coverage.

## Response authority

Simulation is the initial mode. External actions require administrator approval unless a time-limited authority grant explicitly includes that action and the model confidence meets the configured threshold. Changing AI/response switches, scopes, mode, or grants increments a revision, writes an audit entry, and cancels unstarted AI proposals created under the previous authority. Already-started or uncertain external actions remain journaled for inspection and reconciliation.

Live mode is host-only. Linux actions call fixed utilities without a shell; account actions protect the current operator, built-in/system accounts, and the configured administrator scope. Windows actions call the fixed PowerShell adapter with JSON on stdin; alert data is never evaluated as PowerShell. Empty target scopes deny live actions.

`IAM-04` (generic session/token revocation), `IAM-08` (generic API-key revocation), and endpoint operations that have no safe native adapter return a controlled unavailable error until a reviewed target-specific connector is installed. The catalogue still exposes every requested action code and clearly reports provider availability.

## Recovery

Do not blindly retry an action recorded as `uncertain` or `rollback_uncertain`. Inspect the target and use the terminal response commands (`actions`, `reconcile`, or `resolve-failed`) as an administrator after the bounded adapter window. Reports distinguish requested, approved, started, succeeded, simulated, failed, and uncertain states.

## Worker and source recovery

The top-level launcher restarts failed workers with bounded exponential backoff (starting at one second and capped at 60 seconds). A worker that remains unstable should be investigated from its `data/runtime/<worker>.log` file rather than left to restart indefinitely. Within the collector, individual source failures are retried independently with the same bounded backoff. Permanent event-validation failures are written to the local rotated `data/collector/rejected-events.jsonl` quarantine before the source offset is acknowledged; storage contention is treated as backpressure.

A malformed collector checkpoint causes startup to fail closed. Do not delete the checkpoint automatically: preserve it for investigation and restore a verified copy or make an explicit replay decision.

## Ingestion network boundary

The default HTTP API middleware accepts loopback clients only. `POST /api/ingest` also requires `SIEM_INGEST_TOKEN`, but the token does not bypass the loopback restriction. Remote syslog listeners are disabled and loopback-bound by default. To receive remote sources, explicitly enable a listener and configure a reachable bind address. Prefer TCP/TLS with mutual TLS, and restrict the port to trusted senders with host/network firewalls. UDP syslog is unauthenticated and should be limited to trusted LAN/VPN environments. See `docs/REMOTE_SYSLOG.md`.
