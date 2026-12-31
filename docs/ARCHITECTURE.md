# Architecture and runtime boundaries

Sentinel Local SIEM is a local-first application with separate collection, detection, presentation, analysis, and response responsibilities. The integrated runtime is coordinated by the top-level `start.py` launcher.

## System context

```mermaid
flowchart LR
    SRC[Local OS events, files, commands, structured feeds]
    REM[Optional remote syslog]
    COL[Collector and normalizers]
    STORE[(Local JSON telemetry)]
    DET[Detection engine]
    ALERT[Persisted alerts]
    RESP[Response module]
    OLLAMA[Optional local Ollama]
    POLICY[Policy and approval]
    ADAPTER[Fixed host adapters]
    AUDIT[(Response state and audit)]
    UI[React/Vite operator UI]
    API[Django API]

    SRC --> COL
    REM --> COL
    COL --> STORE
    STORE --> DET
    DET --> ALERT
    ALERT --> RESP
    RESP <--> OLLAMA
    RESP --> POLICY
    POLICY --> ADAPTER
    ADAPTER --> AUDIT
    UI <--> API
    API <--> STORE
    API <--> AUDIT
```

Remote syslog is opt-in and disabled/loopback-bound in the distributed configuration. The HTTP service is loopback-only by default.

## Runtime layers

| Layer | Location | Responsibility |
|---|---|---|
| Frontend | `.client/` | React/Vite operator interface; calls the Django API and does not execute host response actions itself |
| API/backend | `.server/api/`, `.server/siem_server/` | Django routes, authentication, role checks, CSRF protection, loopback-only HTTP boundary, and local orchestration |
| Collector | `.server/ids_realtime_integrated/collector/` | OS/file/command/network source adapters, parsing, normalization, persistence callbacks, and source lifecycle supervision |
| Detection | `.server/ids_realtime_integrated/engine/` | Deterministic custom-rule evaluation, Sigma support, correlation, and anomaly analysis |
| Parsers and rules | `.server/ids_realtime_integrated/parsers/`, `rules/`, `sigma_rules/` | Source-specific parsing and detection content |
| Response module | `response_module/` | Alert validation, local AI analysis, policy evaluation, approvals, fixed-argument adapters, verification, rollback checks, and audit records |
| Local data | `data/`, `response_module/data/` | Generated state, telemetry, checkpoints, quarantine, and logs; not source code and not for version control |

## Process topology

`python start.py run` supervises five processes:

1. `web` — Waitress hosting the Django WSGI application.
2. `detector` — integrated collector and detection worker.
3. `deliver` — transfers persisted alerts into the response workflow.
4. `ai` — optional local alert-analysis lane.
5. `execute` — controlled response execution lane; simulation is the default.

The launcher restarts failed workers with bounded exponential backoff. Worker logs are written under `data/runtime/`. Run one launcher per project directory; worker locks and shared state assume a single coordinated local deployment.

For debugging, individual processes can be started with `python start.py web`, `detector`, `deliver`, `ai`, or `execute`. The collector-focused standalone runner in `.server/ids_realtime_integrated/main.py` is retained for diagnostics/manual experiments; it is not the integrated Django runtime entry point and should not be started alongside another collector against the same live sources/data directory.

## Event processing sequence

```mermaid
sequenceDiagram
    participant S as Event source
    participant C as Collector
    participant N as Parser/normalizer
    participant T as Telemetry store
    participant D as Detection engine
    participant B as Response bridge
    participant R as Response module
    participant O as Local Ollama (optional)
    participant H as Operator/approval

    S->>C: Read event
    C->>N: Parse source record
    N->>T: Persist normalized event
    T-->>C: Acknowledge successful callback
    T->>D: Evaluate accepted event
    D->>T: Persist alert/checkpoint state
    T->>B: Deliver persisted alert
    B->>R: Send bounded structured alert
    opt Local AI enabled and available
        R->>O: Request structured analysis
        O-->>R: Explanation and allowlisted proposal
    end
    R->>H: Present proposal for policy/approval
    H-->>R: Approve, reject, or require review
    R->>R: Execute eligible fixed adapter and record result
```

The response module receives structured detection alerts, not the full ordinary normalized-log queue. The AI analyzer is optional. If Ollama is unavailable or its output fails schema/evidence validation, the alert remains available for human review.

## Event acknowledgement and recovery

- The collector writes normalized records to its JSONL output and forwards accepted events into the integrated telemetry workflow.
- Source offsets advance only after the event callback returns successfully.
- Transient JSON-store contention applies backpressure rather than acknowledging an uncommitted event.
- Permanent event validation errors are written to a rotated local quarantine before the callback acknowledges the record.
- If quarantine persistence fails, the failure is surfaced and the source is restarted; the offset is not advanced.
- Source failures are retried independently with bounded exponential backoff.
- A corrupt checkpoint fails closed. The application does not silently reset a checkpoint and skip earlier records.

## Persistence model

The integrated edition uses local JSON state rather than a separately managed database server:

- `data/telemetry.json` stores normalized telemetry, detector checkpoints, alerts, incidents, and detector audit entries.
- `response_module/data/response.json` stores response alerts, users, actions, approvals, notifications, reports, and response audit state.
- Collector JSONL output, checkpoints, worker logs, locks, snapshots, and quarantine data are local runtime artifacts.

The JSON stores use revision/digest envelopes, atomic replacement, a previous snapshot, and OS file locking. The response module's SQL-shaped state layer uses an in-memory constraint layer; it does not create a SQLite database file. Do not edit runtime stores while workers are running.

## Security boundaries

- The default Django middleware accepts loopback HTTP clients only. The optional bearer-token ingestion route is subject to the same middleware; the token does not enable remote HTTP access.
- The Vite development and preview servers bind to `127.0.0.1`.
- Remote syslog listeners are disabled and loopback-bound in the default configuration. Operators must explicitly opt in, choose the interface, apply firewall restrictions, and configure TCP/TLS/mutual TLS where appropriate.
- TCP syslog clients are bounded and connections have timeouts. UDP syslog does not authenticate senders.
- Live response is a separate, explicitly enabled execution lane with policy, approval, target-scope, and adapter checks.
- Model output cannot provide shell commands, change policy, select arbitrary hosts, or bypass the fixed action catalogue.
- The local audit hash chain detects ordinary record edits but is not a substitute for independently administered append-only audit storage.

## Technology boundaries

- Frontend: React 19, JavaScript/JSX, Vite, and Lucide React.
- HTTP service: Django 5.2 served by Waitress.
- Collector/detection: Python, PyYAML, pySigma, NumPy, and scikit-learn.
- Optional analysis: local Ollama using the configured `qwen3:4b` model.
- Persistence: locked JSON/JSONL files.

The Django project intentionally uses a dummy database backend; do not run migrations as part of normal setup.
