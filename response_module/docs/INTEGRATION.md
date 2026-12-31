# Integration contract

The detector-to-response boundary is an alert contract. Ordinary normalized logs remain in `data/telemetry.json`; only detection alerts enter the response module and Ollama.

## Submit a detector alert

The website exposes an authenticated, CSRF-protected route for local operators:

```text
POST /api/alerts/submit
Content-Type: application/json
```

The JSON object must contain:

| Field | Contract |
|---|---|
| `alert_id` | Stable 1–128 character identifier used for idempotency |
| `timestamp` | ISO-8601 timestamp with timezone |
| `source` | Detector name |
| `rule_name` | Human-readable rule |
| `severity` | informational, low, medium, high, or critical |
| `message` | Bounded evidence description |
| `entities` | Observed typed values only (`ip`, `username`, `host_id`, `pid`, `process_start`, `file_path`, `service`, `domain`, `url`, `port`, `sha256`, `role`, `session_id`, `api_key_id`) |
| `metadata` | Optional bounded detector metadata; never put secrets or commands here |

A process running on the SIEM host may send raw events to `POST /api/ingest` with a bearer token configured as `SIEM_INGEST_TOKEN`; those events are normalized and evaluated by the detector. The default `LocalOnlyMiddleware` rejects non-loopback HTTP clients before the view runs, so the bearer token does not enable direct remote ingestion. Remote hosts should use the configured syslog listener or a separately deployed authenticated forwarder/VPN. The browser log ingest route is session/CSRF protected.

## Response flow

The delivery worker validates and writes the alert to the response JSON queue. The AI worker claims one alert at a time, builds bounded alert context, calls loopback Ollama, validates structured output, and creates allowlisted proposals. The executor never receives ordinary logs and never executes model-generated shell text. Manual proposals from the web **Response center** use the same policy, approval, receipt, verification, and rollback pipeline.

## Entity and host rules

Targets are taken only from typed alert entities and are rejected when ambiguous or missing. Live host actions require `host_id` to resolve to the configured `local-host` identity; detector evidence for another host cannot control this machine. Linux PID actions require exact process start identity and an executable scope. OS-account actions require an explicit account scope and protect the current operator and built-in/system accounts.

## Roles and authority

The Django layer has admin, analyst, and viewer roles. Analysts can submit and request actions; administrators approve requests from a different operator and change AI authority. A time-limited list in **Settings & access** may grant selected low-risk action codes to the AI when its self-reported confidence meets the configured threshold. Turning off AI cancels unstarted AI proposals and prevents new AI analysis.

## Local terminal integration

The same response core can be called by a trusted local Python process:

```python
from pathlib import Path
from app.runtime import ResponseSystem

response = ResponseSystem(Path('/absolute/path/to/response_module'))
# Authenticate a local operator, then use response.submit/process_one/actions.
```

For the complete supervised website use `python start.py run`. For response-only terminal work use `python -m app.main --project response_module ...`. Do not call adapters directly.

## Target adapters

The catalogue contains all 34 requested action IDs. Simulation exists for every code. Native live support is intentionally bounded to local-host providers: Linux nftables, Linux systemd/process/file operations, Linux OS accounts, and the fixed Windows account/firewall/service/process adapter. NET-03, NET-04, NET-07, END-03, IAM-04, and IAM-08 require a reviewed target-specific connector and fail clearly until configured.
