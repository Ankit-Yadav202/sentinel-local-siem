# Integrated Log Collector and Detection Engine

This package contains the log-source adapters, parsers, normalization pipeline, detection rules, Sigma support, and collector tests used by Sentinel Local SIEM. In this repository it is started through the top-level Django worker and launcher; it is not distributed with the older `./start` / `./stop` shell launchers described by earlier versions of this document.

## Run the integrated application

From the repository root, build the frontend first (see the root `README.md`), then start the full application:

```bash
python start.py run
```

To run only the collection and detection worker in a separate terminal:

```bash
python start.py detector
```

The integrated detector loads this package's `config.yml`, custom YAML rules and Sigma rules. It sends normalized events into the application's local JSON telemetry store, after which the existing alert, AI-analysis, and response workflow continues. Use the root README for administrator initialization, ingestion, worker management, and backup instructions.

## Configuration

Edit `config.yml` to configure available telemetry sources, parser names, log types, network listeners, retention/rotation, and source-specific options. Sources set to `enabled: auto` are started only when the configured local command or file is available.

Configured source families include:

- Linux journald, authentication/syslog files, auditd and UFW logs.
- Suricata EVE JSON, dnsmasq, Apache and Nginx access logs.
- Optional application and endpoint JSONL feeds.
- UDP and TCP syslog listeners for remote appliances and hosts.
- A Windows Security-event forwarder entry, which should be validated on the target Windows host before enabling.

A collector cannot generate telemetry that the operating system or sensor does not produce. For example, flow/DNS/IDS visibility requires an appropriate network sensor; application detections require the application to export events; and Windows detections require the relevant Windows event source.

## Network listener security

The distributed configuration disables UDP `127.0.0.1:5514` and TCP `127.0.0.1:5515` by default. Remote devices cannot connect until an operator explicitly enables a listener and selects a reachable bind address. See `docs/REMOTE_SYSLOG.md` for the recommended TCP/TLS mutual-authentication setup and the restrictions required for UDP. UDP syslog does not authenticate senders. TCP connections are capped by `max_clients` (default 32), use an idle timeout, and are served by a bounded worker pool. TCP/TLS is supported when `tls: true` and valid `certfile` / `keyfile` paths are configured. For mutual TLS, set `require_client_cert: true` and configure `client_ca_file`. TLS remains disabled in the local-only sample configuration.

The HTTP `POST /api/ingest` route requires the `SIEM_INGEST_TOKEN` bearer token but is also restricted to loopback connections by `LocalOnlyMiddleware`. The token does not enable direct remote HTTP access. Use syslog or a trusted local forwarder/VPN for remote sources. Set the token through the process environment; never commit it or paste a real token into source files, logs, or screenshots.

## Rules and validation

Custom detection rules live under `rules/`; Sigma rules live under `sigma_rules/`. Keep detection logic in the rule/engine layers and feed those layers normalized events rather than adding application business logic to parsers.

Run the collector tests from the collector package directory with the project dependencies installed:

```bash
cd .server/ids_realtime_integrated
python -m unittest discover -s tests -p 'test_*.py' -v
```

The older standalone runner remains available for collector-focused diagnostics and manual experiments. From this directory, run `python main.py --check`. It is not the integrated application's production entry point and does not start the Django-backed application pipeline.

For the integrated application, `python start.py detector` from the repository root remains the supported runtime entry point. Source workers are supervised with bounded exponential retry; inspect the worker health status and `data/runtime/` logs when a source remains unavailable. Invalid normalized events are written to the local, rotated `data/collector/rejected-events.jsonl` quarantine before their source checkpoint advances. Transient storage contention applies backpressure instead of acknowledging an event.

If a checkpoint file is malformed or corrupt, the collector now fails closed instead of silently replacing it with an empty checkpoint and starting at the end of the source file. Stop workers, preserve the invalid checkpoint for investigation, and restore a verified copy or move it aside only after deciding whether replaying the source from its beginning is safe.
