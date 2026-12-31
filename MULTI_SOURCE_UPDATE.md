# Multi-source SIEM update

This release preserves the existing React frontend, Django backend, detection engine, local AI workflow, response module and JSON storage.

## Added

- Native UDP syslog listener: opt-in, loopback-bound by default (`127.0.0.1:5514`).
- Native TCP syslog listener: opt-in, loopback-bound by default (`127.0.0.1:5515`).
- RFC 3164-style and RFC 5424-style syslog parsing.
- TCP newline framing and RFC 6587 octet-counted framing.
- Optional TCP/TLS syslog support through `tls`, `certfile`, and `keyfile` configuration.
- Network sources are platform-neutral, so a Windows SIEM host can receive Linux/firewall/router/switch/IDS logs.
- Existing authenticated HTTP JSON ingestion now accepts `X-SIEM-Source` for remote source identity.
- Source health records state, bytes, clients, last sender IP, listener details, errors and event counts.

## Existing sources retained

Windows Event Logs, Linux journald/auth/syslog/auditd, UFW, Suricata EVE, dnsmasq, Apache, Nginx, generic JSON/JSONL and EDR JSONL remain in the same collector/normalizer/detection pipeline.

## Test

```text
python -m compileall -q .server response_module
python .server/ids_realtime_integrated/main.py --check
python examples/test_syslog.py
```

Before using the sample sender, explicitly enable `syslog_udp` and `syslog_tcp` in `.server/ids_realtime_integrated/config.yml` and restart the collector. Keep loopback binding for local tests. For remote senders, follow `docs/REMOTE_SYSLOG.md`.
