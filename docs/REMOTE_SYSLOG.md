# Remote syslog ingestion

## Safe defaults

A fresh Sentinel Local SIEM installation does **not** expose a remote syslog listener.
The sample `syslog_udp` and `syslog_tcp` sources are both `enabled: false` and bind
to `127.0.0.1`. This keeps unauthenticated network ports closed until an operator
explicitly enables a listener. The HTTP ingestion API remains loopback-only.

For local testing, enable one or both sample sources while keeping `host: 127.0.0.1`,
then restart the collector. The example sender uses UDP 5514 and TCP 5515.

## Recommended remote configuration: TCP with mutual TLS

1. Obtain a server certificate and private key for the SIEM host, plus a CA certificate
   used to validate client certificates. Use a trusted internal PKI or certificates
   issued specifically for your lab.
2. Store private keys outside the repository in an access-controlled directory. Do not
   commit certificates containing private keys, CA private keys, or local certificate
   stores.
3. Edit `.server/ids_realtime_integrated/config.yml` and change the `syslog_tcp` source
   to the following pattern, substituting the real certificate paths:

```yaml
- name: syslog_tcp
  enabled: true
  type: network
  protocol: tcp
  host: 0.0.0.0
  port: 5515
  parser: syslog
  log_type: network
  max_message_bytes: 1048576
  backlog: 128
  max_clients: 32
  idle_timeout_seconds: 300
  client_timeout_seconds: 1
  handshake_timeout_seconds: 5
  tls: true
  certfile: /etc/sentinel/certs/syslog-server.crt
  keyfile: /etc/sentinel/certs/syslog-server.key
  require_client_cert: true
  client_ca_file: /etc/sentinel/certs/syslog-clients-ca.crt
```

4. Restrict inbound TCP 5515 at the host and network firewalls to the sending systems
   or trusted subnets. Do not expose it directly to the public internet.
5. Configure each sender with the SIEM server certificate/CA and its own client
   certificate and private key. Keep client private keys on the sender host only.
6. Restart the collector and verify the source health status and test event receipt.

The listener enforces TLS 1.2 or newer and supports optional mutual TLS. `require_client_cert: true` requires
`tls: true` and a valid `client_ca_file`. The certificate and key paths are read from
the local machine; their contents are not stored in this repository.

## UDP syslog (trusted network only)

UDP syslog has no built-in sender authentication or transport encryption. Use it only
on a tightly controlled LAN or VPN when the sender network is trusted. To opt in, set
`syslog_udp.enabled: true` and change its host to the required interface (for example,
`0.0.0.0` to listen on all interfaces). Restrict UDP 5514 with host/network firewall
allowlists. Treat received UDP events as untrusted input and do not use them as sole
evidence for high-impact response actions.

## Troubleshooting and verification

- A listener will not start while its `enabled` value is `false`.
- `127.0.0.1` accepts local senders only. Set a deliberate interface address or
  `0.0.0.0` only when remote ingestion is intended and firewalling is in place.
- TCP TLS startup requires readable `certfile` and `keyfile` paths. Mutual TLS also
  requires a readable `client_ca_file`.
- Keep `max_clients`, message-size limits and timeouts bounded.
- `POST /api/ingest` is still loopback-only by default; the bearer token does not enable
  direct remote HTTP access.
