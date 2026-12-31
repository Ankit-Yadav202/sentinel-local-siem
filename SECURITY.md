# Security Policy

## Reporting a vulnerability

Please do not publish an unpatched vulnerability, exploit details, credentials, or real security-event data in a public issue.

If GitHub private vulnerability reporting is enabled for this repository, use the repository's **Security → Advisories → Report a vulnerability** workflow. If private reporting is not enabled, contact the repository maintainer privately through their GitHub profile and include a concise impact description and reproducible steps that use only systems you own or are authorized to test.

Do not include live credentials, personal data, customer information, or production logs in a report. Redact sensitive values before sharing diagnostic output.

## Local deployment precautions

- Keep the generated `data/server-secret.txt`, telemetry state, `response_module/data/`, worker logs, and backups out of version control.
- Set `SIEM_INGEST_TOKEN` through the process environment. Never commit a real token.
- Remote syslog listeners are disabled and loopback-bound by default. Enable remote ingestion only after reviewing `docs/REMOTE_SYSLOG.md`, restricting the ports with host/network firewalls, and preferably configuring TCP/TLS with mutual TLS. UDP syslog does not authenticate senders.
- The HTTP API is loopback-only by default. `SIEM_INGEST_TOKEN` authenticates the local ingestion route but does not grant remote HTTP access.
- Collector checkpoints are fail-closed: preserve malformed checkpoint files and restore or explicitly replay after investigation. Invalid normalized events are retained in a rotated local quarantine file; protect that file as potentially sensitive security telemetry.
- The local audit hash chain is tamper-evident for ordinary record edits, but a privileged administrator who can rewrite the entire local database can recompute the chain. Export audit records to an independently administered, append-only destination for stronger assurance.
- Keep response execution in simulation mode while learning or testing. Enable live actions only on systems you own or are explicitly authorized to administer, with narrowly scoped targets and a recovery plan.
- Rotate any credential or token that may have been committed, uploaded to an untrusted location, or otherwise disclosed.


## Dependency security

- The repository includes Dependabot configuration for Python, npm and GitHub Actions dependencies.
- `.github/workflows/dependency-security.yml` runs `pip-audit` for Python requirements and `npm audit` for the locked frontend dependency tree on pushes, pull requests and a weekly schedule.
- Review dependency update PRs and CI results before merging. A clean audit is a point-in-time result, not a guarantee that a dependency is vulnerability-free.
- Keep the Vite development and preview servers bound to loopback. Do not use a network-exposed Vite dev server for untrusted clients.
