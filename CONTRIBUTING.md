# Contributing

Thank you for considering a contribution to Sentinel Local SIEM. Contributions should improve correctness, security, reliability, documentation, or usability without weakening the project's local security boundaries.

## Before starting

- Read the root [README](README.md), [architecture guide](docs/ARCHITECTURE.md), [development guide](docs/DEVELOPMENT.md), and [security policy](SECURITY.md).
- For substantial changes, open an issue or discussion first to describe the problem and proposed approach.
- Do not publish vulnerability details, credentials, real security-event data, or exploit material in a public issue. Follow `SECURITY.md` for private reporting.

## Development workflow

1. Fork the repository and create a focused branch from the default branch.
2. Set up the environment using `docs/DEVELOPMENT.md`.
3. Make the smallest change that solves the identified problem.
4. Add or update tests for behavior changes and regressions.
5. Update documentation when setup, configuration, behavior, security boundaries, or operator workflows change.
6. Run the relevant test and lint commands.
7. Review the final diff and remove generated files, credentials, local runtime state, backups, and unrelated edits.
8. Open a pull request with a clear description and validation summary.

Suggested branch names:

- `feature/<short-description>`
- `fix/<short-description>`
- `docs/<short-description>`
- `test/<short-description>`

## Coding expectations

### Python

- Follow the surrounding module's conventions and keep functions focused.
- Use clear names, type hints where useful, and explicit error handling.
- Validate data at trust boundaries, especially events, configuration, and action requests.
- Avoid shell execution. For subprocesses, use fixed executables and argument arrays, bounded timeouts, and controlled input.
- Keep retries bounded and distinguish transient failures from permanent invalid input.
- Do not silently discard data or acknowledge unpersisted events.

### Frontend

- Prefer focused, reusable React components and hooks.
- Keep API calls and presentation concerns separated where the existing structure permits.
- Preserve loopback-only development/preview defaults.
- Do not add credentials or sensitive values to frontend source; browser-delivered values are not secrets.
- Keep the package manifest and lockfile synchronized when dependencies change.

### Security and response behavior

- Preserve simulation as the default response mode.
- Never turn AI/model output or untrusted event data into executable shell/PowerShell commands.
- Keep response actions within the fixed catalogue, policy checks, target scopes, and approval workflow.
- Do not weaken authentication, CSRF protections, loopback middleware, TLS validation, or audit behavior to make tests pass.
- Tests must not change real user accounts, firewall rules, services, or processes on the developer's host.
- Remote syslog must remain opt-in and disabled/loopback-bound in the default configuration.

## Tests and validation

Use the test commands in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md). At minimum, run the test suite for the affected module. For changes crossing module boundaries, run the relevant integration tests as well.

In the pull request, include:

- What changed and why.
- Which modules or user workflows are affected.
- Commands/tests run and their results.
- Any checks not run and the reason.
- Any configuration or migration steps required from an operator.

Do not claim a check passed if it was not run. Do not mark a feature as implemented if it is only represented by a catalogue entry or placeholder.

## Commit messages

Use short, imperative commit subjects. A conventional-commit style is welcome:

```text
fix(collector): bound remote syslog clients
feat(detection): validate rule sequence conditions
docs: clarify local development setup
test(response): cover approval expiry
```

Keep each commit focused on one logical change where practical.

## Documentation and screenshots

Update the README or the relevant page under `docs/` when behavior changes. Screenshots must come from a running application and use synthetic or deliberately sanitized data. Follow [docs/SCREENSHOTS.md](docs/SCREENSHOTS.md); do not upload real user identities, hostnames, tokens, IP allowlists, event records, or response receipts.

## Contribution copyright and permissions

This repository currently has no open-source license. Submitting a pull request does not assign your copyright or grant a general license to use your contribution. Do not submit code, rules, documentation, or assets that you do not have permission to contribute. Before a contribution is merged or redistributed under terms beyond the permissions you have granted through the hosting platform, the maintainers must obtain any additional permission that is needed.

Third-party material must retain its applicable license and notices. See [the repository licensing notes](docs/LICENSING.md).
