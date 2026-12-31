# Screenshot capture guide

The current source archive does not include application screenshots. This document describes a repeatable, safe process for capturing genuine screenshots after the application has been installed and started locally.

Do not use mockups or generated interface images as evidence of the running application. Capture the actual UI from a local session using synthetic or intentionally sanitized data.

## Before capturing

1. Follow the root [README](../README.md) to install dependencies, build the frontend, initialize a local administrator, and start the application.
2. Use only the example events in `examples/` or other synthetic test data.
3. Do not use real security telemetry, personal accounts, production hostnames, private IP allowlists, credentials, access tokens, certificates, or real incident records.
4. Confirm that no terminal, browser address bar, password manager, notification, or desktop panel exposes sensitive information.
5. Keep the application in simulation mode. Do not trigger live response actions for screenshot capture.

## Recommended screenshots

Capture only views that actually render in the current application. Suggested filenames and subjects:

| Filename | Suggested view | What it should demonstrate |
|---|---|---|
| `overview.png` | Main dashboard/overview | Overall local SIEM interface and navigation |
| `normalized-logs.png` | Normalized logs | Synthetic event records and available filters |
| `alerts.png` | Alerts or incident view | Detection alerts generated from synthetic events |
| `response-center.png` | Response center | Action lifecycle and simulation state without executing a live action |
| `ai-analyst.png` | AI analyst | A locally generated explanation, if Ollama is configured and available |
| `settings-access.png` | Settings and access | Simulation mode and scope controls with all sensitive values hidden |

If a named view is unavailable in the current build, do not fabricate it or imply that it exists. Omit that screenshot and update this guide if the interface changes.

## Save locations

Create the directory below and place only reviewed screenshots in it:

```text
docs/
└── assets/
    └── screenshots/
        ├── overview.png
        ├── normalized-logs.png
        ├── alerts.png
        ├── response-center.png
        ├── ai-analyst.png
        └── settings-access.png
```

Use PNG for crisp UI text. Crop browser chrome if it does not add useful context. Keep images readable at the width GitHub displays them. Do not add giant uncompressed desktop captures when a focused crop communicates the feature more clearly.

## Review before committing

- Inspect every screenshot at full resolution.
- Blur or remove usernames, email addresses, hostnames, tokens, certificate paths, IPs that identify private infrastructure, event payloads, and operator/action details that should remain private.
- Verify all visible events and identities are synthetic.
- Verify no screenshot demonstrates an action being executed against an unauthorized or real target.
- Ensure the image matches the current code and README claims.

After screenshots are added, link them from the README using relative paths. Remove references to any image that is not present in the repository.
