# Sentinel Local SIEM

Sentinel Local SIEM is a security monitoring platform that runs on your own machine. It collects logs from several sources, detects suspicious activity, and uses a local AI model to explain alerts and suggest responses. Each suggested response is checked against security policies before it can run. Data is stored in local JSON files, so the app needs no external AI service and no database server.

The main goal is to cut down on manual investigation, speed up incident response, and offer AI-assisted monitoring without an external AI API or a database server.

## Why it exists

Monitoring tools produce a lot of alerts, and analysts have to investigate and prioritize each one by hand. Sentinel Local SIEM handles event processing, AI-assisted investigation, and response in one workflow.

The workflow has seven steps:

1. Collect logs from multiple sources.
2. Normalize events into a common structure.
3. Detect suspicious activity with detection rules, Sigma rules, and anomaly detection.
4. Send relevant alerts to the local AI analyst.
5. Analyze the events and propose response actions.
6. Check the proposed actions against security policies and approval requirements.
7. Run the authorized actions and keep an audit record.

## Features

### Log collection

- Collect events from Windows and Linux systems.
- Support syslog-based collection.
- Process web server, firewall, and other supported sources.
- Normalize different log formats into one event schema.

### Detection and analysis

- Rule-based detection.
- Sigma rule support.
- Anomaly detection with machine learning.
- Event correlation and alert generation.
- Severity classification and alert prioritization.

### Local AI analyst

- Works with local models through Ollama.
- Analyzes alerts and the event evidence behind them.
- Explains suspicious activity and its possible impact.
- Recommends response actions.

### Automated response

- Uses predefined response actions.
- Validates actions against policy.
- Requires administrator approval for restricted operations.
- Offers simulation mode and controlled live execution.
- Records results and verification information.
- Keeps response audit records.

### Local-first design

- Runs its components on the local machine.
- Stores data in local JSON files.
- Needs no dedicated database server.
- Runs AI inference locally, without an external AI API.

## Technology stack

| Component | Technologies |
|---|---|
| Frontend | React, JavaScript, Vite, CSS |
| Backend | Python, Django |
| AI integration | Ollama, Qwen3 |
| Detection | Custom rules, Sigma, Scikit-learn |
| Log processing | Python, JSON, JSONL |
| Storage | Local JSON-based persistence |
| Security | Authentication, RBAC, approval policies |
| Testing | Pytest, frontend security tests |

## System architecture

```mermaid
flowchart TD
    A[Windows Logs]
    B[Linux Logs]
    C[Syslog / Firewall / Web Server]

    A --> D[Multi-Source Collector]
    B --> D
    C --> D

    D --> E[Event Normalization]
    E --> F[Local Event Storage]

    F --> G[Detection Engine]
    G --> H[Security Alerts]

    H --> I[Local AI Analyst - Ollama]
    I --> J[Threat Analysis & Response Recommendation]

    J --> K[Policy Validation]
    K --> L{Approval Required?}

    L -->|Yes| M[Administrator Approval]
    L -->|No| N[Authorized Execution]

    M --> N
    N --> O[Response Executor]
    O --> P[Verification & Audit Records]

    H --> Q[React Dashboard]
    P --> Q
```

## Local AI integration

The AI analyst runs locally through Ollama. Unlike systems that depend on cloud AI services, this project does its AI inference on your machine.

The analyst receives alert information and the supporting evidence so it can:

- Understand suspicious events.
- Explain possible attack activity.
- Assess the context and severity of an alert.
- Recommend suitable response actions.
- Help an operator investigate.

The AI's recommendations are not run as commands. Each proposed action has to pass the application's validation, authorization, and approval controls first.

Example workflow:

```text
Security Alert Generated
        |
        v
Local AI Analysis
        |
        v
Threat Explanation
        |
        v
Recommended Response
        |
        v
Policy Validation
        |
        v
Administrator Approval
        |
        v
Action Execution
        |
        v
Execution Verification
```

## Installation

### Prerequisites

- Python 3.11–3.13
- Node.js (compatible with the Vite 8 toolchain)
- npm
- Git
- Ollama (optional, for local AI features)

### 1. Clone the repository

```bash
git clone https://github.com/Ankit-Yadav202/sentinel-local-siem.git
cd sentinel-local-siem
```

### 2. Set up the Python environment

Windows:

```powershell
python -m venv .venv
.venv\Scripts\activate
```

Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install the backend dependencies

```bash
pip install -r .server/requirements.txt
```

For the response module, install its dependencies as described in `response_module/README.md`.

### 4. Install and build the frontend

```bash
npm --prefix .client ci
npm --prefix .client run build
```

### 5. Set up local AI (optional)

Install Ollama and pull the configured model:

```bash
ollama pull qwen3:4b
```

Make sure the Ollama service is running and the application's AI configuration points to that model. The core collection and detection workflow works without AI.

### 6. Start the application

```bash
python start.py
```

For full setup, configuration, and run instructions, see `docs/DEVELOPMENT.md` and `docs/OPERATIONS.md`.

## Project structure

```text
sentinel-local-siem/
│
├── .client/
│   ├── src/
│   ├── tests/
│   ├── package.json
│   └── vite.config.js
│
├── .server/
│   ├── api/
│   ├── siem_server/
│   ├── ids_realtime_integrated/
│   │   ├── collector/
│   │   ├── engine/
│   │   ├── parsers/
│   │   ├── rules/
│   │   └── sigma_rules/
│   └── requirements.txt
│
├── response_module/
│   ├── app/
│   │   ├── actions/
│   │   ├── ai/
│   │   ├── detection/
│   │   ├── response/
│   │   ├── security/
│   │   └── storage/
│   ├── config/
│   └── tests/
│
├── docs/
│   ├── ARCHITECTURE.md
│   ├── DEVELOPMENT.md
│   ├── OPERATIONS.md
│   ├── REMOTE_SYSLOG.md
│   └── VALIDATION.md
│
├── examples/
├── tests/
├── .github/
├── README.md
├── SECURITY.md
├── CONTRIBUTING.md
└── start.py
```

## Testing

The project has automated tests for its main components. Run them as described in `docs/DEVELOPMENT.md`.

The tests cover:

- Log normalization and collection.
- Detection rules and their validation.
- Collector supervision and checkpoint handling.
- Authentication and API security.
- AI-assisted response workflows.
- Response execution and approval controls.
- Frontend security configuration.

`docs/VALIDATION.md` lists the recorded results and the environment-specific limits.

## Security considerations

- Application access is limited to localhost by default.
- Authentication and role-based authorization.
- CSRF protection for browser-based operations.
- Policy-controlled response execution.
- Administrator approval for restricted operations.
- Simulation mode is the default response setting.
- Remote syslog ingestion is opt-in.
- TLS configuration for secured remote TCP syslog connections.

Read [SECURITY.md](SECURITY.md) before you deploy the application. To report a vulnerability, follow the disclosure steps in that document.

## Current limitations

- Detection accuracy depends on the configured rules, the available logs, and event quality.
- AI recommendations depend on the selected local model and the evidence available to it.
- Live response capabilities depend on operating system adapters and permissions.
- Some response operations may be available only in simulation mode.
- Local JSON persistence is designed for this project's local deployment. It is not a verified high-availability production setup.

## Future improvements

- Broader detection coverage for more attack techniques.
- Better AI-assisted investigation and alert correlation.
- More operating system response adapters.
- Richer dashboard analytics and incident visualization.
- More automated integration and end-to-end tests.
- Stronger centralized monitoring and audit capabilities.

## Documentation

| Document | Description |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | System architecture and component workflow |
| [Development guide](docs/DEVELOPMENT.md) | Developer installation and setup |
| [Operations guide](docs/OPERATIONS.md) | Running the application |
| [Remote syslog](docs/REMOTE_SYSLOG.md) | Secure remote log ingestion |
| [Validation](docs/VALIDATION.md) | Test and validation records |
| [Security policy](SECURITY.md) | Security practices and vulnerability reporting |
| [Contributing](CONTRIBUTING.md) | Contribution guidelines |

## Author

**Ankit Yadav**

B.Tech, Computer Science Engineering

GitHub: [Ankit-Yadav202](https://github.com/Ankit-Yadav202)

---

**Licensing:** This repository currently has no open-source license. All rights are reserved by the applicable copyright holders. Third-party components remain subject to their respective licenses.
