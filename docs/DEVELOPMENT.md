# Development guide

This guide describes a local developer workflow for Sentinel Local SIEM. Run commands from the repository root unless a step explicitly changes directories.

## Prerequisites

- Python 3.11–3.13.
- Node.js 22.12+ or Node 24 and npm.
- Git.
- Windows or Linux for the documented host/source workflows.
- Optional: Ollama and the configured `qwen3:4b` model for local AI analysis.

Some collectors and response adapters require host-specific tools, permissions, certificates, or log sources. Unit tests should use fixtures and temporary directories rather than live response actions.

## Create the development environment

### Windows PowerShell

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r .server/requirements.txt -r requirements-dev.txt
npm --prefix .client ci
```

### Linux

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r .server/requirements.txt -r requirements-dev.txt
npm --prefix .client ci
```

The response module relies on the Python standard library. Its `requirements.txt` documents that it has no additional runtime package dependencies. The integrated server requirements include the collector's pinned PyYAML dependency.

## Run the application during development

Start the local backend and workers in one terminal:

```bash
python start.py run
```

Start the Vite development server in a second terminal:

```bash
npm --prefix .client run dev
```

Open `http://127.0.0.1:5173`. Vite proxies `/api` requests to the Django/Waitress service on `127.0.0.1:5000`.

For the production-style local interface, build the frontend and use the integrated web service:

```bash
npm --prefix .client run build
python start.py init
python start.py run
```

Then open `http://127.0.0.1:5000`. The generated `.client/dist` directory is ignored by Git and should be rebuilt locally.

## Useful launcher commands

```bash
python start.py init
python start.py login
python start.py status
python start.py catalog
python start.py doctor
python start.py ingest examples/events.jsonl
python start.py run
```

For focused debugging, start one worker in a dedicated terminal:

```bash
python start.py web
python start.py detector
python start.py deliver
python start.py ai
python start.py execute
```

Do not start a second collector against the same active sources and data directory. Keep execution in simulation mode while developing. Do not add live actions to automated tests.

## Test commands

Run Python compilation from the repository root:

```bash
python -m compileall -q .server response_module start.py tests
```

Run the response-module suite:

```bash
cd response_module
python -m unittest discover -s tests -p 'test_*.py' -v
cd ..
```

Run the integrated collector suite:

```bash
cd .server/ids_realtime_integrated
python -m unittest discover -s tests -p 'test_*.py' -v
cd ../..
```

Run the launcher supervisor suite from the repository root:

```bash
python -m unittest discover -s tests -p 'test_*.py' -v
```

Run Django API tests and the Django system check after installing backend requirements:

```bash
python .server/manage.py test api.tests
python .server/manage.py check
```

Run frontend security-default tests, lint, and a production build:

```bash
npm --prefix .client run test:security
npm --prefix .client run lint
npm --prefix .client run build
```

Optional Python linting uses Ruff:

```bash
ruff check start.py .server response_module tests
```

The repository's `requirements-dev.txt` contains the optional Ruff dependency. Frontend linting uses the Oxlint dependency declared by `.client/package.json`.

## Code quality expectations

- Keep collection, parsing, detection, API, AI analysis, and response execution responsibilities separate.
- Validate untrusted event payloads and configuration at module boundaries.
- Do not let model output become a shell command or arbitrary executable instruction.
- Use fixed argument lists for subprocesses; do not build shell commands from telemetry or model text.
- Preserve simulation as the default for response execution.
- Use bounded timeouts, retries, queues, and connection counts for external or long-running work.
- Do not silently acknowledge events that have not been persisted or safely quarantined.
- Add a regression test for each security, correctness, or reliability fix.
- Keep tests deterministic and isolated from the host's real accounts, firewall, network, and process table.
- Do not commit generated runtime state, secrets, backups, private keys, or real security telemetry.

## Dependency updates

Python direct dependencies are pinned in `.server/requirements.txt`; the collector's standalone requirement is in `.server/ids_realtime_integrated/requirements.txt`. Frontend versions are recorded in `.client/package.json` and `.client/package-lock.json`.

When updating frontend dependencies, update the lockfile and run `npm ci`, the frontend security-default tests, lint, and build. When updating Python dependencies, run the relevant Python test suites and the dependency audit workflow. Review dependency update PRs and advisory details rather than merging version bumps blindly.

GitHub Dependabot and `.github/workflows/dependency-security.yml` provide scheduled and change-triggered dependency checks. A local test pass is not a substitute for checking the CI result on the actual commit.

## Configuration and local state

The collector and rule configuration is in `.server/ids_realtime_integrated/config.yml`. Custom rules and Sigma rules are under that module's `rules/` and `sigma_rules/` directories.

The application creates data under `data/` and `response_module/data/`. Those paths are deployment state and are intentionally excluded from version control. Stop workers before backing up or inspecting state files. Use synthetic example inputs from `examples/` for reproducible development.

The `SIEM_INGEST_TOKEN` value is supplied through the process environment for the local ingestion route. It does not grant remote HTTP access. `SIEM_PORT` changes the local web port (default `5000`), `SIEM_LOG_LIMIT` changes the normalized event retention limit (default `25000`), and `SIEM_USER` supplies the default terminal operator name (default `admin`). Do not place real tokens in tracked files.

## Pull request readiness

Before opening a pull request:

1. Run the test suites relevant to the changed modules.
2. Run the frontend checks if `.client/` changed.
3. Run `ruff check` if Python source changed and Ruff is installed.
4. Update the relevant documentation and validation record.
5. Inspect `git diff` for accidental runtime data, secrets, generated files, and unrelated formatting changes.
6. Describe the behavior change, tests performed, and any limitations in the pull request.
