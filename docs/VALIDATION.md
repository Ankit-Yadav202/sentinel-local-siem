# Validation record

## Reproduced in the Phase 2 working environment

Environment: Python 3.13, Linux. These commands were run against the Phase 2 working copy, not the original ZIP.

- `python -m compileall -q start.py response_module .server`: passed.
- Response-module unittest suite: **146 tests passed, 1 skipped**. The skip requires a trusted private parent directory for a native quarantine test.
- Integrated collector unittest suite: **26 tests passed**. Includes checkpoint corruption, configuration validation, rule validation, bounded TCP clients, and source restart behavior.
- Launcher supervisor unit tests: **3 tests passed**.
- Active integrated collector configuration: **14 configured sources validated**.
- Active custom YAML detection rules: **34 rules validated**.
- The adapter subprocess tests completed without the earlier unclosed-stdin resource warning.

## Not reproduced in this environment

- Django API/middleware tests and `manage.py check`: Django is not installed in the inspection environment. Tests were added under `.server/api/tests/` and should be run after installing `.server/requirements.txt`.
- Frontend `npm ci`, Oxlint, and Vite production build: the dependency installation did not complete in the available execution window. No build result is claimed.
- Windows-specific adapter behavior and live host actions: not tested on a Windows target. No live firewall, account, process, service, or host-isolation action was executed.
- Ruff lint: the optional tool was not installed in this environment.

## Reproduction commands

Run the commands from the root README's **Test and validate** section with runtime and development dependencies installed. Test suites use temporary data directories and do not require live response execution.


## Phase 3 security defaults and dependency checks

- The distributed syslog sources are disabled and bind to `127.0.0.1`; remote syslog is an explicit opt-in documented in `docs/REMOTE_SYSLOG.md`.
- The Vite development and preview servers bind to `127.0.0.1` with strict ports.
- Frontend security-default tests can be run with `npm --prefix .client run test:security` using Node's built-in test runner (no npm packages required for that test).
- Collector security-default tests are included in `.server/ids_realtime_integrated/tests/test_config_validation.py`.
- Python backend dependencies are directly pinned in `.server/requirements.txt`; the standalone collector pins the same PyYAML security release. A complete hash-locked transitive Python requirements file was not generated in this offline inspection environment.
- GitHub Dependabot and the `Dependency security audit` workflow are configured to check Python, npm and GitHub Actions dependencies on GitHub-hosted runners with registry access.
- The local inspection environment could not reach npm/PyPI registries, so `npm ci`, `npm audit`, `pip-audit`, and full frontend production build must be run by the GitHub workflow or on a connected developer machine.

## Phase 3 validation rerun

The following checks were rerun against the Phase 3 working copy on Python 3.13 and Node 22:

- Python source compilation (`compileall`): passed.
- Integrated collector and configuration suite: **28 tests passed**. This includes disabled/loopback syslog defaults, explicit remote TCP mutual-TLS opt-in, configuration validation, checkpoint behavior, rule validation, bounded TCP clients, and source restart behavior.
- Launcher supervisor suite: **3 tests passed**.
- Frontend security-default and dependency-lock tests: **3 tests passed** using Node's built-in test runner.
- Response-module action tests: **64 tests passed, 1 skipped**.
- Response-module API security tests: **17 tests passed**.
- Response-module detection tests: **4 tests passed**.
- Response-module workflow/regression tests: **43 tests passed**.

The response-module CLI test suite and AI analyzer tests were not fully rerun in this Phase 3 environment: a combined API test invocation exceeded the local execution window. The response module was not modified in Phase 3. The full response-module result recorded above under Phase 2 remains historical rather than a fresh Phase 3 result.

## Dependency and build verification limitations

- Manifest and lockfile consistency was checked locally: Django is pinned to 5.2.20, PyYAML to 6.0.5 in both Python requirements files, and Vite to 8.3.7 in both `package.json` and `package-lock.json`. The lockfile also pins the compatible PostCSS, Rolldown and platform package versions.
- The local container could not access npm/PyPI registries. Therefore `npm ci`, `npm audit`, `pip-audit`, a Django system check, and the Vite production build were not run locally. The added GitHub Actions workflow performs these checks on a network-enabled runner.
- A complete hash-locked transitive Python requirements file was not generated offline. Direct Python dependencies remain pinned; Dependabot tracks the backend, standalone collector, response module and root development requirements.
