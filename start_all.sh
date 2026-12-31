#!/usr/bin/env bash
set -euo pipefail
project_root="$(cd "$(dirname "$0")" && pwd)"
exec "${PYTHON:-$project_root/.venv/bin/python}" "$project_root/start.py" run
