# Local setup

This file is kept for the original project link. The current setup is the same on Windows and Linux and does not require MongoDB.

1. Install Python 3.11–3.13.
2. Create and activate `.venv`.
3. Install `.server/requirements.txt`.
4. Run `python start.py init` once to create a local administrator.
5. Run `python start.py run` and open `http://127.0.0.1:5000`.
6. Install Ollama locally and run `ollama pull qwen3:4b` when AI analysis is desired.

The first run creates only local secrets and JSON state under `data/` and `response_module/data/`. Keep those directories private. See `README.md` for worker commands, ingestion, action authority, and tests.

For the full Windows/Linux commands, frontend development mode, ingestion, testing, and architecture, see the root `README.md` and `docs/DEVELOPMENT.md`.
