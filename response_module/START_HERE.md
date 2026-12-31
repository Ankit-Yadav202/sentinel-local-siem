# Response module terminal guide

The complete website launcher is one directory above this module. From the project root run:

```text
python start.py init
python start.py run
```

Open `http://127.0.0.1:5000`, sign in, and use **Alerts**, **Response center**, **AI analyst**, **Action reports**, and **Settings & access**. The UI and the terminal response module share the same JSON journal and policy state.

For response-only terminal commands, run them from the project root with `--project response_module` before the command:

```text
python -m app.main --project response_module --user admin login
python -m app.main --project response_module --user admin status
python -m app.main --project response_module --user admin catalog
python -m app.main --project response_module --user admin actions
python -m app.main --project response_module --user admin audit --verify
```

Create a local administrator with `python start.py init`; passwords are entered at a hidden prompt and are never stored in source. Use a second administrator to approve another operator’s request. External actions always pass through policy and approval unless the web settings contain a current, explicit authority grant.

The default is simulation. Install Ollama and run `ollama pull qwen3:4b` for local analysis. A missing model produces a bounded human-review fallback, never a fabricated success. Read the root `README.md` and `docs/OPERATIONS.md` before enabling live local OS actions.
