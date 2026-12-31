# Response validation

The response-module unittest suite is run with:

```text
python -m unittest discover -s tests -p 'test_*.py' -q
```

The current JSON edition has 144 passing tests covering alert validation, AI fallback and parsing, action catalogue coverage, approvals, policy, simulated adapters, local adapter guards, rollback, reports, audit verification, concurrent state transitions, and CLI behavior. The integrated validation record is in `../../docs/VALIDATION.md`.

The suite does not claim live firewall, Windows privilege, or Ollama model accuracy. Test those capabilities on the target host in a disposable scope before enabling live mode.
