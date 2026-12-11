# Contributing

Thanks for helping make agent configurations safer!

## Development

```bash
python -m venv .venv
.venv/bin/pip install -e . pytest        # Windows: .venv\Scripts\pip
.venv/bin/python -m pytest -q
```

## Adding a rule

1. Pick the next free ID in the right range (`ACA1xx` secrets, `ACA2xx` supply chain, `ACA3xx` transport).
2. Write a function decorated with `@rule(id, title, severity)` in `src/agent_config_audit/rules/`.
   Its docstring becomes the rule description shown by `--list-rules`.
3. Every finding needs a `remediation`, and evidence must go through `redact()` if it can contain a secret.
4. Add tests for both detection **and** the safe variants that must not be flagged.
5. Document the rule in both READMEs and in `CHANGELOG.md`.

## Ground rules

- **No runtime dependencies** and **no network access**.
- **Never commit real secrets**, not even revoked ones. Tests build token-shaped strings at runtime (see `fake()` in
  `tests/conftest.py`) so the repository never contains a real-looking credential.
- Prefer precise rules with few false positives over broad heuristics.
