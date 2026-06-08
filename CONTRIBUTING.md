# Contributing

Thanks for improving Compose Port Auditor.

## Development

```bash
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
python -m pytest
```

On macOS or Linux, activate with `source .venv/bin/activate`.

## Pull request expectations

- Keep the scanner offline and deterministic.
- Prefer the Python standard library unless a dependency removes significant risk.
- Add or update tests for parser, rule, CLI, and report behavior.
- Do not include live secrets, personal credentials, or organization-specific endpoints.
- Keep README examples runnable from a clean checkout.

## Rule design

Rules should produce stable `rule_id`, `severity`, `message`, and `evidence` fields. Prefer actionable messages that tell operators what was observed instead of broad advice.
