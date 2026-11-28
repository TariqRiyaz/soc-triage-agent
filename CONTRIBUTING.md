# Contributing

Thanks for helping improve SOC Triage Agent.

## Development setup

```bash
python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate
python -m pip install -e ".[dev]"
python -m pytest
python -m evals.run_evals --llm mock --threshold 0.9
```

## Pull requests

- Keep changes focused and explain the security or engineering trade-off.
- Add or update tests for behaviour changes.
- Update the README or `docs/HOW_IT_WORKS.md` when user-facing behaviour changes.
- Do not add real credentials, production logs, personal data, or unredacted indicators.
- Confirm that the mock evaluation remains deterministic and that safety-gate behaviour is covered.

All pull requests run the GitHub Actions CI workflow before merge.
