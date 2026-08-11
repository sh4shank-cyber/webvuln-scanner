# Contributing

Contributions are welcome — new detection rules, additional vulnerability classes, or documentation improvements.

## Getting started

```bash
git clone https://github.com/<your-username>/webvuln-scanner.git
cd webvuln-scanner
pip install -r requirements-dev.txt
pytest tests/
```

The test suite spins up a small, deliberately vulnerable Flask app (`tests/vulnerable_test_app.py`) on a background thread and scans it directly — no external network access or real target required.

## Adding a new detection rule

1. Add a `check_*` method to the relevant scanner module (`scanner/sqli.py`, `scanner/xss.py`, or `scanner/auth.py`), or create a new module following the same pattern (a class taking `session`, `collector`, and emitting `Finding` objects).
2. Wire it into `vulnscan.py`'s scan loop.
3. Add a positive case (vulnerable endpoint in `tests/vulnerable_test_app.py` + a test asserting it's found) and a negative case (clean input isn't flagged) in `tests/test_vulnscan.py`.
4. Update the detection table in `README.md`.

## Pull requests

- Keep PRs focused on a single change.
- Make sure `pytest tests/` passes before opening a PR.
- New payloads should be **non-destructive** (detection only — no `DROP`/`DELETE`/`UPDATE` style payloads).
