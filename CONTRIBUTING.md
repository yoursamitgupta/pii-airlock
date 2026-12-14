# Contributing to pii-airlock

Thanks for helping improve pii-airlock!

## Workflow
1. Fork the repository and create a branch (`feat/<short-name>` or `fix/<short-name>`).
2. Keep runtime dependencies minimal.
3. Run the checks before opening a PR:

```bash
pip install -e ".[dev]"
pytest -q
ruff check .
```

4. Never commit secrets, API keys, or personal data.
5. Open a PR using the template; keep changes focused and add tests for new behavior.

## Reporting bugs & security issues
- Bugs / feature requests: use the GitHub issue templates.
- Security vulnerabilities: **do not open a public issue** - see [SECURITY.md](SECURITY.md).

## Developer Certificate of Origin & License
By submitting a pull request you certify that you have the right to submit the contribution under
this repository's open-source [LICENSE](LICENSE).
