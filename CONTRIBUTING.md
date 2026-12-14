# Contributing

Thanks for helping. Bug reports, importer gaps, and pull requests are welcome.

## Development setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check src tests && ruff format --check src tests
mypy
pytest --cov
```

## Guidelines

- Open an issue before large changes, so the design can be agreed first.
- Every change needs tests for both the allowed and the denied path.
- Importers must emit a finding for every source element they read, and use `exact` only when
  the guardrail behaves identically to the gateway.
- Never log tokens, secrets, or request bodies.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/).
- If you used AI assistance for a non-trivial part of a contribution, say so in the pull request.

## Releasing (maintainers)

1. Update `__version__` in `src/gateway_guardrails/__init__.py`, `version`/`appVersion` in the Helm
   chart, and `CHANGELOG.md`.
2. Tag `vX.Y.Z` and push the tag. The release workflow publishes to PyPI (trusted publishing),
   pushes the container image and Helm chart to GHCR, and creates the GitHub release.
