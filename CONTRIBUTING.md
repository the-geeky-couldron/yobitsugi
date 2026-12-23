# Contributing

```bash
git clone https://github.com/the-geeky-couldron/yobitsugi && cd yobitsugi
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pip install pre-commit && pre-commit install   # optional

pytest -m "not integration"    # fast, no network
ruff check . && ruff format . && mypy yobitsugi
```

`pytest -m integration` runs the real scanners against a vulnerable repo that it
generates. Install them first with `yobitsugi install-scanners` and
`yobitsugi bootstrap`; missing ones are skipped.

## Common changes

- **A scanner:** add a block to `yobitsugi/data/scanners.yaml`, a parser to
  `yobitsugi/core/parse.py`, a trimmed sample of its real output to
  `tests/fixtures/output/`, and a case to `tests/test_integration.py`. See
  `yobitsugi/data/parser_recipes.md`.
- **The assistant runbook:** edit `yobitsugi/data/SKILL.md` only, then run
  `python scripts/sync_skill.py` to update its copies.
- **A downloaded tool's version:** change the version and every SHA-256 in
  `NATIVE_TOOLS` (`yobitsugi/core/tools.py`), using the project's own checksum file.

## Releasing

1. Add a `## X.Y.Z — YYYY-MM-DD` section to `CHANGELOG.md` and merge it to `main`.
2. Push a tag from `main`: `git tag vX.Y.Z && git push origin vX.Y.Z`.

`publish.yml` checks the tag, runs all of CI, builds once, attests the files,
publishes to PyPI and creates the GitHub Release. Nothing else publishes. Use a
tag like `v1.2.0rc1` to try it out: pip ignores pre-releases by default.

One-time set-up:

- On PyPI, add a
  [trusted publisher](https://docs.pypi.org/trusted-publishers/adding-a-publisher/):
  this repository, workflow `publish.yml`, environment `pypi`. Alternatively, put
  an API token in the `PYPI_TOKEN` secret of the `pypi` environment.
- In branch protection for `main`, require the `ci-ok` check.
- In Settings → Security, enable private vulnerability reporting.
