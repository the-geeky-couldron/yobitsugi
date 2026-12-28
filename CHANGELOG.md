# Changelog

## 1.2.0 — 2026-12-28

### Added
- **Languages:** Solidity, OCaml and Clojure (semgrep), PowerShell (PSScriptAnalyzer), and the dependencies of Haskell and R projects (osv-scanner).
- **Elixir code** is now scanned with sobelow; before, only its dependencies were.
- **Configuration formats:** CloudFormation, Bicep, Ansible and GitLab CI, with the opt-in checkov.
- More semgrep rules for Swift, Kotlin, Rust, C# and PHP. For Swift that is about 20 instead of 2.
- Lockfiles: `cabal.project.freeze`, `stack.yaml.lock`, `renv.lock`, `gems.locked`, `packages.config` and `*.deps.json`.

### Changed
- semgrep rules about style, performance or correctness are no longer reported as findings. Rules set with `YOBITSUGI_SEMGREP_CONFIG` are all reported, as before.
- Downloaded dependencies of Elixir (`deps/`), Haskell and R (`renv/`) projects are not scanned as if they were the project's own code.

## 1.1.0 — 2026-12-23

The first release on PyPI since 0.1.8, so upgrading also brings in everything
listed under 1.0.0, which was never published there.

### Breaking
- **Finding ids changed.** They no longer include the line number, so they survive edits elsewhere in a file. Ids saved from older versions won't match.
- `file` in `findings.json` is relative to the scanned repo.
- semgrep is no longer installed with yobitsugi, because it pins packages with known vulnerabilities. `--ephemeral-tools` and `yobitsugi install-scanners` install it in isolation, with patched versions. The `scanners` extra restores the old behaviour.
- `safety` is gone; osv-scanner replaces it. The unused `all` extra is gone too.
- `yobitsugi bootstrap` installs into `~/.yobitsugi/tools/` instead of using the system package manager.
- phpstan is opt-in (`--with phpstan`), since it is a type checker rather than a security scanner.

### Added
- **Fix tracking.** `yobitsugi record` logs what was done about a finding, `yobitsugi diff` compares scans, and `yobitsugi report` shows the outcome of every finding as Markdown, HTML, JSON or SARIF. A fix only counts once a complete re-scan confirms it.
- **Languages and formats:** C#, Kotlin, Swift, Scala, Dart, Elixir, Dockerfile, Terraform, Kubernetes, GitHub Actions, Vue, Svelte, and newer lockfiles (uv, pnpm, Bun and others).
- **Scanners:** osv-scanner, hadolint, zizmor, and checkov as an opt-in.
- Every finding has a suggested fix; for dependencies, the version to upgrade to.
- `scan --fail-on` and `--strict`, with distinct exit codes for CI, and a GitHub Action.
- Python 3.14 support.
- Release files have build provenance and a software bill of materials.

### Fixed
- **Most scanners' findings were lost.** The output of shellcheck, flawfinder, npm audit, govulncheck, cargo-audit, cppcheck, phpstan and trufflehog was overwritten with an empty file.
- A scanner that crashed was indistinguishable from one that found nothing.
- pip-audit checked yobitsugi's own dependencies instead of the scanned repo's.
- eslint didn't run with ESLint 9 or later. It now always uses yobitsugi's own security rules, and no longer executes the scanned repo's eslint config.
- bandit scanned virtualenvs when given an absolute path.
- gosec, npm audit and govulncheck results could crash the parser or be dropped.
- Go modules and npm packages in subdirectories are scanned.
- The suggested re-scan command pointed at the wrong directory.

### Security
- Scanner commands no longer go through a shell, so a crafted path can't run commands.
- Secrets found by trufflehog are redacted before anything is saved, and are no longer sent to their providers for testing unless you pass `--verify-secrets`.
- Downloaded scanners are pinned and checked against SHA-256 hashes.
- The workspace is readable only by its owner.
- The installed dependency tree has no known vulnerabilities (previously 30 advisories in 4 packages), and CI checks this.

### Project
- Releases are only published from version tags, after all checks pass. Pushing to `main` no longer publishes.
- The project's home is now `the-geeky-couldron/yobitsugi`.

## 1.0.0 — 2026-05-11 (not published to PyPI)

The skill-first cut. This is a breaking release: the end-to-end `yobitsugi run` pipeline, the bundled LLM client, `apply`/`rollback`/`config` subcommands, and the LLM-provider optional-deps (`openai`, `anthropic`) are all gone. Fix generation and edit application move entirely into the host AI assistant via the installed skill. The CLI is now a thin scanner-runner: detect → scan → parse → summary, nothing more. Bumping to 1.0 to signal the new contract per SemVer — `0.x` was the pre-stable line.

If you previously used `yobitsugi run`, the migration is: install the skill (`yobitsugi install`) and type `/yobitsugi <path>` inside Claude Code / Codex / Cursor / Gemini CLI / Aider / OpenCode / GitHub Copilot CLI. The assistant follows the runbook in `data/SKILL.md` and walks you through scans + fixes interactively, using its own model.

### Changed
- **Yobitsugi is now skill-first.** The end-to-end pipeline (detect → scan → parse → fix → apply → tests → validate) moved out of the CLI and into the skill itself — fix generation, diff display, per-fix approval, and edit application now happen inside the host AI assistant (Claude Code, Codex, Cursor, Gemini CLI, Aider, OpenCode, GitHub Copilot CLI) using its own LLM and edit tool. The `yobitsugi` binary is now a thin sub-tool that only does what genuinely needs a binary: running SAST/SCA scanners, normalising their output to `findings.json`, and rendering summary tables.

### Removed
- `yobitsugi run` subcommand (end-to-end pipeline). Use the installed skill instead — the host agent orchestrates the same flow with its own model.
- `yobitsugi rollback` subcommand. The assistant's native edit tool owns its own undo (and most agentic IDEs already track edit history).
- `yobitsugi config` subcommand. There is no LLM provider config for yobitsugi any more — the host agent uses its own.
- `yobitsugi/core/fix.py`, `core/apply.py`, `core/tests_gen.py`, `core/validate.py`, `core/pipeline.py`, `core/llm.py` — the entire LLM and fix-application stack.
- `yobitsugi/data/fix_prompts.md`, `data/test_templates.md`, `data/providers.md` — supporting data for the deleted LLM stack.
- `openai` and `anthropic` optional-dependency extras in `pyproject.toml`. No LLM SDK is bundled.
- The `applied.json` / `validation.json` / `tests/` artifacts in workspace dirs (they were only written by the deleted pipeline). `summary` no longer reports "Fixes applied" / "Newly introduced" — those metrics belong to the host assistant's chat transcript now.
- **npm installation path dropped entirely.** The `npm/` wrapper directory, the `publish-npm` job in `publish.yml`, the `NPM_TOKEN` secret requirement, and every `npx yobitsugi <args>` reference in README / SKILL.md are gone. Python remains the only supported install path: `pipx install yobitsugi`, `uv tool install yobitsugi`, or `pip install yobitsugi`. Mentions of `npm audit` and `eslint`-via-npm are unchanged — those refer to the *scanner* ecosystem yobitsugi orchestrates against Node projects, not to how yobitsugi itself is installed.

### Fixed
- **Codex slash-command picker now shows a proper title + description** instead of `prompts:yobitsugi`. The Codex installer prepends YAML frontmatter (`name`, `description`, `trigger`) to the bundled slash-command template, matching the pattern used by other Codex-compatible skills like graphify.
- **Codex plan-mode entry in SKILL.md corrected.** Codex *does* support a planning workflow (per https://developers.openai.com/codex/learn/best-practices) via its `approval_mode` setting + plan-first message convention. The SKILL.md table now points assistants at the correct mechanism rather than telling them to fall back to plain chat.

### Added
- **Tabular post-run summary.** New `yobitsugi summary <workspace>` subcommand renders findings, fix outcomes, validation deltas, missing scanners, and a ranked next-action menu as five tables. Three output modes:
  - `--format rich` (default) — colored terminal tables via the `rich` library.
  - `--format markdown` — copy-pasteable markdown tables for AI assistants to surface in chat.
  - `--format json` — structured data, same shape as the rendered tables, for tooling.
  The summary is auto-rendered at the end of every `yobitsugi run` and `yobitsugi scan` — no separate invocation needed.
- **Plan-mode instructions for AI assistants.** SKILL.md now explicitly tells assistants that support a plan/dry-run mode (Claude Code, Cursor agent mode) to enter it before invoking `yobitsugi run` or `yobitsugi install-scanners` — both have side effects. Assistants without plan mode are instructed to write the plan as a chat message and wait for user approval.
- 23 new pytest cases in `tests/test_summary.py` covering aggregation, action ranking, markdown formatting, and pipe-character escaping inside table cells. Total suite now 192 tests.

### Changed
- README badge URLs adjusted (dropped `.svg` suffix, added `cacheSeconds=3600`) to force GitHub's camo image proxy to re-fetch — fixes "package or version not found" displays that lingered after the first PyPI publish.
- Downloads badge switched from `pypi/dm` to `static.pepy.tech/badge/yobitsugi/month` for faster post-publish updates.

### Added
- **Isolated scanner installation.** New `yobitsugi install-scanners` / `uninstall-scanners` / `list-scanners` subcommands. The first creates an isolated venv at `~/.yobitsugi/tools/venv/` and `pip install`s every missing Python-based scanner (bandit, safety, pip-audit, semgrep, flawfinder) into it — your main Python environment is never touched. Future runs of `yobitsugi scan` / `yobitsugi run` automatically prepend the venv's `bin/` to `PATH` for scanner subprocesses, so installed tools are found without any further setup.
- New `yobitsugi/core/tools.py` module managing the venv (creation, install, manifest, PATH wiring).
- Each entry in `yobitsugi/data/scanners.yaml` now carries an `install:` block (`method`, `package`, `hint`) so non-Python scanners surface canonical install instructions instead of being silently absent.
- `scan_report.json` entries for missing tools now include `install_method` / `install_package` / `install_hint` fields so the calling AI assistant can decide how to bootstrap each.
- After every scan, the CLI prints a missing-tool summary that separates auto-installable scanners (with the exact `yobitsugi install-scanners` command) from manual ones (with their `install_hint`).
- 27 new pytest cases in `tests/test_tools.py` plus 5 in `tests/test_cli.py` covering registry parsing, install-plan computation, venv detection, PATH prepending, manifest round-trips, and the new subcommands. Total suite now 174 tests.
- SKILL.md updated so AI assistants invoking `/yobitsugi` proactively detect skipped scanners and ask the user whether to install them.

### Changed
- **Release policy: every push to `main` is now a release.** The publish workflow's `prep` job finds the latest `vX.Y.Z` tag, increments the patch component, and creates the next tag automatically. No more manual version bumps in `pyproject.toml` or `yobitsugi/__init__.py`.
- **Versioning moved to `hatch-vcs`.** `pyproject.toml` declares `dynamic = ["version"]`; the version is read from the latest git tag at build/install time. `yobitsugi/__init__.py` imports `__version__` from a generated `yobitsugi/_version.py` (gitignored — hatch-vcs writes it).
- The `tag` workflow job's "verify `__init__.py` matches `pyproject.toml`" check was removed (there's no longer a static version to check against).

### Added
- `hatch-vcs >= 0.4.0` as a build-system dependency.
- Wheel `exclude` patterns for `.claude/`, `__pycache__/`, `*.pyc`, and `.DS_Store` so local-dev artifacts never ship to PyPI.

### Note on trade-offs
The new policy means every push — including docs-only fixes — burns a PyPI version number, and version numbers no longer carry semantic intent. To cut a minor or major release, push the tag manually (e.g. `git tag v0.2.0 && git push origin v0.2.0`); the workflow skips the auto-bump in that case.

---

## Earlier work this release cycle

### Changed
- **Python 3.11+ is now required.** Python 3.10 is no longer supported.
- The pipeline orchestrator now runs **in-process**. Stages are imported and called as Python functions instead of being forked as subprocesses. Each stage is still a standalone CLI entrypoint, and the JSON-file workspace contract between stages is preserved.
- `core.fix.generate_fix(finding, root, ...)` is now a public pure function that returns the diff string. `core.fix.main()` is a thin CLI wrapper around it.
- `core.apply.apply_diff(diff_text, root, workspace, ...)` is now a public pure function. `core.apply.main()` is a thin CLI wrapper around it.
- Each `core.<stage>.main()` accepts an optional `argv: list[str] | None` parameter so it can be invoked from Python without mutating `sys.argv`.

### Fixed
- `cli.cmd_config` was passing an `argparse.Namespace` to `llm.resolve_config()` which expects positional strings — this raised a `TypeError` at runtime. The CLI now calls `resolve_config()` correctly.
- `cli.cmd_run` no longer mutates `sys.argv`; it calls `pipeline.run_pipeline()` directly.
- `cli.cmd_scan` and `cli.cmd_rollback` no longer spawn Python subprocesses; they call the relevant `main([...])` in-process.

### Added
- **Unit test suite** (`tests/`) — 147 hermetic pytest tests covering `detect`, `parse`, `apply`, `llm`, `pipeline`, `cli`, and all platform installers. Runs in ~2 seconds. Tested against Python 3.11, 3.12, 3.13.
- **GitHub Actions CI** (`.github/workflows/ci.yml`) — runs ruff, mypy, and pytest on every push and PR across Python 3.11 / 3.12 / 3.13.
- **GitHub Actions release + publish workflow** (`.github/workflows/publish.yml`) — fully automates tagging, GitHub Release creation, and PyPI publishing. Five jobs:
  - **prep** — reads the version from `pyproject.toml`, compares against existing tags, decides whether to release on this run.
  - **tag** — when a push to `main` bumps `pyproject.toml`'s version above any existing tag, verifies `yobitsugi/__init__.py` matches, then creates and pushes the `v<version>` git tag. Bumping the version in one place is the **only** action a maintainer needs to take to cut a release.
  - **build** — produces sdist + wheel from the tagged commit, validates with `twine check --strict`.
  - **release** — creates a GitHub Release at https://github.com/FiNiX-GaMmA/yobitsugi/releases with notes extracted from the matching `## <version>` section of `CHANGELOG.md` (auto-generated from commits as a fallback) and the wheel + sdist attached as assets. Tags containing `-rc`, `-alpha`, or `-beta` are marked as pre-releases.
  - **publish** — uploads the same artifacts to PyPI, gated behind the `pypi` GitHub Environment. Authenticated by a single `PYPI_TOKEN` repository secret (the workflow passes `__token__` as the username, per PyPI's API-token convention).
  - Alternative triggers still work: a manual `v*` tag push, a manually-published GitHub Release, or a `workflow_dispatch` from the Actions tab.
- `pyproject.toml` now includes `[tool.pytest.ini_options]`, `[tool.mypy]`, and an expanded `[tool.ruff.lint]` configuration.
- `Changelog` URL in project metadata.
- **Comprehensive `.gitignore`** covering Python build/cache artifacts, virtual environments, lint/type/test caches, IDE files, OS metadata, every common secret/credential filename (`.env`, `*.pem`, `*.key`, `*.token`, `credentials.json`, etc.), `yobitsugi` runtime outputs (workspaces, `.yobitsugi.bak` backups, accidental root-level `findings.json`/`applied.json`/`languages.json`/`scan_report.json`/`validation.json`/`raw/`), and documentation builds — with a negation rule (`!yobitsugi/data/*.yaml`) so the shipped scanner registry is never accidentally swallowed.

### Removed
- The redundant `yobitsugi/yobitsugi/yobitsugi/` wrapper folder layer. The Python package now sits directly under the repo root.
- Phantom `yobitsugi/{core,data,installers,templates,viz}` directory (created accidentally by a failed shell brace expansion).

## 0.1.0 — initial release

- Pipeline: detect → scan → parse → fix → apply → tests → validate.
- Unified Finding schema across 17 SAST/SCA scanner parsers.
- LLM provider abstraction: OpenAI, Anthropic, Google, Ollama, and any OpenAI-compatible endpoint (Groq, Together, Fireworks, vLLM, LM Studio, OpenRouter).
- Platform installers: Claude Code, Codex, Cursor, Gemini CLI, Aider, OpenCode, GitHub Copilot CLI.
- Three install paths: Python (`pipx`/`uv`/`pip`), npm/npx (delegates to `uvx`), or manual git-clone into `~/.claude/skills/`.
- Canonical `SKILL.md` at repo root, bundled inside the wheel so the Claude installer writes the exact same file you'd get from a manual drop-in.
- CLI: `install`, `uninstall`, `list-platforms`, `detect-platforms`, `run`, `scan`, `findings`, `rollback`, `config`, `version`.
- Safety: dirty-tree guard, `.yobitsugi.bak` per modified file, `applied.json` rollback log, prompt-injection wrapping of untrusted snippets, unified-diff-only model output.
