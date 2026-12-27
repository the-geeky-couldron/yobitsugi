<h1 align="center">yobitsugi</h1>
<p align="center"><em>呼継ぎ — "called-in joinery."</em></p>

<p align="center">
  <a href="https://github.com/the-geeky-couldron/yobitsugi/actions/workflows/ci.yml"><img src="https://github.com/the-geeky-couldron/yobitsugi/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"/></a>
  <a href="https://github.com/the-geeky-couldron/yobitsugi/actions/workflows/security.yml"><img src="https://github.com/the-geeky-couldron/yobitsugi/actions/workflows/security.yml/badge.svg?branch=main" alt="Security"/></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/the-geeky-couldron/yobitsugi"><img src="https://api.scorecard.dev/projects/github.com/the-geeky-couldron/yobitsugi/badge" alt="OpenSSF Scorecard"/></a>
  <a href="https://pypi.org/project/yobitsugi/"><img src="https://img.shields.io/pypi/v/yobitsugi?label=pypi&color=blue" alt="PyPI version"/></a>
  <a href="https://pypi.org/project/yobitsugi/"><img src="https://img.shields.io/pypi/pyversions/yobitsugi?color=blue" alt="Python versions"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/pypi/l/yobitsugi?color=green" alt="License: MIT"/></a>
</p>

Type `/yobitsugi .` in your AI coding assistant. It scans your repo with established security scanners, walks you through fixes one at a time using your assistant's own model, then re-scans to prove each fix and reports how every finding was handled.

Works in Claude Code, Codex, Cursor, Gemini CLI, Aider, OpenCode and GitHub Copilot CLI, and [in CI](#in-ci) without an assistant.

## Downloads

| Source | Count |
| --- | --- |
| PyPI, all time | [![PyPI downloads, all time](https://static.pepy.tech/badge/yobitsugi)](https://pepy.tech/project/yobitsugi) |
| PyPI, last month | [![PyPI downloads, last month](https://img.shields.io/pypi/dm/yobitsugi?label=month)](https://pypistats.org/packages/yobitsugi) |
| PyPI, last week | [![PyPI downloads, last week](https://img.shields.io/pypi/dw/yobitsugi?label=week)](https://pypistats.org/packages/yobitsugi) |
| PyPI, last day | [![PyPI downloads, last day](https://img.shields.io/pypi/dd/yobitsugi?label=day)](https://pypistats.org/packages/yobitsugi) |
| GitHub Releases, all time | [![GitHub Release downloads](https://img.shields.io/github/downloads/the-geeky-couldron/yobitsugi/total?label=releases)](https://github.com/the-geeky-couldron/yobitsugi/releases) |

These are live counts. `pip`, `pipx`, `uv` and `uvx` all download from PyPI, and PyPI's numbers include mirrors and CI. yobitsugi isn't published anywhere else.

## Install

Requires Python 3.11 or later (tested up to 3.14).

```bash
pipx install yobitsugi && yobitsugi install
# or: uv tool install yobitsugi && yobitsugi install
```

`yobitsugi install` registers the skill with every assistant it finds. To choose one, use `--platform`; to install into the current repo instead of your home directory, add `--scope project`.

| Assistant | Command |
| --- | --- |
| Claude Code | `yobitsugi install --platform claude` |
| Codex | `yobitsugi install --platform codex`, then use `$yobitsugi` instead of `/yobitsugi` |
| Cursor | `yobitsugi install --platform cursor --scope project` |
| Gemini CLI | `yobitsugi install --platform gemini` |
| Aider | `yobitsugi install --platform aider` |
| OpenCode | `yobitsugi install --platform opencode` |
| GitHub Copilot CLI | `yobitsugi install --platform copilot` |

If plain `pip install` leaves you with `yobitsugi: command not found`, run `python -m yobitsugi` or use pipx.

## How it works

1. **Scan.** The assistant asks first, then runs `yobitsugi scan . --ephemeral-tools`. This downloads the scanners your repo needs into a temporary directory, runs them in parallel, and deletes them afterwards.
2. **Review.** You get one deduplicated list, whichever scanner found the issue. A scanner that failed or is missing is listed as such, never counted as clean.
3. **Fix.** For each finding: a plain explanation, a proposed diff, and "Apply this fix?". Your assistant makes the edit; the `yobitsugi` command never changes your code. Each decision is recorded.
4. **Prove it.** A re-scan checks every fix, and the report shows the outcome.

## The fix report

`yobitsugi report <workspace>` gives every finding exactly one outcome:

| Outcome | Meaning |
| --- | --- |
| Fixed and verified | A complete re-scan no longer finds it |
| Still open | Still detected, even if a fix was recorded |
| New since the first scan | Appeared after the first scan, possibly because of a fix |
| Not verified | The scanner didn't complete, so nobody knows. Never counted as fixed |
| Skipped, accepted risk, false positive | Your decision, with the reason |

An excerpt:

| Severity | Finding | Location | How it was handled | Verification |
| --- | --- | --- | --- | --- |
| HIGH | subprocess call with shell=True | `app.py:5` | Pass arguments as a list instead of a shell string | Not detected in scan 2. |
| HIGH | Vulnerable package: jinja2 2.10 | `jinja2 in requirements.txt` | Upgraded jinja2 2.10 → 3.1.6 | Not detected in scan 2. |

Formats: `markdown`, `html` (one self-contained file), `json`, and `sarif` (for GitHub code scanning). Findings keep their id when code moves within a file, so a fix at the top of a file doesn't make everything below it look new.

## Languages and scanners

| Language or format | Code | Dependencies |
| --- | --- | --- |
| Python | bandit, semgrep | pip-audit, osv-scanner |
| JavaScript, TypeScript | eslint (security rules), semgrep | npm audit, osv-scanner |
| Go | gosec\*, semgrep | govulncheck\*, osv-scanner |
| Java | spotbugs\*, semgrep | osv-scanner |
| Kotlin, C# | semgrep | osv-scanner (lockfiles) |
| Scala, Swift, Solidity, OCaml, Clojure | semgrep | – |
| Ruby | brakeman\*, semgrep | bundler-audit\*, osv-scanner |
| PHP | semgrep, phpstan\*† | osv-scanner |
| C, C++ | flawfinder, cppcheck\*, semgrep | osv-scanner (Conan) |
| Rust | semgrep | cargo-audit\*, osv-scanner |
| Elixir | sobelow\* | osv-scanner |
| Dart, Haskell, R | – | osv-scanner |
| Shell | shellcheck, semgrep | – |
| PowerShell | PSScriptAnalyzer\* (security rules) | – |
| Dockerfile | hadolint, semgrep | – |
| Terraform, Kubernetes | semgrep, checkov\*† | – |
| CloudFormation, Bicep, Ansible, GitLab CI | checkov\*† | – |
| GitHub Actions | zizmor, semgrep | – |
| Every repo | trufflehog (secrets) | |

\* Needs its own runtime, so install it yourself; `yobitsugi list-scanners` shows how. Everything else is installed for you by `--ephemeral-tools` (npm audit and eslint need Node.js).
† Opt-in: add `--with checkov`.

Coverage isn't equal: semgrep's free rules are extensive for Python, JavaScript, TypeScript, Java, Go, Ruby and Terraform, but there are only a handful for Rust and Dockerfile, three for Clojure and one for OCaml. The Swift rules, and most of the Kotlin ones, are about mobile apps. Sobelow is made for Phoenix; in other Elixir code it mainly finds unsafe evaluation and command execution. For Haskell and R only dependencies are checked, and only if there is a lockfile (`cabal.project.freeze`, `stack.yaml.lock` or `renv.lock`). A clean result there says less.

Trufflehog, osv-scanner and hadolint are downloaded as pinned versions and checked against SHA-256 hashes stored in yobitsugi.

To keep the scanners between runs instead of downloading them each time:

```bash
yobitsugi install-scanners   # the Python ones, in an isolated venv
yobitsugi bootstrap          # trufflehog, osv-scanner, hadolint, eslint
yobitsugi uninstall-scanners # remove them all
```

**About semgrep:** it isn't a dependency of the yobitsugi package, because it pins versions of other packages that have known vulnerabilities. Both methods above install it separately, with patched versions. (`pip install "yobitsugi[scanners]"` installs it alongside yobitsugi with its original pins.)

## In CI

As a GitHub Action:

```yaml
permissions:
  contents: read
  security-events: write   # for the Security tab

steps:
  - uses: actions/checkout@v7
  - uses: the-geeky-couldron/yobitsugi@v1.1.0
    with:
      fail-on: high        # critical, high, medium, low or never
      strict: true         # also fail if a scanner could not complete
      upload-sarif: true
```

It runs on Linux and macOS runners and writes the report to the job summary. Anywhere else:

```bash
yobitsugi scan . --ephemeral-tools --out results --fail-on high --strict
yobitsugi report results --format html --output report.html
```

| Exit code | Meaning |
| --- | --- |
| 0 | Completed; nothing at or above `--fail-on` |
| 3 | Findings at or above `--fail-on` |
| 4 | A scanner failed or timed out, with `--strict` |
| other | yobitsugi itself failed |

## Commands

```bash
yobitsugi scan <path>                        # scan with the scanners you have installed
yobitsugi scan <path> --ephemeral-tools      # download the scanners, then remove them
yobitsugi scan <path> --out <workspace>      # re-scan into the same workspace to compare
yobitsugi scan <path> --only bandit semgrep  # only these scanners
yobitsugi scan <path> --with checkov         # add an opt-in scanner

yobitsugi findings <workspace> --severity CRITICAL HIGH --json
yobitsugi summary <workspace> --format markdown
yobitsugi record <workspace> <id> --status applied --summary "What was changed"
yobitsugi diff <workspace>                   # fixed, open and new since the first scan
yobitsugi report <workspace> --format html --output report.html

yobitsugi install                            # also: uninstall, list-platforms, detect-platforms
yobitsugi list-scanners                      # what is installed, and how to get the rest
```

`yobitsugi <command> --help` lists every option. Virtualenvs, `node_modules`, build output and similar directories are always skipped. Scanners' own ignore mechanisms, such as `.semgrepignore` and `# nosec`, work as usual.

## Workspace

Each scan writes to `~/.yobitsugi/<repo>-<timestamp>/`, or `--out`, readable only by you:

```
findings.json      the latest findings
fixes.json         what was done about each one
scan_report.json   what each scanner did
scans/<n>/         every scan, for comparison
raw/               original scanner output, with detected secrets removed
```

Don't commit it: findings quote your code. The [runbook](yobitsugi/data/SKILL.md#finding-schema) documents the finding format.

## Privacy and network use

- yobitsugi has no telemetry and never calls an AI model. Your assistant writes the fixes, under its own privacy terms, and sees the findings and the code around them.
- Your source code isn't uploaded by any scanner.
- Scans do use the network: to download scanners and semgrep rules, and to look up your dependencies' names and versions (pip-audit, npm audit, osv-scanner, govulncheck).
- Secrets found are redacted before anything is saved. They're only tested against their provider if you pass `--verify-secrets`.

Offline, set `YOBITSUGI_SEMGREP_CONFIG` to a local rules file and `YOBITSUGI_OSV_OFFLINE=1` to use a downloaded OSV database.

## Project

[Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md) · [Architecture](ARCHITECTURE.md) · [MIT License](LICENSE)

<a href="https://star-history.com/#the-geeky-couldron/yobitsugi&Date"><img src="https://api.star-history.com/svg?repos=the-geeky-couldron/yobitsugi&type=Date" alt="Star history" width="370"/></a>
