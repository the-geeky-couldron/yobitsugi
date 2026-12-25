"""Run every scanner that matches the detected languages.

Scanners are declared in data/scanners.yaml; adding one is a data-only change.
Raw output goes to `<workspace>/raw/`, and the outcome of every scanner to
`<workspace>/scan_report.json` with one of these statuses:

  ok                    completed, and its output was captured
  clean                 completed with no findings (set by core/parse.py)
  not_applicable        nothing in the repo for it to scan
  skipped_missing_tool  binary not installed
  not_selected          filtered out by --only
  timeout / error       did NOT complete: absence of findings means nothing

A scanner that fails must never look like a clean run: that distinction is what
lets core/fixes.py say "fixed" rather than "the scanner didn't run".
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from yobitsugi.core import tools
from yobitsugi.core.detect import SKIP_DIRS, iter_files

# Version of the workspace format. 2: finding ids no longer depend on line numbers.
SCHEMA_VERSION = 2

# Each scanner spends its wall time in a subprocess, so threads are the right
# shape. Capped to avoid hammering small CI runners. Override with
# YOBITSUGI_SCAN_CONCURRENCY or --concurrency.
DEFAULT_MAX_WORKERS = 6

# Files per invocation, to stay well below OS argument-length limits.
FILES_PER_RUN = 200

PKG_ROOT = Path(__file__).resolve().parent.parent
SCANNERS_YAML = PKG_ROOT / "data" / "scanners.yaml"
ESLINT_CONFIG = PKG_ROOT / "data" / "eslint.config.mjs"
PS_SCRIPT = PKG_ROOT / "data" / "psscriptanalyzer.ps1"

SEMGREP_PACKS = ("p/default", "p/security-audit")
# File types whose rules are missing from the packs above.
SEMGREP_LANGUAGE_PACKS = {
    frozenset({".scala", ".sc"}): "p/scala",
    frozenset({".sol"}): "p/smart-contracts",
    frozenset({".swift", ".kt", ".kts"}): "p/mobsfscan",
    frozenset({".rs"}): "p/rust",
    frozenset({".cs"}): "p/csharp",
    frozenset({".php", ".phtml"}): "p/php",
}

# Statuses that mean "we know what this scanner thinks of the repo".
COMPLETED = frozenset({"ok", "clean", "not_applicable"})
FAILED = frozenset({"error", "timeout"})


@dataclass
class Context:
    """Everything a scanner invocation needs to know about the current scan."""

    root: Path
    raw_dir: Path
    files: list[Path] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=lambda: dict(os.environ))
    verify_secrets: bool = False
    # Secret values seen by trufflehog. Held in memory only, so they can be
    # scrubbed from every other scanner's output.
    secrets: set[str] = field(default_factory=set)


@dataclass
class Run:
    """One process to start: a scanner may need several (monorepos, many files)."""

    cwd: Path
    files: list[Path] = field(default_factory=list)


def load_registry() -> dict:
    with SCANNERS_YAML.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def have_tool(binary: str, env: dict[str, str] | None = None) -> bool:
    """`which`-equivalent that respects an overridden PATH (so we see venv tools)."""
    return tools.which(binary, env) is not None


# ---------- Working out what to run -------------------------------------------------


def _matches(path: Path, root: Path, pattern: str) -> bool:
    if "/" in pattern:
        return fnmatch.fnmatch(path.relative_to(root).as_posix(), pattern)
    return fnmatch.fnmatch(path.name, pattern)


def _matching(ctx: Context, patterns: Iterable[str]) -> list[Path]:
    patterns = list(patterns)
    return [f for f in ctx.files if any(_matches(f, ctx.root, p) for p in patterns)]


def plan_runs(scanner: dict, ctx: Context) -> list[Run]:
    """Return the invocations for this scanner. Empty means not applicable."""
    if patterns := scanner.get("per_project"):
        dirs: set[Path] = set()
        for f in ctx.files:
            rel = f.relative_to(ctx.root).as_posix()
            for p in patterns:
                if rel == p or rel.endswith("/" + p):
                    # config/application.rb → the directory *containing* config/
                    dirs.add(f.parents[p.count("/")])
        return [Run(cwd=d) for d in sorted(dirs)]
    if patterns := scanner.get("per_file"):
        return [Run(cwd=ctx.root, files=[f]) for f in _matching(ctx, patterns)]
    if patterns := scanner.get("files"):
        found = _matching(ctx, patterns)
        return [
            Run(cwd=ctx.root, files=found[i : i + FILES_PER_RUN])
            for i in range(0, len(found), FILES_PER_RUN)
        ]
    if names := scanner.get("dirs"):
        # Build output lives in SKIP_DIRS, so look next to each source directory.
        parents = {ctx.root} | {
            p for f in ctx.files for p in f.parents if p.is_relative_to(ctx.root)
        }
        found = sorted(p / n for p in parents for n in names if (p / n).is_dir())
        return [Run(cwd=ctx.root, files=found)] if found else []
    return [Run(cwd=ctx.root)]


def _semgrep_configs(files: Iterable[Path]) -> list[str]:
    override = os.environ.get("YOBITSUGI_SEMGREP_CONFIG", "")
    packs = [c.strip() for c in override.split(",") if c.strip()]
    if not packs:
        suffixes = {f.suffix for f in files}
        packs = [
            *SEMGREP_PACKS,
            *(p for exts, p in SEMGREP_LANGUAGE_PACKS.items() if suffixes & exts),
        ]
    return [arg for pack in packs for arg in ("--config", pack)]


def _osv_lockfiles(files: Iterable[Path]) -> list[str]:
    args: list[str] = []
    if os.environ.get("YOBITSUGI_OSV_OFFLINE"):
        # Match against a downloaded copy of the database; no package names leave the machine.
        args += ["--offline-vulnerabilities", "--download-offline-databases", "--no-resolve"]
    for f in files:
        # osv-scanner picks its parser by file name; tell it what requirements-dev.txt is.
        is_req = fnmatch.fnmatch(f.name, "requirements*.txt")
        # An explicit empty parser keeps a ":" inside the path from being read as one.
        args += ["-L", f"{'requirements.txt' if is_req else ''}:{f}"]
    return args


def _is_umbrella(project: Path) -> bool:
    """Is this Elixir project only a container for the apps in apps/?"""
    try:
        return "apps_path:" in (project / "mix.exs").read_text("utf-8", errors="replace")
    except OSError:
        return False


def build_command(scanner: dict, run: Run, ctx: Context, out_file: Path) -> list[str]:
    """Expand the placeholders of a registry command into an argument list."""
    exclude_file = ctx.raw_dir.parent / "exclude-paths.txt"
    lists: dict[str, list[str]] = {
        "{files}": [str(f) for f in run.files],
        "{osv_lockfiles}": _osv_lockfiles(run.files),
        "{semgrep_configs}": _semgrep_configs(ctx.files),
        # `.env` is skipped as a directory, but a `.env` *file* must be scanned.
        "{semgrep_excludes}": [f"--exclude={d}" for d in sorted(SKIP_DIRS - {".env"})],
        # Sobelow rejects an umbrella without this flag, and a single app with it.
        "{sobelow_workspace}": ["--workspace"] if _is_umbrella(run.cwd) else [],
        "{trufflehog_verify}": [] if ctx.verify_secrets else ["--no-verification"],
    }
    scalars = {
        "{root}": str(ctx.root),
        "{out}": str(out_file),
        "{file}": str(run.files[0]) if run.files else "",
        "{exclude_file}": str(exclude_file),
        "{eslint_config}": str(ESLINT_CONFIG),
        "{ps_script}": str(PS_SCRIPT),
        "{bandit_excludes}": ",".join(f"./{d}/*,./*/{d}/*" for d in sorted(SKIP_DIRS)),
    }
    cmd: list[str] = []
    for token in scanner["command"]:
        if token in lists:
            cmd.extend(lists[token])
        else:
            cmd.append(scalars.get(token, token))
    return cmd


# ---------- Redaction ---------------------------------------------------------------

REDACTED = "[REDACTED]"
_TRUFFLEHOG_SECRET_KEYS = ("Raw", "RawV2", "Redacted", "SecretParts", "StructuredData", "ExtraData")


def _strings(value: object) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def sanitize_trufflehog(raw: str, secrets: set[str]) -> str:
    """Drop secret values from trufflehog's output, remembering them in `secrets`."""
    out: list[str] = []
    for line in raw.splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict) or "DetectorName" not in rec:
            continue
        for key in ("Raw", "RawV2", "SecretParts"):
            for value in _strings(rec.get(key)):
                # Multi-line secrets (private keys) leak line by line in snippets.
                secrets.update(p for p in (value, *value.split("\n")) if len(p.strip()) >= 6)
        for key in _TRUFFLEHOG_SECRET_KEYS:
            rec.pop(key, None)
        out.append(json.dumps(rec))
    return "\n".join(out)


def scrub(text: str, secrets: Iterable[str]) -> str:
    """Replace known secret values, including their JSON-escaped form."""
    for s in sorted(secrets, key=len, reverse=True):
        text = text.replace(s, REDACTED)
        escaped = json.dumps(s)[1:-1]
        if escaped != s:
            text = text.replace(escaped, REDACTED)
    return text


# ---------- Running -----------------------------------------------------------------


def _missing_report(scanner: dict) -> dict:
    report = {
        "name": scanner["name"],
        "status": "skipped_missing_tool",
        "binary": scanner["binary"],
    }
    install = scanner.get("install") or {}
    report["install_method"] = install.get("method", "manual")
    for key in ("package", "hint"):
        if install.get(key):
            report[f"install_{key}"] = install[key]
    return report


def _run_process(scanner: dict, run: Run, ctx: Context, out_file: Path) -> dict:
    cmd = build_command(scanner, run, ctx, out_file)
    # Resolve through our PATH: subprocess would otherwise use the parent's
    # PATH on some platforms, and Windows needs the .cmd/.exe suffix.
    cmd[0] = tools.which(scanner["binary"], ctx.env) or cmd[0]
    result: dict = {"cwd": str(run.cwd), "raw": out_file.name}
    if scanner.get("per_file"):
        result["file"] = str(run.files[0])
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=scanner.get("timeout", 600),
            cwd=str(run.cwd),
            env=ctx.env,
        )
    except subprocess.TimeoutExpired:
        return result | {
            "status": "timeout",
            "error": f"timed out after {scanner.get('timeout', 600)}s",
        }
    except OSError as e:
        return result | {"status": "error", "error": str(e)}

    stdout = proc.stdout.decode("utf-8", errors="replace")
    stderr = proc.stderr.decode("utf-8", errors="replace")
    output = scanner.get("output", "stdout")
    if output == "file":
        text = out_file.read_text("utf-8", errors="replace") if out_file.exists() else ""
    else:
        text = stderr if output == "stderr" else stdout
    if scanner["name"] == "trufflehog":
        text = sanitize_trufflehog(text, ctx.secrets)
    out_file.write_text(text, encoding="utf-8")

    result["exit_code"] = proc.returncode
    result["stderr_tail"] = stderr[-2000:] if output != "stderr" else ""

    if (marker := scanner.get("missing_if")) and marker in stderr:
        return result | {"status": "skipped_missing_tool"}
    marker = scanner.get("not_applicable_if")
    if marker and marker in stderr:
        reason = next((ln for ln in stderr.splitlines() if marker in ln), marker)
        return result | {"status": "not_applicable", "reason": reason[-300:], "incomplete": True}
    if proc.returncode not in scanner.get("ok_codes", [0]):
        return result | {"status": "error", "error": _error_line(stderr, proc.returncode)}
    if not text.strip() and not scanner.get("empty_ok"):
        return result | {"status": "error", "error": f"produced no output (exit {proc.returncode})"}
    return result | {"status": "ok"}


def _error_line(stderr: str, code: int) -> str:
    lines = [re.sub(r"\x1b\[[0-9;]*m", "", ln).strip() for ln in stderr.splitlines() if ln.strip()]
    return f"exit {code}: {lines[-1][:300]}" if lines else f"exit {code}"


def run_one(scanner: dict, ctx: Context) -> dict:
    """Run a scanner over everything it applies to. Returns its report entry."""
    name = scanner["name"]
    # Check applicability first: no point telling users to install gosec for a
    # repo without a Go module.
    runs = plan_runs(scanner, ctx)
    if not runs:
        return {"name": name, "status": "not_applicable", "reason": "no matching files"}
    if not have_tool(scanner["binary"], ctx.env):
        return _missing_report(scanner)

    ext = scanner.get("format", "json")
    results = []
    for i, run in enumerate(runs):
        suffix = f"@{i}" if len(runs) > 1 else ""
        results.append(_run_process(scanner, run, ctx, ctx.raw_dir / f"{name}{suffix}.{ext}"))

    statuses = [r["status"] for r in results]
    if "skipped_missing_tool" in statuses:
        return _missing_report(scanner)
    # One failed run makes the scanner as a whole incomplete.
    status = next((s for s in ("error", "timeout", "ok") if s in statuses), "not_applicable")
    report: dict = {"name": name, "status": status, "runs": results}
    for key in ("error", "reason"):
        if msgs := [r[key] for r in results if key in r]:
            report[key] = msgs[0]
    if any(r.get("incomplete") for r in results):
        report["incomplete"] = True
    return report


def is_complete(report: dict | None) -> bool:
    """Did this scanner give a trustworthy answer for the whole repo?

    None (not in the report at all) means its language is no longer in the repo,
    which is an answer too.
    """
    if report is None:
        return True
    return report["status"] in COMPLETED and not report.get("incomplete")


def _resolve_max_workers(cli_value: int | None) -> int:
    """CLI flag > env var > DEFAULT_MAX_WORKERS. Always at least 1."""
    if cli_value is not None:
        return max(1, cli_value)
    env_value = os.environ.get("YOBITSUGI_SCAN_CONCURRENCY")
    if env_value:
        try:
            return max(1, int(env_value))
        except ValueError:
            sys.stderr.write(f"[scan] ignoring invalid YOBITSUGI_SCAN_CONCURRENCY={env_value!r}\n")
    return DEFAULT_MAX_WORKERS


def select_scanners(
    registry: dict,
    languages: Iterable[str],
    only: Iterable[str] | None = None,
    extra: Iterable[str] | None = None,
) -> tuple[list[dict], list[str]]:
    """Return (scanners to run, names filtered out by --only)."""
    only_set, extra_set = set(only or ()), set(extra or ())
    chosen: list[dict] = []
    not_selected: list[str] = []
    seen: set[str] = set()
    for lang in [*languages, "_cross_language"]:
        for scanner in registry.get(lang) or []:
            name = scanner["name"]
            if name in seen:
                continue
            seen.add(name)
            if only_set and name not in only_set | extra_set:
                not_selected.append(name)
            elif scanner.get("optional") and name not in only_set | extra_set:
                continue
            else:
                chosen.append(scanner)
    return chosen, not_selected


def known_scanners(registry: dict) -> set[str]:
    return {s["name"] for scanners in registry.values() for s in scanners or []}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Run the scanners matching the detected languages.")
    p.add_argument("--workspace", required=True, type=Path)
    p.add_argument("--root", required=True, type=Path)
    p.add_argument("--only", nargs="*", help="Run only these scanners.")
    p.add_argument("--with", dest="extra", nargs="*", help="Also run these optional scanners.")
    p.add_argument("--concurrency", type=int, default=None)
    p.add_argument("--sequential", action="store_true")
    p.add_argument("--verify-secrets", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    return run(argv)[0]


def run(argv: list[str] | None = None) -> tuple[int, set[str]]:
    """Run the scan. Returns (exit code, secret values seen — never write these to disk)."""
    args = build_parser().parse_args(argv)
    root: Path = args.root.resolve()
    workspace: Path = args.workspace.resolve()

    languages_file = workspace / "languages.json"
    if not languages_file.exists():
        sys.stderr.write(f"[scan] {languages_file} not found. Run detection first.\n")
        return 1, set()
    languages = list(json.loads(languages_file.read_text("utf-8")).get("languages", {}))

    registry = load_registry()
    unknown = (set(args.only or ()) | set(args.extra or ())) - known_scanners(registry)
    if unknown:
        sys.stderr.write(
            f"[scan] unknown scanner(s): {', '.join(sorted(unknown))}. "
            f"Known: {', '.join(sorted(known_scanners(registry)))}\n"
        )
        return 2, set()

    raw_dir = workspace / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    # Leftovers from an earlier scan would be parsed as if they were current.
    # Only touch files we could have written: --out may point anywhere.
    for old in raw_dir.iterdir():
        if old.is_file() and old.stem.split("@")[0] in known_scanners(registry):
            old.unlink()

    to_run, not_selected = select_scanners(registry, languages, args.only, args.extra)

    env = tools.scanner_env()
    # trufflehog takes a file of regexes, matched against paths like ./a/b.
    (workspace / "exclude-paths.txt").write_text(
        "".join(f"(^|[/\\\\]){re.escape(d)}[/\\\\]\n" for d in sorted(SKIP_DIRS)), encoding="utf-8"
    )
    ctx = Context(
        root=root,
        raw_dir=raw_dir,
        env=env,
        verify_secrets=args.verify_secrets,
        files=list(iter_files(root, extra_skip=[workspace])),
    )

    reports: list[dict] = []
    if to_run:
        max_workers = 1 if args.sequential else _resolve_max_workers(args.concurrency)
        reports = _run_all(to_run, ctx, min(max_workers, len(to_run)))
    else:
        print("[scan] no scanners matched detected languages")

    if ctx.secrets:
        for raw in raw_dir.iterdir():
            text = raw.read_text("utf-8", errors="replace")
            cleaned = scrub(text, ctx.secrets)
            if cleaned != text:
                raw.write_text(cleaned, encoding="utf-8")

    reports += [{"name": n, "status": "not_selected"} for n in not_selected]
    report = {
        "schema_version": SCHEMA_VERSION,
        "root": str(root),
        "languages": languages,
        "scanners": reports,
    }
    (workspace / "scan_report.json").write_text(
        scrub(json.dumps(report, indent=2), ctx.secrets), encoding="utf-8"
    )
    print(f"[scan] wrote {workspace / 'scan_report.json'}")
    _print_problems(reports)
    return 0, ctx.secrets


def _run_all(to_run: list[dict], ctx: Context, max_workers: int) -> list[dict]:
    """Run scanners concurrently; the result keeps registry order."""
    width = max(len(s["name"]) for s in to_run)
    print(f"[scan] running {len(to_run)} scanners against {ctx.root} ({max_workers} at a time)")
    started = time.monotonic()

    def timed(scanner: dict) -> tuple[dict, float]:
        t0 = time.monotonic()
        return run_one(scanner, ctx), time.monotonic() - t0

    reports: list[dict] = [{} for _ in to_run]
    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="yobi-scan") as pool:
        futures = {pool.submit(timed, s): i for i, s in enumerate(to_run)}
        for fut in as_completed(futures):
            i = futures[fut]
            name = to_run[i]["name"]
            try:
                rep, elapsed = fut.result()
            except Exception as e:  # one broken scanner must not sink the scan
                rep, elapsed = {"name": name, "status": "error", "error": str(e)}, 0.0
            reports[i] = rep
            mark = "✗" if rep["status"] in FAILED else "✓" if rep["status"] == "ok" else "-"
            print(f"  {mark} {name:<{width}}  {rep['status']:<22}  {elapsed:>5.1f}s", flush=True)
    print(f"[scan] all scanners done in {time.monotonic() - started:.1f}s")
    return reports


def _print_problems(reports: list[dict]) -> None:
    failed = [r for r in reports if r["status"] in FAILED]
    if failed:
        print(f"\n[scan] {len(failed)} scanner(s) FAILED — their results are missing, not clean:")
        for r in failed:
            print(f"  - {r['name']}: {r.get('error', r['status'])}")

    missing = [r for r in reports if r["status"] == "skipped_missing_tool"]
    if missing:
        print(f"\n[scan] {len(missing)} scanner(s) skipped — binary not found:")
        for r in missing:
            hint = (
                "yobitsugi install-scanners"
                if r["install_method"] == "pip"
                else r.get("install_hint") or r["install_method"]
            )
            print(f"  - {r['name']:<14}  {hint}")


if __name__ == "__main__":
    sys.exit(main())
