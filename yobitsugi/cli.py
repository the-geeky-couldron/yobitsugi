"""yobitsugi CLI entrypoint — the *thin* binary half of a skill-first tool.

The skill (data/SKILL.md) is a runbook for the host AI assistant, which talks to
the user, writes the fixes and applies them with its own edit tool. This CLI does
only what needs a binary: run scanners, normalise and compare their results, keep
the fix log, render reports, and manage scanner installs. It never calls an LLM
and never edits the scanned repo.

Run `yobitsugi --help` for the subcommands. `yobitsugi <path>` is shorthand for
`yobitsugi scan <path>`.

Exit codes of `scan`: 0 done · 1/2 usage or setup problem · 3 findings at or above
--fail-on · 4 a scanner failed and --strict was given.
"""

from __future__ import annotations

import argparse
import datetime as dt
import io
import json
import sys
from collections.abc import Callable
from pathlib import Path

from yobitsugi import __version__
from yobitsugi.installers import INSTALLERS, get_installer

KNOWN_SUBCOMMANDS = {
    "version",
    "list-platforms",
    "detect-platforms",
    "install",
    "uninstall",
    "scan",
    "findings",
    "summary",
    "record",
    "diff",
    "report",
    "install-scanners",
    "uninstall-scanners",
    "list-scanners",
    "bootstrap",
}


def cmd_version(_args: argparse.Namespace) -> int:
    print(f"yobitsugi {__version__}")
    return 0


def cmd_list_platforms(_args: argparse.Namespace) -> int:
    print("Supported platforms:")
    for name, cls in sorted(INSTALLERS.items()):
        inst = cls()
        present = "✓ detected" if inst.is_present() else "  not detected"
        print(f"  {name:12s} {inst.display_name:24s} {present}")
    return 0


def cmd_detect_platforms(_args: argparse.Namespace) -> int:
    detected = [n for n, cls in INSTALLERS.items() if cls().is_present()]
    if not detected:
        print("No supported AI assistants detected on this machine.")
        return 1
    print("Detected:")
    for n in detected:
        print(f"  {n}")
    return 0


def cmd_install(args: argparse.Namespace) -> int:
    if args.platform:
        platforms = [args.platform]
    else:
        platforms = [n for n, cls in INSTALLERS.items() if cls().is_present()]
        if not platforms:
            print(
                "No supported assistants detected. Pass --platform to force install.",
                file=sys.stderr,
            )
            return 1
        print(f"Detected assistants: {', '.join(platforms)}")

    for name in platforms:
        try:
            installer = get_installer(name)
        except KeyError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        print(installer.install(scope=args.scope))
        print()
    return 0


def cmd_uninstall(args: argparse.Namespace) -> int:
    platforms = [args.platform] if args.platform else list(INSTALLERS)
    for name in platforms:
        try:
            installer = get_installer(name)
        except KeyError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        print(installer.uninstall(scope=args.scope))
    return 0


EXIT_FINDINGS = 3
EXIT_INCOMPLETE = 4


def cmd_scan(args: argparse.Namespace) -> int:
    """detect → scan → parse → snapshot → summary. Read-only for the scanned repo."""
    from yobitsugi.core import detect, fixes, parse, scan

    root = args.path.resolve()
    if not root.is_dir():
        print(f"error: {args.path} is not a directory", file=sys.stderr)
        return 1
    workspace = args.out or (
        Path.home()
        / ".yobitsugi"
        / f"{root.name or 'root'}-{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}"
    )
    # Findings describe how to attack the repo, so keep them private to the user.
    workspace.mkdir(parents=True, exist_ok=True, mode=0o700)
    previous = fixes.previous_root(workspace)
    if previous and previous != str(root):
        print(
            f"error: {workspace} holds scans of {previous}, not {root}. Use another --out.",
            file=sys.stderr,
        )
        return 1
    print(f"workspace: {workspace}")

    scan_argv = ["--workspace", str(workspace), "--root", str(root)]
    if args.sequential:
        scan_argv.append("--sequential")
    elif args.concurrency is not None:
        scan_argv.extend(["--concurrency", str(args.concurrency)])
    if args.verify_secrets:
        scan_argv.append("--verify-secrets")
    if args.only:
        scan_argv.extend(["--only", *args.only])
    if args.extra:
        scan_argv.extend(["--with", *args.extra])

    def _go() -> int:
        print("\n=== detect ===")
        if rc := detect.main(["--root", str(root), "--out", str(workspace)]):
            return rc
        print("\n=== scan ===")
        rc, secrets = scan.run(scan_argv)
        if rc:
            return rc
        print("\n=== parse ===")
        if rc := parse.main(["--workspace", str(workspace)], secrets=secrets):
            return rc
        number = fixes.snapshot(workspace)

        from yobitsugi.core import summary as summary_mod

        summary_mod.render(workspace, mode="rich")
        if number > 1:
            _print_diff(fixes.build_status(workspace))
        return _gate(workspace, args)

    return _with_optional_ephemeral_tools(_go, args, root=root)


def _gate(workspace: Path, args: argparse.Namespace) -> int:
    """Turn the result into an exit code for CI."""
    from yobitsugi.core import fixes
    from yobitsugi.core.parse import SEVERITY_ORDER

    status = fixes.build_status(workspace)
    failed = [s["name"] for s in status["scanners"] if s["status"] in ("error", "timeout")]
    if args.fail_on:
        limit = SEVERITY_ORDER.index(args.fail_on.upper())
        blocking = [
            f
            for f in status["findings"]
            if f["present"]
            and f["outcome"] not in fixes.DISPOSITIONS
            and SEVERITY_ORDER.index(f["severity"]) <= limit
        ]
        if blocking:
            print(f"[gate] FAILED: {len(blocking)} finding(s) at or above {args.fail_on.upper()}")
            return EXIT_FINDINGS
        print(f"[gate] passed: no findings at or above {args.fail_on.upper()}")
        if failed and not args.strict:
            print(
                f"[gate] warning: {', '.join(failed)} did not complete; use --strict to fail on this"
            )
    if failed and args.strict:
        print(f"[gate] FAILED: scanner(s) did not complete: {', '.join(failed)}")
        return EXIT_INCOMPLETE
    return 0


def _with_optional_ephemeral_tools(
    fn: Callable[[], int],
    args: argparse.Namespace,
    root: Path,
) -> int:
    """With --ephemeral-tools, install what this repo needs into a temp dir, run
    `fn`, and delete it. Otherwise run `fn` with whatever is already installed."""
    if not args.ephemeral_tools:
        return fn()

    from yobitsugi.core import scan, tools

    registry = _load_scanner_registry()
    languages = _quick_detect_languages(root)
    wanted, _ = scan.select_scanners(registry, languages, args.only, args.extra)
    names = [s["name"] for s in wanted]

    with tools.ephemeral_tools_dir() as tmp:
        print(
            f"[ephemeral-tools] {tmp} (detected: {', '.join(languages) or 'nothing'})", flush=True
        )
        # Pre-filtered to the scanners this run will use.
        installed, failed = tools.install_missing_pip_scanners({"selected": wanted}, languages=None)
        if installed:
            print(f"[ephemeral-tools] installed: {', '.join(installed)}")
        if failed:
            print(f"[ephemeral-tools] failed to install: {', '.join(failed)}")

        if not args.no_fetch_native:
            results = tools.install_missing_native_tools(names)
            if "eslint" in names and tools.which("eslint") is None:
                results.append(("eslint", *tools.install_eslint_into_tools_dir()))
            for _name, ok, msg in results:
                print(f"[ephemeral-tools] {'' if ok else 'FAILED: '}{msg}", flush=True)
        try:
            return fn()
        finally:
            print(f"[ephemeral-tools] tearing down {tmp}")


def _quick_detect_languages(root: Path) -> list[str]:
    """Pre-sniff languages so the ephemeral install only pulls the scanners
    the repo actually needs. Returns [] on any error so the caller falls back
    to installing every pip scanner."""
    try:
        from yobitsugi.core import detect

        counts, _skipped = detect.detect(root)
        return list(counts.keys())
    except Exception:
        return []


def cmd_findings(args: argparse.Namespace) -> int:
    findings_path = args.workspace / "findings.json"
    if not findings_path.exists():
        print(f"no findings.json in {args.workspace}", file=sys.stderr)
        return 1
    findings = json.loads(findings_path.read_text(encoding="utf-8"))
    if args.severity:
        wanted = {s.upper() for s in args.severity}
        findings = [f for f in findings if f["severity"] in wanted]
    if args.type:
        findings = [f for f in findings if f["type"] in args.type]
    if args.json:
        print(json.dumps(findings, indent=2))
        return 0
    for f in findings:
        loc = f.get("file") or "?"
        if f.get("line"):
            loc += f":{f['line']}"
        print(f"[{f['severity']:8s}] {f['type']:28s} {loc}  ({f.get('tool', '?')})")
        msg = f.get("description") or f.get("title") or ""
        if msg:
            print(f"           {msg[:120]}")
    print(f"\n{len(findings)} findings")
    return 0


def cmd_summary(args: argparse.Namespace) -> int:
    """Render the workspace's findings/scan_report as tables."""
    from yobitsugi.core import summary as summary_mod

    if not args.workspace.is_dir():
        print(f"[summary] no such workspace: {args.workspace}", file=sys.stderr)
        return 1
    summary_mod.render(args.workspace, mode=args.format)
    return 0


def cmd_record(args: argparse.Namespace) -> int:
    """Log what was done about one finding."""
    from yobitsugi.core import fixes

    try:
        entry = fixes.record(
            args.workspace,
            args.id,
            args.status,
            args.summary,
            files=args.files,
            old_version=args.old_version,
            new_version=args.new_version,
        )
    except fixes.FixError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"recorded {entry['id']}: {entry['status']} — {entry['summary']}")
    return 0


def _print_diff(status: dict) -> None:
    from yobitsugi.core import fixes

    print(f"Compared {status['scans']} scan(s):")
    for outcome in ("fixed", "open", "new", "unverified", *fixes.DISPOSITIONS):
        rows = [r for r in status["findings"] if r["outcome"] == outcome]
        if not rows and outcome not in ("fixed", "open", "new"):
            continue
        print(f"\n{outcome}: {len(rows)}")
        for r in rows:
            print(f"  {r['id']}  {r['severity']:<8}  {fixes.location(r)}  {r['title'][:80]}")
            if detail := fixes.how_fixed(r):
                print(f"      {detail}")
            if outcome == "unverified":
                print(f"      {r['verification']}")


def cmd_diff(args: argparse.Namespace) -> int:
    """Compare the first and latest scan. Exit 1 if anything new appeared."""
    from yobitsugi.core import fixes

    try:
        status = fixes.build_status(args.workspace)
    except fixes.FixError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(status, indent=2, ensure_ascii=False))
    else:
        _print_diff(status)
    return 1 if status["counts"]["new"] else 0


def cmd_report(args: argparse.Namespace) -> int:
    from yobitsugi.core import fixes, report

    try:
        text = report.render(args.workspace, args.format)
    except fixes.FixError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    if args.output:
        args.output.write_text(text + "\n", encoding="utf-8")
        print(f"wrote {args.output}")
    else:
        print(text)
    return 0


def _load_scanner_registry() -> dict:
    from yobitsugi.core import scan

    return scan.load_registry()


def cmd_list_scanners(_args: argparse.Namespace) -> int:
    """Print every known scanner, what it covers, and whether it is available."""
    from yobitsugi.core import tools

    covers: dict[str, list[str]] = {}
    scanners: dict[str, dict] = {}
    for lang, entries in _load_scanner_registry().items():
        for s in entries or []:
            covers.setdefault(s["name"], []).append("any" if lang == "_cross_language" else lang)
            scanners[s["name"]] = s

    print(f"{'scanner':<14}  {'available':<9}  {'covers':<24}  install")
    print("-" * 90)
    for name, s in scanners.items():
        install = s.get("install") or {}
        how = (
            f"yobitsugi install-scanners ({install['package']})"
            if install.get("method") == "pip"
            else install.get("hint") or install.get("method", "manual")
        )
        available = "yes" if tools.which(s["binary"]) else "no"
        opt = " [opt-in]" if s.get("optional") else ""
        print(f"{name:<14}  {available:<9}  {', '.join(covers[name]) + opt:<24}  {how}")
    return 0


def cmd_install_scanners(args: argparse.Namespace) -> int:
    """Install the Python scanners into yobitsugi's isolated venv."""
    from yobitsugi.core import tools

    registry = _load_scanner_registry()
    binaries = {s["binary"] for entries in registry.values() for s in entries or []}
    missing = binaries if args.all else {b for b in binaries if tools.which(b) is None}
    targets = tools.build_install_plans(registry, missing_binaries=missing)
    pip_targets = [
        p for p in targets if p.method == "pip" and (args.all or not p.already_installed)
    ]
    other_targets = [p for p in targets if p.method != "pip"]

    failures: list[str] = []
    if pip_targets:
        print(f"[install-scanners] managed venv: {tools.VENV_DIR}")
        tools.ensure_venv()
        for plan in pip_targets:
            print(f"  - {plan.name} ({plan.package})", end=" ... ", flush=True)
            ok, msg = tools.install_python_tool(plan.name, plan.package or plan.name)
            print(("ok: " if ok else "FAILED: ") + msg)
            if not ok:
                failures.append(plan.name)
    else:
        print("[install-scanners] no Python scanners need installing.")

    if other_targets:
        print("\n[install-scanners] non-Python scanners:")
        for plan in other_targets:
            print(f"  - {plan.name:<14}  {plan.hint or f'install via {plan.method}'}")
    if failures:
        print(f"\n[install-scanners] {len(failures)} failed: {', '.join(failures)}")
        return 1
    return 0


def cmd_bootstrap(args: argparse.Namespace) -> int:
    """Install the non-Python scanners into ~/.yobitsugi/tools/, without sudo."""
    from yobitsugi.core import tools

    available = [*tools.NATIVE_TOOLS, "eslint"]
    rc = 0
    for name in args.scanner or available:
        if name not in available:
            print(f"[bootstrap] unknown scanner: {name} (choose from {', '.join(available)})")
            rc = 1
            continue
        if found := tools.which(name):
            print(f"[bootstrap] {name}: already installed at {found}")
            continue
        if args.dry_run:
            what = (
                f"npm install {' '.join(tools.ESLINT_PACKAGES)}"
                if name == "eslint"
                else f"download {tools.NATIVE_TOOLS[name].repo} {tools.NATIVE_TOOLS[name].version} "
                "(checksum verified)"
            )
            print(f"[bootstrap] {name}: would {what} into {tools.TOOLS_DIR}")
            continue
        ok, msg = (
            tools.install_eslint_into_tools_dir()
            if name == "eslint"
            else tools.install_native_tool(name)
        )
        print(f"[bootstrap] {'' if ok else 'FAILED: '}{msg}")
        rc = rc if ok else 1
    return rc


def cmd_uninstall_scanners(_args: argparse.Namespace) -> int:
    from yobitsugi.core import tools

    removed = tools.uninstall_all()
    if removed:
        print(f"[uninstall-scanners] removed {removed}")
    else:
        print("[uninstall-scanners] nothing to remove.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="yobitsugi",
        description=(
            "Skill-first SAST/SCA tool. The CLI here only scans and reports — "
            "fix generation and application live in the host AI assistant. "
            "Works with Claude Code, Codex, Cursor, Gemini CLI, Aider, OpenCode, "
            "and GitHub Copilot CLI."
        ),
    )
    p.add_argument("--version", action="version", version=f"yobitsugi {__version__}")
    sub = p.add_subparsers(dest="cmd")

    sub.add_parser("version", help="Print version and exit.").set_defaults(func=cmd_version)
    sub.add_parser(
        "list-platforms", help="List all supported AI assistants and whether each is installed."
    ).set_defaults(func=cmd_list_platforms)
    sub.add_parser(
        "detect-platforms", help="Print only the assistants detected on this machine."
    ).set_defaults(func=cmd_detect_platforms)

    p_install = sub.add_parser(
        "install",
        help="Register the /yobitsugi skill with an AI assistant.",
    )
    p_install.add_argument(
        "--platform",
        choices=sorted(INSTALLERS),
        help="Install for one specific assistant. Default: every detected one.",
    )
    p_install.add_argument(
        "--scope",
        choices=["user", "project"],
        default="user",
        help="Install globally (user) or in the current repo (project).",
    )
    p_install.set_defaults(func=cmd_install)

    p_uninstall = sub.add_parser("uninstall", help="Remove the /yobitsugi skill.")
    p_uninstall.add_argument("--platform", choices=sorted(INSTALLERS))
    p_uninstall.add_argument("--scope", choices=["user", "project"], default="user")
    p_uninstall.set_defaults(func=cmd_uninstall)

    p_scan = sub.add_parser(
        "scan",
        help=(
            "Detect languages, run scanners, normalise to findings.json. "
            "This is the only scanning entrypoint — fix generation is owned "
            "by the host AI assistant via the installed skill."
        ),
    )
    p_scan.add_argument("path", type=Path)
    p_scan.add_argument(
        "--out", type=Path, help="Workspace dir (default: ~/.yobitsugi/<name>-<ts>/)."
    )
    p_scan.add_argument(
        "--ephemeral-tools",
        action="store_true",
        help="Install the scanners this repo needs into a temp dir and delete it afterwards.",
    )
    p_scan.add_argument(
        "--no-fetch-native",
        action="store_true",
        help="With --ephemeral-tools, install only the pip scanners (no binary or npm downloads).",
    )
    p_scan.add_argument(
        "--concurrency",
        type=int,
        default=None,
        help="Max scanners to run in parallel (default 6, or $YOBITSUGI_SCAN_CONCURRENCY).",
    )
    p_scan.add_argument("--sequential", action="store_true", help="Run scanners one at a time.")
    p_scan.add_argument("--only", nargs="+", metavar="SCANNER", help="Run only these scanners.")
    p_scan.add_argument(
        "--with",
        dest="extra",
        nargs="+",
        metavar="SCANNER",
        help="Also run these opt-in scanners (e.g. checkov).",
    )
    p_scan.add_argument(
        "--verify-secrets",
        action="store_true",
        help="Let trufflehog test each candidate secret against its provider's API.",
    )
    p_scan.add_argument(
        "--fail-on",
        type=str.lower,
        choices=["critical", "high", "medium", "low"],
        help=f"Exit {EXIT_FINDINGS} if there are findings at or above this severity.",
    )
    p_scan.add_argument(
        "--strict",
        action="store_true",
        help=f"Exit {EXIT_INCOMPLETE} if any scanner fails or times out.",
    )
    p_scan.set_defaults(func=cmd_scan)

    p_find = sub.add_parser("findings", help="Pretty-print findings.json from a workspace.")
    p_find.add_argument("workspace", type=Path)
    p_find.add_argument("--severity", nargs="*", help="Filter by severity.")
    p_find.add_argument("--type", nargs="*", help="Filter by vuln type.")
    p_find.add_argument("--json", action="store_true", help="Output raw JSON.")
    p_find.set_defaults(func=cmd_findings)

    p_sum = sub.add_parser(
        "summary",
        help=(
            "Render the workspace report (findings, missing scanners, recommended "
            "next actions) as tables for the host assistant to display."
        ),
    )
    p_sum.add_argument("workspace", type=Path)
    p_sum.add_argument(
        "--format",
        choices=["rich", "markdown", "json"],
        default="rich",
        help="'rich' = colored terminal tables (default), "
        "'markdown' = drop-into-chat markdown tables for AI assistants, "
        "'json' = structured data.",
    )
    p_sum.set_defaults(func=cmd_summary)

    p_rec = sub.add_parser("record", help="Log what was done about a finding.")
    p_rec.add_argument("workspace", type=Path)
    p_rec.add_argument("id", help="Finding id, or a unique prefix of it.")
    p_rec.add_argument(
        "--status", required=True, choices=["applied", "skipped", "false-positive", "accepted-risk"]
    )
    p_rec.add_argument("--summary", required=True, help="What was changed, or why it was not.")
    p_rec.add_argument("--files", nargs="+", help="Files changed by the fix.")
    p_rec.add_argument("--old-version", help="For dependency upgrades.")
    p_rec.add_argument("--new-version", help="For dependency upgrades.")
    p_rec.set_defaults(func=cmd_record)

    p_diff = sub.add_parser(
        "diff",
        help="Compare the first and latest scan: fixed, open, new. Exit 1 if anything is new.",
    )
    p_diff.add_argument("workspace", type=Path)
    p_diff.add_argument("--json", action="store_true")
    p_diff.set_defaults(func=cmd_diff)

    p_rep = sub.add_parser("report", help="Report how every finding was fixed and verified.")
    p_rep.add_argument("workspace", type=Path)
    p_rep.add_argument(
        "--format", choices=["markdown", "html", "json", "sarif"], default="markdown"
    )
    p_rep.add_argument("--output", "-o", type=Path, help="Write to a file instead of stdout.")
    p_rep.set_defaults(func=cmd_report)

    sub.add_parser(
        "list-scanners",
        help="Show every supported scanner, its install method, and whether it's available.",
    ).set_defaults(func=cmd_list_scanners)

    p_is = sub.add_parser(
        "install-scanners",
        help="Install missing Python scanners into yobitsugi's isolated venv.",
    )
    p_is.add_argument(
        "--all",
        action="store_true",
        help="Install every supported Python scanner, even ones already on PATH.",
    )
    p_is.set_defaults(func=cmd_install_scanners)

    sub.add_parser(
        "uninstall-scanners",
        help="Delete ~/.yobitsugi/tools/ (managed venv + manifest).",
    ).set_defaults(func=cmd_uninstall_scanners)

    p_boot = sub.add_parser(
        "bootstrap",
        help="Install trufflehog, osv-scanner, hadolint and eslint into ~/.yobitsugi/tools/.",
    )
    p_boot.add_argument(
        "scanner",
        nargs="*",
        help="Which scanners to install. Default: all not-yet-installed native scanners.",
    )
    p_boot.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be installed, without doing it.",
    )
    p_boot.set_defaults(func=cmd_bootstrap)

    return p


def main(argv: list[str] | None = None) -> int:
    # Positional shortcut: `yobitsugi <path>` → `yobitsugi scan <path>`.
    if argv is None:
        argv = sys.argv[1:]
        # Windows consoles default to a legacy code page that can't print "→" or "✓".
        for stream in (sys.stdout, sys.stderr):
            if isinstance(stream, io.TextIOWrapper):
                stream.reconfigure(encoding="utf-8", errors="replace")
    if argv and argv[0] not in KNOWN_SUBCOMMANDS and not argv[0].startswith("-"):
        argv = ["scan", *argv]

    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.cmd:
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
