"""Walk a codebase and identify which languages and config formats it contains.

Extension-first: it is orders of magnitude faster than reading every file and
accurate enough to decide which *scanners* to run. The only content sniff is for
YAML, to tell Kubernetes manifests from everything else.

`iter_files()` is the single source of truth for "which files are in scope".
core/scan.py uses the same walk, so every scanner sees the same exclusions.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path

# Extension → language. We err on the side of broad coverage so scanners get a chance
# to run; if a language has no scanner registered, run_scanners.py just skips it.
EXTENSIONS: dict[str, str] = {
    # Python
    ".py": "Python",
    ".pyw": "Python",
    ".pyi": "Python",
    # JavaScript / TypeScript
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".mts": "TypeScript",
    ".cts": "TypeScript",
    ".vue": "Vue",
    ".svelte": "Svelte",
    # Java / JVM
    ".java": "Java",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".scala": "Scala",
    ".sc": "Scala",
    # Go
    ".go": "Go",
    # Ruby
    ".rb": "Ruby",
    ".erb": "Ruby",
    ".rake": "Ruby",
    # PHP
    ".php": "PHP",
    ".phtml": "PHP",
    # C / C++
    ".c": "C",
    ".h": "C",
    ".cc": "C++",
    ".cpp": "C++",
    ".cxx": "C++",
    ".hpp": "C++",
    ".hh": "C++",
    # Rust
    ".rs": "Rust",
    # Shell
    ".sh": "Shell",
    ".bash": "Shell",
    ".zsh": "Shell",
    # Web / data
    ".html": "HTML",
    ".htm": "HTML",
    ".css": "CSS",
    ".scss": "CSS",
    ".sass": "CSS",
    ".sql": "SQL",
    # Containers / IaC
    ".dockerfile": "Docker",
    ".tf": "Terraform",
    ".tofu": "Terraform",
    ".yaml": "YAML",
    ".yml": "YAML",
    # Misc
    ".swift": "Swift",
    ".m": "Objective-C",
    ".cs": "C#",
    ".csproj": "C#",
    ".dart": "Dart",
    ".ex": "Elixir",
    ".exs": "Elixir",
    ".sol": "Solidity",
    ".ml": "OCaml",
    ".mli": "OCaml",
    ".clj": "Clojure",
    ".cljs": "Clojure",
    ".cljc": "Clojure",
    ".hs": "Haskell",
    ".cabal": "Haskell",
    ".r": "R",
    ".ps1": "PowerShell",
    ".psm1": "PowerShell",
    ".psd1": "PowerShell",
    ".bicep": "Bicep",
}

# Filename-based (no extension) hints.
FILENAMES: dict[str, str] = {
    "Dockerfile": "Docker",
    "Containerfile": "Docker",
    "Makefile": "Make",
    "Rakefile": "Ruby",
    "Gemfile": "Ruby",
    "requirements.txt": "Python",
    "Pipfile": "Python",
    "uv.lock": "Python",
    "poetry.lock": "Python",
    "pyproject.toml": "Python",
    "package.json": "JavaScript",
    "go.mod": "Go",
    "Cargo.toml": "Rust",
    "composer.json": "PHP",
    "pom.xml": "Java",
    "build.gradle": "Java",
    "mix.lock": "Elixir",
    "pubspec.lock": "Dart",
    "packages.lock.json": "C#",
    "packages.config": "C#",
    "stack.yaml.lock": "Haskell",
    "cabal.project.freeze": "Haskell",
    "renv.lock": "R",
}

# Never scanned: VCS metadata, virtualenvs, dependency trees, caches, build output.
# Shared by detection and by every scanner (see core/scan.py).
SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "bower_components",
        "vendor",
        "third_party",
        "site-packages",
        "venv",
        ".venv",
        "env",
        ".env",
        "virtualenv",
        ".tox",
        ".nox",
        ".eggs",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".cache",
        "dist",
        "build",
        ".build",
        "target",
        ".gradle",
        ".terraform",
        ".dart_tool",
        ".stack-work",
        "dist-newstyle",
        ".idea",
        ".vscode",
        "coverage",
        ".next",
        ".nuxt",
        ".yobitsugi",
    }
)

MAX_FILE_BYTES = 5_000_000


# Downloaded or generated code whose directory name is too common to skip
# everywhere: skipped only next to the file that gives it that meaning.
SKIP_BESIDE = {"mix.exs": {"deps", "_build"}, "renv.lock": {"renv"}}


def iter_files(root: Path, extra_skip: Iterable[Path] = ()) -> Iterator[Path]:
    """Yield every regular, non-symlink file under `root`, pruning SKIP_DIRS.

    `extra_skip` holds absolute directories to prune as well (e.g. a workspace
    that the user placed inside the repo). Order is deterministic.
    """
    skip = {Path(p).resolve() for p in extra_skip}
    for dirpath, dirnames, filenames in os.walk(root):
        beside = {d for marker in SKIP_BESIDE.keys() & set(filenames) for d in SKIP_BESIDE[marker]}
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in SKIP_DIRS
            and d not in beside
            and (not skip or (Path(dirpath) / d).resolve() not in skip)
        )
        for fn in sorted(filenames):
            full = Path(dirpath) / fn
            try:
                if full.is_symlink() or not full.is_file():
                    continue
            except OSError:
                continue
            yield full


def _yaml_dialect(path: Path) -> str | None:
    """What a YAML file configures, judging by its first 4 KiB."""
    try:
        with path.open("rb") as f:
            head = f.read(4096)
    except OSError:
        return None
    if b"apiVersion:" in head and b"kind:" in head:
        return "Kubernetes"
    if b"AWSTemplateFormatVersion" in head or re.search(rb"Type:\s*[\"']?AWS::", head):
        return "CloudFormation"
    if re.search(rb"^-?\s*hosts:", head, re.M) and re.search(rb"^\s+(tasks|roles):", head, re.M):
        return "Ansible"
    return None


def classify(path: Path, root: Path) -> list[str]:
    """Languages/config formats one file counts towards (usually 0 or 1)."""
    name = path.name
    lang = EXTENSIONS.get(path.suffix.lower()) or FILENAMES.get(name)
    if lang is None and name.startswith(("Dockerfile.", "Containerfile.")):
        lang = "Docker"
    langs = [lang] if lang else []
    if lang == "YAML":
        parent = path.relative_to(root).parent.as_posix()
        if parent == ".github/workflows" or name in ("action.yml", "action.yaml"):
            langs.append("GitHub Actions")
        elif name == ".gitlab-ci.yml":
            langs.append("GitLab CI")
        elif dialect := _yaml_dialect(path):
            langs.append(dialect)
    return langs


def detect(root: Path, extra_skip: Iterable[Path] = ()) -> tuple[dict[str, int], list[str]]:
    """Return (language → file_count, list of files skipped because they are huge)."""
    counts: Counter[str] = Counter()
    skipped: list[str] = []
    for full in iter_files(root, extra_skip):
        try:
            size = full.stat().st_size
        except OSError:
            continue
        # Absurdly large files are almost never source.
        if size > MAX_FILE_BYTES:
            skipped.append(str(full))
            continue
        counts.update(classify(full, root))
    return dict(counts), skipped


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Detect languages present in a codebase.")
    p.add_argument("--root", required=True, type=Path, help="Codebase root.")
    p.add_argument("--out", required=True, type=Path, help="Workspace dir.")
    args = p.parse_args(argv)

    if not args.root.is_dir():
        sys.stderr.write(f"[detect] root {args.root} is not a directory\n")
        return 1
    args.out.mkdir(parents=True, exist_ok=True)

    counts, skipped = detect(args.root, extra_skip=[args.out])
    out_path = args.out / "languages.json"
    payload = {
        "root": str(args.root.resolve()),
        "languages": counts,
        "skipped_large_files": skipped[:50],  # cap so the JSON stays reasonable
        "skipped_large_count": len(skipped),
    }
    with out_path.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    print(f"[detect] wrote {out_path}")
    for lang, n in sorted(counts.items(), key=lambda kv: -kv[1]):
        print(f"  {lang:<12} {n:>6} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
