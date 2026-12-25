"""Keep files that must agree with each other in agreement."""

from __future__ import annotations

import re
import subprocess
import sys
import tomllib
from pathlib import Path

from yobitsugi import cli
from yobitsugi.core import scan
from yobitsugi.core.detect import EXTENSIONS, FILENAMES

ROOT = Path(__file__).resolve().parent.parent


def test_runbook_copies_are_in_sync() -> None:
    r = subprocess.run(
        [sys.executable, ROOT / "scripts" / "sync_skill.py", "--check"],
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stdout


def test_requirements_match_pyproject() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    lines = (ROOT / "requirements.txt").read_text("utf-8").splitlines()
    assert {ln for ln in lines if ln and not ln.startswith("#")} == set(project["dependencies"])


def test_registry_languages_can_be_detected() -> None:
    detectable = {
        *EXTENSIONS.values(),
        *FILENAMES.values(),
        "GitHub Actions",
        "Kubernetes",
        "CloudFormation",
        "Ansible",
        "GitLab CI",
        "_cross_language",
    }
    assert set(scan.load_registry()) <= detectable


def test_commands_in_docs_exist() -> None:
    for doc in ("README.md", "yobitsugi/data/SKILL.md"):
        blocks = re.findall(r"^yobitsugi ([a-z][a-z-]+)", (ROOT / doc).read_text("utf-8"), re.M)
        assert set(blocks) <= cli.KNOWN_SUBCOMMANDS, doc


def test_actions_are_pinned_to_commits() -> None:
    files = [*(ROOT / ".github" / "workflows").glob("*.yml"), ROOT / "action.yml"]
    for f in files:
        for ref in re.findall(r"uses:\s*(\S+)", f.read_text("utf-8")):
            assert ref.startswith("./") or re.search(r"@[0-9a-f]{40}$", ref), f"{f.name}: {ref}"
