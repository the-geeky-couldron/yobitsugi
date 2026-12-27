"""Real scanners against a deliberately vulnerable repo.

Unit tests can't notice that a scanner changed its flags, exit codes or output,
which is how most scanners once came to report nothing while every test passed.

Scanners that aren't installed are skipped, unless they are listed in
YOBITSUGI_REQUIRE_SCANNERS (comma-separated), as CI does.
"""

from __future__ import annotations

import json
import os

import pytest

from yobitsugi import cli
from yobitsugi.core import fixes, tools

pytestmark = pytest.mark.integration

FILES = {
    "app.py": "import subprocess\n\n\ndef run(cmd):\n    subprocess.call(cmd, shell=True)\n",
    ".venv/lib/ignored.py": "eval(input())\n",
    "requirements.txt": "jinja2==2.10\n",
    "a.c": "#include <string.h>\nvoid f(char *s) { char b[4]; strcpy(b, s); }\n",
    "run.sh": "#!/bin/bash\nrm -rf $1/foo\n",
    "Dockerfile": "FROM ubuntu:latest\nRUN cd /tmp && sudo ls\n",
    "web.js": "module.exports = (x) => eval(x);\n",
    "web.ts": "export const f = (x: string): unknown => eval(x);\n",
    ".github/workflows/x.yml": (
        "on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
        '      - run: echo "${{ github.event.pull_request.title }}"\n'
    ),
    "svc/go.mod": "module x\n\ngo 1.24\n",
    "svc/main.go": (
        'package main\n\nimport (\n\t"os"\n\t"os/exec"\n)\n\n'
        'func main() {\n\t_ = exec.Command("sh", "-c", os.Args[1]).Run()\n}\n'
    ),
    "a [1].ps1": "param([string]$x)\nInvoke-Expression $x\n",
    "phx/mix.exs": (
        "defmodule U.MixProject do\n  use Mix.Project\n"
        '  def project, do: [apps_path: "apps", version: "0.1.0"]\nend\n'
    ),
    "phx/apps/a/mix.exs": (
        "defmodule A.MixProject do\n  use Mix.Project\n"
        '  def project, do: [app: :a, version: "0.1.0"]\nend\n'
    ),
    "phx/apps/a/lib/a.ex": "defmodule A do\n  def f(x), do: Code.eval_string(x)\nend\n",
    "r/renv.lock": json.dumps(
        {
            "R": {"Version": "4.2.0"},
            "Packages": {
                "commonmark": {
                    "Package": "commonmark",
                    "Version": "1.7",
                    "Source": "Repository",
                    "Repository": "CRAN",
                }
            },
        }
    ),
    "hs/cabal.project.freeze": "constraints: any.aeson ==1.4.0.0\n",
    "package.json": '{"name":"d","version":"1.0.0","dependencies":{"lodash":"4.17.4"}}\n',
    "package-lock.json": json.dumps(
        {
            "name": "d",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "requires": True,
            "packages": {
                "": {"name": "d", "version": "1.0.0", "dependencies": {"lodash": "4.17.4"}},
                "node_modules/lodash": {
                    "version": "4.17.4",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.4.tgz",
                },
            },
        }
    ),
}

# scanner → (file or manifest, rule or package) that it must report
EXPECTED = {
    "bandit": ("app.py", "B602"),
    "semgrep": ("app.py", "shell-true"),
    "pip-audit": ("requirements.txt", "jinja2"),
    "osv-scanner": ("requirements.txt", "jinja2"),
    "npm-audit": ("package-lock.json", "lodash"),
    "flawfinder": ("a.c", "buffer/strcpy"),
    "shellcheck": ("run.sh", "SC2086"),
    "hadolint": ("Dockerfile", "DL3004"),
    "eslint": ("web.ts", "security/detect-eval-with-expression"),
    "zizmor": (".github/workflows/x.yml", "template-injection"),
    "gosec": ("svc/main.go", "G204"),
    "psscriptanalyzer": ("a [1].ps1", "PSAvoidUsingInvokeExpression"),
    "sobelow": ("phx/apps/a/lib/a.ex", "RCE.CodeModule"),
    "trufflehog": ("creds.txt", "Github"),
}
BINARIES = {"npm-audit": "npm", "psscriptanalyzer": "pwsh"}


@pytest.fixture(scope="module")
def result(tmp_path_factory: pytest.TempPathFactory) -> dict:
    base = tmp_path_factory.mktemp("integration")
    repo = base / "my repo (1)"
    for name, text in FILES.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    # Assembled at runtime so that this file doesn't look like it holds a secret.
    fake = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
    (repo / "creds.txt").write_text(f"token={fake}\n")

    rules = base / "rules.yml"
    rules.write_text(
        json.dumps(
            {
                "rules": [
                    {
                        "id": "shell-true",
                        "languages": ["python"],
                        "severity": "ERROR",
                        "message": "shell=True",
                        "pattern": "subprocess.call(..., shell=True)",
                    }
                ]
            }
        )
    )
    ws = base / "ws"
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("YOBITSUGI_SEMGREP_CONFIG", str(rules))
        assert cli.main(["scan", str(repo), "--out", str(ws)]) == 0
    status = fixes.build_status(ws)
    return {
        "ws": ws,
        "secret": fake,
        "findings": status["findings"],
        "scanners": {s["name"]: s for s in status["scanners"]},
    }


@pytest.mark.parametrize("name", EXPECTED)
def test_scanner_reports_its_known_issue(result: dict, name: str) -> None:
    required = os.environ.get("YOBITSUGI_REQUIRE_SCANNERS", "").split(",")
    if tools.which(BINARIES.get(name, name)) is None and name not in required:
        pytest.skip(f"{name} is not installed")
    report = result["scanners"][name]
    assert report["status"] == "ok", report
    where, what = EXPECTED[name]
    hits = [
        f
        for f in result["findings"]
        if name in f["tools"]
        and (f["file"] or f["manifest"]) == where
        and (f["rule_id"].endswith(what) or f["package"] == what)
    ]
    assert hits, [(f["file"], f["rule_id"]) for f in result["findings"] if name in f["tools"]]
    assert hits[0]["remediation_hint"]


@pytest.mark.parametrize(
    ("manifest", "package"),
    [("r/renv.lock", "commonmark"), ("hs/cabal.project.freeze", "aeson")],
)
def test_osv_scanner_reads_the_lockfile(result: dict, manifest: str, package: str) -> None:
    if tools.which("osv-scanner") is None:
        pytest.skip("osv-scanner is not installed")
    assert (manifest, package) in {(f["manifest"], f["package"]) for f in result["findings"]}


def test_virtualenvs_are_excluded(result: dict) -> None:
    assert not [f for f in result["findings"] if ".venv" in (f["file"] or "")]


def test_no_secret_is_written_to_disk(result: dict) -> None:
    if tools.which("trufflehog") is None:
        pytest.skip("trufflehog is not installed")
    for path in result["ws"].rglob("*"):
        if path.is_file():
            assert result["secret"] not in path.read_text("utf-8", errors="replace"), path.name
