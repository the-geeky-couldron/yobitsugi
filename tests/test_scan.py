"""core/scan.py: planning, command building, status reporting and redaction.

Scanners are stood in for by the Python interpreter, so these run everywhere.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from yobitsugi.core import detect, scan, tools
from yobitsugi.core.scan import Context, Run


def ctx_for(root: Path, raw: Path | None = None) -> Context:
    raw_dir = raw or root.parent / "ws" / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    return Context(root=root, raw_dir=raw_dir, files=list(detect.iter_files(root)))


def py(code: str, *args: str, **extra) -> dict:
    return {
        "name": "fake",
        "binary": sys.executable,
        "command": [sys.executable, "-c", code, *args],
        **extra,
    }


@pytest.fixture(autouse=True)
def _tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tools, "TOOLS_DIR", tmp_path / "tools")
    monkeypatch.setattr(tools, "VENV_DIR", tmp_path / "tools" / "venv")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "my repo; echo $(pwned)"  # must never reach a shell
    root.mkdir()
    return root


class TestRunOne:
    def test_stdout_is_captured(self, repo: Path) -> None:
        """Regression: stdout scanners had their output replaced by an empty file."""
        ctx = ctx_for(repo)
        rep = scan.run_one(py("print('{\"a\": 1}')"), ctx)
        assert rep["status"] == "ok"
        assert json.loads((ctx.raw_dir / "fake.json").read_text()) == {"a": 1}

    def test_awkward_paths_arrive_intact(self, repo: Path) -> None:
        ctx = ctx_for(repo)
        scan.run_one(py("import sys; print(sys.argv[1])", "{root}"), ctx)
        assert (ctx.raw_dir / "fake.json").read_text().strip() == str(repo)

    def test_bad_exit_code_is_an_error_with_a_reason(self, repo: Path) -> None:
        rep = scan.run_one(py("import sys; print('{}'); sys.exit('no network')"), ctx_for(repo))
        assert rep["status"] == "error" and "no network" in rep["error"]

    def test_finding_exit_code_is_accepted(self, repo: Path) -> None:
        rep = scan.run_one(py("print('{}'); raise SystemExit(1)", ok_codes=[0, 1]), ctx_for(repo))
        assert rep["status"] == "ok"

    def test_silence_is_an_error_unless_declared(self, repo: Path) -> None:
        assert scan.run_one(py("pass"), ctx_for(repo))["status"] == "error"
        assert scan.run_one(py("pass", empty_ok=True), ctx_for(repo))["status"] == "ok"

    def test_timeout(self, repo: Path) -> None:
        rep = scan.run_one(py("import time; time.sleep(30)", timeout=0.5), ctx_for(repo))
        assert rep["status"] == "timeout" and not scan.is_complete(rep)

    def test_missing_tool(self, repo: Path) -> None:
        rep = scan.run_one(
            {
                "name": "x",
                "binary": "no-such-binary",
                "command": ["no-such-binary"],
                "install": {"method": "pip", "package": "x"},
            },
            ctx_for(repo),
        )
        assert rep["status"] == "skipped_missing_tool" and rep["install_package"] == "x"

    def test_not_applicable_beats_missing(self, repo: Path) -> None:
        rep = scan.run_one(
            {"name": "x", "binary": "no-such-binary", "command": [], "per_project": ["go.mod"]},
            ctx_for(repo),
        )
        assert rep["status"] == "not_applicable" and scan.is_complete(rep)

    def test_unauditable_input_is_incomplete(self, repo: Path) -> None:
        code = "import sys; sys.exit('requirement a is not pinned to an exact version')"
        rep = scan.run_one(py(code, not_applicable_if="is not pinned"), ctx_for(repo))
        assert rep["status"] == "not_applicable" and not scan.is_complete(rep)

    def test_missing_part_of_a_tool_is_a_missing_tool(self, repo: Path) -> None:
        code = "import sys; sys.exit('X module is not installed')"
        scanner = py(code, missing_if="X module is not", install={"hint": "get X"})
        rep = scan.run_one(scanner, ctx_for(repo))
        assert (rep["status"], rep["install_hint"]) == ("skipped_missing_tool", "get X")
        assert not scan.is_complete(rep)

    def test_one_failed_run_fails_the_scanner(self, repo: Path) -> None:
        for d in ("a", "b"):
            (repo / d).mkdir()
            (repo / d / "go.mod").write_text("module x\n")
        code = "import os; print('{}'); raise SystemExit(5 if os.getcwd().endswith('b') else 0)"
        rep = scan.run_one(py(code, per_project=["go.mod"]), ctx_for(repo))
        assert [r["status"] for r in rep["runs"]] == ["ok", "error"]
        assert rep["status"] == "error"


class TestPlanRuns:
    def test_monorepo_projects(self, repo: Path) -> None:
        for p in ("svc/a/go.mod", "svc/b/go.mod", "vendor/c/go.mod", "web/config/application.rb"):
            (repo / p).parent.mkdir(parents=True, exist_ok=True)
            (repo / p).write_text("")
        ctx = ctx_for(repo)
        assert [r.cwd for r in scan.plan_runs({"per_project": ["go.mod"]}, ctx)] == [
            repo / "svc/a",
            repo / "svc/b",
        ]
        assert [r.cwd for r in scan.plan_runs({"per_project": ["config/application.rb"]}, ctx)] == [
            repo / "web"
        ]

    def test_files_are_batched(self, repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(scan, "FILES_PER_RUN", 2)
        for i in range(5):
            (repo / f"{i}.sh").write_text("")
        runs = scan.plan_runs({"files": ["*.sh"]}, ctx_for(repo))
        assert [len(r.files) for r in runs] == [2, 2, 1]

    def test_build_dirs(self, repo: Path) -> None:
        (repo / "svc" / "target" / "classes").mkdir(parents=True)
        (repo / "svc" / "pom.xml").write_text("")
        runs = scan.plan_runs({"dirs": ["target/classes"]}, ctx_for(repo))
        assert runs[0].files == [repo / "svc" / "target" / "classes"]


class TestBuildCommand:
    def test_every_placeholder_in_the_registry_is_known(self, repo: Path) -> None:
        (repo / "x").write_text("")
        ctx = ctx_for(repo)
        for scanners in scan.load_registry().values():
            for s in scanners:
                cmd = scan.build_command(s, Run(cwd=repo, files=[repo / "x"]), ctx, repo / "out")
                assert all(isinstance(c, str) for c in cmd)
                assert not [c for c in cmd if c.startswith("{")], s["name"]

    def test_semgrep_config_override(self, repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("YOBITSUGI_SEMGREP_CONFIG", "a.yml, b.yml")
        assert scan._semgrep_configs([]) == ["--config", "a.yml", "--config", "b.yml"]

    @pytest.mark.parametrize(
        ("name", "pack"),
        [
            ("b.scala", "p/scala"),
            ("b.sol", "p/smart-contracts"),
            ("b.swift", "p/mobsfscan"),
            ("b.kt", "p/mobsfscan"),
            ("b.rs", "p/rust"),
            ("b.cs", "p/csharp"),
            ("b.php", "p/php"),
        ],
    )
    def test_semgrep_adds_language_rules(
        self, monkeypatch: pytest.MonkeyPatch, name: str, pack: str
    ) -> None:
        monkeypatch.delenv("YOBITSUGI_SEMGREP_CONFIG", raising=False)
        assert pack not in scan._semgrep_configs([Path("a.py")])
        assert pack in scan._semgrep_configs([Path("a.py"), Path(name)])

    def test_sobelow_umbrella(self, repo: Path) -> None:
        cmd = {"command": ["{sobelow_workspace}"]}
        (repo / "mix.exs").write_text("[app: :a]")
        assert scan.build_command(cmd, Run(repo), ctx_for(repo), repo) == []
        (repo / "mix.exs").write_text('[apps_path: "apps"]')
        assert scan.build_command(cmd, Run(repo), ctx_for(repo), repo) == ["--workspace"]

    def test_semgrep_scans_dotenv_files(self, repo: Path) -> None:
        cmd = scan.build_command(
            {"command": ["{semgrep_excludes}"]}, Run(repo), ctx_for(repo), repo
        )
        assert "--exclude=.venv" in cmd and "--exclude=.env" not in cmd

    def test_secrets_are_not_verified_by_default(self, repo: Path) -> None:
        ctx = ctx_for(repo)
        s = {"command": ["{trufflehog_verify}"]}
        assert scan.build_command(s, Run(repo), ctx, repo) == ["--no-verification"]
        ctx.verify_secrets = True
        assert scan.build_command(s, Run(repo), ctx, repo) == []


class TestSelection:
    REG = {
        "A": [{"name": "a"}, {"name": "opt", "optional": True}],
        "_cross_language": [{"name": "x"}, {"name": "a"}],
    }

    def names(self, **kw) -> tuple[list[str], list[str]]:
        chosen, dropped = scan.select_scanners(self.REG, ["A"], **kw)
        return [s["name"] for s in chosen], dropped

    def test_optional_only_on_request(self) -> None:
        assert self.names() == (["a", "x"], [])
        assert self.names(extra=["opt"]) == (["a", "opt", "x"], [])

    def test_only_records_what_it_dropped(self) -> None:
        assert self.names(only=["a"]) == (["a"], ["opt", "x"])


class TestRedaction:
    def test_trufflehog_output_loses_secret_values(self) -> None:
        secret = "s3cr3t" + "-value\nsecond-line"
        secrets: set[str] = set()
        out = scan.sanitize_trufflehog(
            json.dumps(
                {
                    "DetectorName": "X",
                    "Raw": secret,
                    "Redacted": "s3c",
                    "SecretParts": {"k": "part-two"},
                }
            )
            + "\n"
            + json.dumps({"level": "info"}),
            secrets,
        )
        assert json.loads(out) == {"DetectorName": "X"}
        assert {"s3cr3t-value", "second-line", "part-two"} <= secrets

    def test_scrub_handles_json_escapes(self) -> None:
        s = 'ab"cd\nef'
        assert "cd" not in scan.scrub(json.dumps({"x": s}) + s, [s])


class TestMain:
    def _prepare(self, repo: Path, tmp_path: Path) -> Path:
        ws = tmp_path / "ws"
        ws.mkdir(exist_ok=True)
        assert detect.main(["--root", str(repo), "--out", str(ws)]) == 0
        return ws

    def test_unknown_scanner_is_rejected(self, repo: Path, tmp_path: Path) -> None:
        ws = self._prepare(repo, tmp_path)
        assert scan.main(["--workspace", str(ws), "--root", str(repo), "--only", "bandti"]) == 2

    def test_stale_raw_output_is_cleared_but_foreign_files_kept(
        self,
        repo: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(scan, "have_tool", lambda *a: False)
        ws = self._prepare(repo, tmp_path)
        (ws / "raw").mkdir()
        (ws / "raw" / "gosec@3.json").write_text("{}")
        (ws / "raw" / "holiday.jpg").write_text("mine")
        assert scan.main(["--workspace", str(ws), "--root", str(repo)]) == 0
        assert [p.name for p in (ws / "raw").iterdir()] == ["holiday.jpg"]

    def test_crash_in_one_scanner_does_not_sink_the_rest(
        self,
        repo: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def boom(scanner: dict, ctx: Context) -> dict:
            if scanner["name"] == "semgrep":
                raise RuntimeError("boom")
            return {"name": scanner["name"], "status": "ok"}

        monkeypatch.setattr(scan, "run_one", boom)
        ws = self._prepare(repo, tmp_path)
        assert scan.main(["--workspace", str(ws), "--root", str(repo)]) == 0
        saved = json.loads((ws / "scan_report.json").read_text())
        assert saved["schema_version"] == scan.SCHEMA_VERSION
        report = {s["name"]: s for s in saved["scanners"]}
        assert report["semgrep"]["error"] == "boom" and report["trufflehog"]["status"] == "ok"
