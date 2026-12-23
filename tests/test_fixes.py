"""Fix log, scan comparison, reports and the CI gate."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from yobitsugi import cli
from yobitsugi.core import fixes, report
from yobitsugi.core.parse import finding


def make(fid: str, tool: str = "bandit", **kw) -> dict:
    f = finding(
        tool, **{"file": "a.py", "line": 1, "severity": "HIGH", "title": f"title {fid}", **kw}
    )
    return {**f, "id": fid}


def add_scan(ws: Path, found: list[dict], **statuses: str) -> None:
    scanners = [
        {"name": n.replace("_", "-"), "status": s} for n, s in ({"bandit": "ok"} | statuses).items()
    ]
    (ws / "findings.json").write_text(json.dumps(found))
    (ws / "scan_report.json").write_text(json.dumps({"root": "/repo", "scanners": scanners}))
    fixes.snapshot(ws)


def outcomes(ws: Path) -> dict[str, str]:
    return {r["id"]: r["outcome"] for r in fixes.build_status(ws)["findings"]}


@pytest.fixture
def ws(tmp_workspace: Path) -> Path:
    add_scan(tmp_workspace, [make("aaa1"), make("aaa2"), make("bbb1")])
    return tmp_workspace


class TestOutcomes:
    def test_single_scan(self, ws: Path) -> None:
        assert set(outcomes(ws).values()) == {"open"}

    def test_fixed_open_new(self, ws: Path) -> None:
        add_scan(ws, [make("aaa2"), make("ccc1")])
        assert outcomes(ws) == {"aaa1": "fixed", "bbb1": "fixed", "aaa2": "open", "ccc1": "new"}

    @pytest.mark.parametrize("status", ["error", "timeout", "skipped_missing_tool", "not_selected"])
    def test_never_fixed_when_scanner_did_not_run(self, ws: Path, status: str) -> None:
        add_scan(ws, [], bandit=status)
        assert set(outcomes(ws).values()) == {"unverified"}

    def test_all_reporting_tools_must_complete(self, tmp_workspace: Path) -> None:
        both = {**make("d", "osv-scanner"), "tools": ["osv-scanner", "pip-audit"]}
        add_scan(tmp_workspace, [both], osv_scanner="ok", pip_audit="ok")
        add_scan(tmp_workspace, [], osv_scanner="clean", pip_audit="error")
        assert outcomes(tmp_workspace) == {"d": "unverified"}

    def test_recorded_fix_needs_a_rescan(self, ws: Path) -> None:
        fixes.record(ws, "aaa1", "applied", "Used a list")
        assert outcomes(ws)["aaa1"] == "unverified"
        add_scan(ws, [make("aaa1")])
        row = next(r for r in fixes.build_status(ws)["findings"] if r["id"] == "aaa1")
        assert row["outcome"] == "open" and "still detects" in row["verification"]

    def test_decisions(self, ws: Path) -> None:
        fixes.record(ws, "aaa1", "false-positive", "Test data")
        fixes.record(ws, "aaa2", "accepted-risk", "Internal only")
        assert outcomes(ws) == {"aaa1": "false-positive", "aaa2": "accepted-risk", "bbb1": "open"}

    def test_latest_record_wins(self, ws: Path) -> None:
        fixes.record(ws, "aaa1", "skipped", "Later")
        fixes.record(ws, "aaa1", "applied", "Done")
        assert outcomes(ws)["aaa1"] == "unverified"
        assert len(fixes.load_records(ws)) == 2


class TestRecord:
    def test_prefix(self, ws: Path) -> None:
        entry = fixes.record(ws, "bb", "applied", "x", new_version="2.0")
        assert entry["id"] == "bbb1" and entry["files"] == ["a.py"]

    @pytest.mark.parametrize(
        ("fid", "status", "summary", "message"),
        [
            ("aa", "applied", "x", "ambiguous"),
            ("zzz", "applied", "x", "no finding"),
            ("", "applied", "x", "no finding"),
            ("aaa1", "done", "x", "unknown status"),
            ("aaa1", "applied", " ", "summary"),
        ],
    )
    def test_rejects(self, ws: Path, fid: str, status: str, summary: str, message: str) -> None:
        with pytest.raises(fixes.FixError, match=message):
            fixes.record(ws, fid, status, summary)
        assert not (ws / "fixes.json").exists()

    def test_corrupt_log_is_not_overwritten(self, ws: Path) -> None:
        (ws / "fixes.json").write_text("{oops")
        with pytest.raises(fixes.FixError, match="not valid JSON"):
            fixes.record(ws, "aaa1", "applied", "x")
        assert (ws / "fixes.json").read_text() == "{oops"


EVIL = "<script>alert(1)</script> | [x](javascript:alert(1)) `code` @admin\nnew line"


@pytest.fixture
def full(tmp_workspace: Path) -> Path:
    dep = make(
        "dep1",
        "pip-audit",
        file=None,
        line=None,
        package="jinja2",
        installed_version="2.10",
        manifest="requirements.txt",
        rule_id="GHSA-1",
        severity="CRITICAL",
    )
    evil = make(
        "evil",
        title=EVIL,
        description=EVIL,
        code_snippet=EVIL,
        rule_id="B1",
        file="a|`b`<i>.py",
        references=["javascript:alert(1)", "https://ok.example/x"],
    )
    ok = {"pip_audit": "ok"}
    add_scan(tmp_workspace, [dep, evil, make("fp", rule_id="B2")], **ok)
    fixes.record(tmp_workspace, "dep1", "applied", "Upgraded jinja2", new_version="3.1.6")
    fixes.record(tmp_workspace, "fp", "false-positive", "Test fixture")
    add_scan(
        tmp_workspace,
        [evil, make("fp", rule_id="B2"), make("reg", rule_id="B3", severity="LOW")],
        semgrep="error",
        **ok,
    )
    return tmp_workspace


class TestReports:
    def test_markdown_says_how_each_was_fixed(self, full: Path) -> None:
        text = report.render(full, "markdown")
        fixed = next(ln for ln in text.splitlines() if "`dep1`" in ln)
        assert "Upgraded jinja2 (2.10 → 3.1.6)" in fixed and "Not detected in scan 2" in fixed
        for heading in (
            "Fixed and verified (1)",
            "Still open (1)",
            "New since the first scan (1)",
            "False positive (1)",
            "Scanners without a result",
        ):
            assert heading in text

    def test_markdown_neutralises_repo_content(self, full: Path) -> None:
        line = next(ln for ln in report.render(full, "markdown").splitlines() if "`evil`" in ln)
        assert "<script>" not in line and "[x](" not in line and "@admin" not in line
        assert line.replace("\\|", "").count("|") == 7  # still six cells

    def test_html_neutralises_repo_content(self, full: Path) -> None:
        text = report.render(full, "html")
        assert "<script" not in text and "&lt;script&gt;" in text
        assert 'href="javascript' not in text and 'href="https://ok.example/x"' in text
        assert "default-src 'none'" in text

    def test_sarif(self, full: Path) -> None:
        run = json.loads(report.render(full, "sarif"))["runs"][0]
        by_id = {r["partialFingerprints"]["yobitsugiId/v2"]: r for r in run["results"]}
        assert set(by_id) == {"evil", "fp", "reg"}  # fixed ones drop out, closing their alerts
        assert by_id["reg"]["baselineState"] == "new"
        assert by_id["fp"]["suppressions"][0]["justification"] == "Test fixture"
        assert run["invocations"][0]["executionSuccessful"] is False
        assert {r["ruleId"] for r in run["results"]} <= {
            r["id"] for r in run["tool"]["driver"]["rules"]
        }

    def test_json_round_trips(self, full: Path) -> None:
        assert json.loads(report.render(full, "json"))["counts"]["fixed"] == 1


class TestCli:
    def test_record_diff_report(
        self, ws: Path, tmp_path: Path, capsys: pytest.CaptureFixture
    ) -> None:
        assert cli.main(["record", str(ws), "aaa1", "--status", "applied", "--summary", "s"]) == 0
        assert cli.main(["record", str(ws), "nope", "--status", "applied", "--summary", "s"]) == 1
        assert cli.main(["diff", str(ws)]) == 0
        add_scan(ws, [make("new1")])
        assert cli.main(["diff", str(ws)]) == 1
        out = tmp_path / "r.html"
        assert cli.main(["report", str(ws), "--format", "html", "-o", str(out)]) == 0
        assert out.read_text("utf-8").startswith("<!DOCTYPE html>")

    def test_empty_workspace(self, tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
        assert cli.main(["report", str(tmp_path)]) == 1
        assert "Run `yobitsugi scan` first" in capsys.readouterr().err


class TestScanCommand:
    @pytest.fixture
    def fake_scan(self, monkeypatch: pytest.MonkeyPatch):
        from yobitsugi.core import scan

        state = {"status": "ok", "severity": "MEDIUM"}

        def run_one(scanner: dict, ctx: scan.Context) -> dict:
            name = scanner["name"]
            if name != "bandit":
                return {"name": name, "status": "not_applicable"}
            (ctx.raw_dir / "bandit.json").write_text(
                json.dumps(
                    {
                        "results": [
                            {
                                "filename": "./a.py",
                                "line_number": 1,
                                "test_id": "B1",
                                "issue_text": "t",
                                "issue_severity": state["severity"],
                            }
                        ]
                    }
                )
            )
            return {"name": name, "status": state["status"]}

        monkeypatch.setattr(scan, "run_one", run_one)
        return state

    @pytest.mark.parametrize(
        ("severity", "status", "flags", "code"),
        [
            ("MEDIUM", "ok", [], 0),
            ("MEDIUM", "ok", ["--fail-on", "high"], 0),
            ("MEDIUM", "ok", ["--fail-on", "medium"], 3),
            ("CRITICAL", "ok", ["--fail-on", "HIGH"], 3),
            ("LOW", "error", ["--fail-on", "high"], 0),
            ("LOW", "error", ["--fail-on", "high", "--strict"], 4),
        ],
    )
    def test_gate(
        self,
        fake_scan: dict,
        tmp_path: Path,
        severity: str,
        status: str,
        flags: list[str],
        code: int,
    ) -> None:
        fake_scan.update(severity=severity, status=status)
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "a.py").write_text("x\n")
        assert cli.main(["scan", str(repo), "--out", str(tmp_path / "w"), *flags]) == code

    def test_workspace_belongs_to_one_repo(self, fake_scan: dict, tmp_path: Path) -> None:
        for name in ("one", "two"):
            (tmp_path / name).mkdir()
            (tmp_path / name / "a.py").write_text("x\n")
        out = ["--out", str(tmp_path / "w")]
        assert cli.main(["scan", str(tmp_path / "one"), *out]) == 0
        assert cli.main(["scan", str(tmp_path / "two"), *out]) == 1
        assert cli.main(["scan", str(tmp_path / "one"), *out]) == 0
        assert len(fixes.scan_dirs(tmp_path / "w")) == 2

    def test_rescan_action_targets_the_repo(self, fake_scan: dict, tmp_path: Path) -> None:
        from yobitsugi.core.summary import build_summary

        repo = tmp_path / "a repo"
        repo.mkdir()
        (repo / "a.py").write_text("x\n")
        cli.main(["scan", str(repo), "--out", str(tmp_path / "w")])
        command = build_summary(tmp_path / "w")["next_actions"][-1]["command"]
        assert command.startswith(f"yobitsugi scan '{repo}'")

    def test_not_a_directory(self, tmp_path: Path) -> None:
        assert cli.main(["scan", str(tmp_path / "missing")]) == 1
