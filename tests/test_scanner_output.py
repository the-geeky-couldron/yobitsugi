"""Parsers against output captured from the real tools (tests/fixtures/output)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from yobitsugi.core import parse, scan
from yobitsugi.core.parse import PARSERS, finalize, finding, pick_fixed_version

OUTPUT = Path(__file__).parent / "fixtures" / "output"


def parsed(name: str, ext: str = "json") -> list[dict]:
    return PARSERS[name]((OUTPUT / f"{name}.{ext}").read_text("utf-8"), Path("/repo"))


def test_every_registered_scanner_has_a_parser() -> None:
    assert scan.known_scanners(scan.load_registry()) == set(PARSERS)


def test_gosec_lowercase_cwe() -> None:
    f = parsed("gosec")[0]
    assert (f["rule_id"], f["line"], f["cwe"], f["type"]) == (
        "G702",
        14,
        ["CWE-78"],
        "COMMAND_INJECTION",
    )


def test_flawfinder() -> None:
    f = parsed("flawfinder", "txt")[0]
    assert f["file"] == "/repo/a.c" and f["line"] == 2
    assert f["rule_id"] == "buffer/strcpy" and f["severity"] == "HIGH"
    assert f["type"] == "MEMORY_SAFETY"


def test_shellcheck_and_hadolint() -> None:
    assert {f["rule_id"] for f in parsed("shellcheck")} >= {"SC2086"}
    f = parsed("hadolint")[0]
    assert (f["rule_id"], f["severity"], f["file"].endswith("Dockerfile")) == (
        "DL3007",
        "LOW",
        True,
    )


def test_zizmor_line_is_one_based() -> None:
    by_rule = {f["rule_id"]: f for f in parsed("zizmor")}
    f = by_rule["template-injection"]
    assert f["line"] == 7 and f["severity"] == "HIGH" and f["type"] == "CODE_INJECTION"


def test_eslint_languages() -> None:
    assert {f["language"] for f in parsed("eslint")} == {"JavaScript", "TypeScript"}


def test_eslint_ignores_syntax_errors() -> None:
    raw = json.dumps(
        [
            {
                "filePath": "a.js",
                "messages": [
                    {
                        "ruleId": None,
                        "severity": 2,
                        "fatal": True,
                        "message": "Parsing error",
                        "line": 1,
                    }
                ],
            }
        ]
    )
    assert PARSERS["eslint"](raw, Path(".")) == []


def test_semgrep_hides_login_placeholder() -> None:
    f = parsed("semgrep")[0]
    assert f["code_snippet"] == "" and f["cwe"] == ["CWE-78"]


def test_npm_audit_one_finding_per_advisory() -> None:
    out = parsed("npm-audit")
    assert len(out) == 2
    assert all(f["rule_id"].startswith("GHSA-") for f in out)
    assert out[0]["fixed_version"] == "4.17.5"
    assert "npm audit fix" in out[0]["remediation_hint"]


def test_npm_audit_string_via_and_boolean_fix() -> None:
    """Both shapes used to crash the parser and lose every finding."""
    adv = {
        "source": 1,
        "title": "Bad",
        "url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
        "severity": "high",
        "range": "<2.0.0",
    }
    raw = json.dumps(
        {
            "vulnerabilities": {
                "parent": {"severity": "high", "via": ["child"], "fixAvailable": True},
                "child": {"severity": "high", "via": [adv], "fixAvailable": True},
                "stuck": {"severity": "low", "via": [{**adv, "range": "*"}], "fixAvailable": False},
            }
        }
    )
    out = {f["package"]: f for f in PARSERS["npm-audit"](raw, Path("."))}
    assert set(out) == {"child", "stuck"}
    assert out["child"]["fixed_version"] == "2.0.0"
    assert "No fixed release" in out["stuck"]["remediation_hint"]


def test_npm_audit_error_is_not_clean() -> None:
    with pytest.raises(ValueError, match="ENOLOCK"):
        PARSERS["npm-audit"](json.dumps({"error": {"summary": "ENOLOCK"}}), Path("."))


def test_osv_scanner() -> None:
    go = next(f for f in parsed("osv-scanner") if f["package"] == "golang.org/x/text")
    assert go["installed_version"] == "0.3.5" and go["fixed_version"] == "0.3.7"
    assert go["severity"] == "HIGH" and go["manifest"].endswith("gosrc/go.mod")
    assert "CVE-2021-38561" in go["aliases"]


def test_govulncheck_reports_only_affecting_findings() -> None:
    """Output is concatenated pretty-printed JSON and lists unrelated advisories too."""

    def osv(i: str) -> dict:
        return {"osv": {"id": i, "aliases": [], "summary": f"about {i}"}}

    def hit(i: str, **frame: str) -> dict:
        return {
            "finding": {
                "osv": i,
                "fixed_version": "v0.3.8",
                "trace": [{"module": "golang.org/x/text", "version": "v0.3.5", **frame}],
            }
        }

    raw = "\n".join(
        json.dumps(m, indent=2)
        for m in [
            {"config": {}},
            osv("GO-1"),
            osv("GO-2"),
            osv("GO-UNRELATED"),
            hit("GO-1"),
            hit("GO-1", package="golang.org/x/text/language", function="Parse"),
            hit("GO-2"),
        ]
    )
    out = {f["rule_id"]: f for f in PARSERS["govulncheck"](raw, Path("."))}
    assert set(out) == {"GO-1", "GO-2"}
    assert out["GO-1"]["severity"] == "HIGH" and "reaches" in out["GO-1"]["description"]
    assert out["GO-2"]["severity"] == "LOW"
    assert out["GO-1"]["fixed_version"] == "0.3.8"


def test_cppcheck_severities_and_garbage() -> None:
    raw = (
        '<results><errors><error id="x" severity="style" msg="m" cwe="476">'
        '<location file="a.c" line="3"/></error><error id="n" severity="information"/></errors></results>'
    )
    out = PARSERS["cppcheck"](raw, Path("."))
    assert [(f["severity"], f["line"], f["type"]) for f in out] == [("LOW", 3, "MEMORY_SAFETY")]
    with pytest.raises(Exception):  # noqa: B017 - any error will do; silence would mean "clean"
        PARSERS["cppcheck"]("not xml", Path("."))


def test_cargo_brakeman_bundler_checkov_spotbugs_phpstan() -> None:
    cargo = PARSERS["cargo-audit"](
        json.dumps(
            {
                "vulnerabilities": {
                    "list": [
                        {
                            "advisory": {
                                "id": "RUSTSEC-2020-1",
                                "package": "time",
                                "title": "Segfault",
                                "aliases": ["CVE-2020-1"],
                            },
                            "package": {"name": "time", "version": "0.1.40"},
                            "versions": {"patched": [">=0.2.23"]},
                        }
                    ]
                }
            }
        ),
        Path("."),
    )
    assert cargo[0]["fixed_version"] == "0.2.23" and cargo[0]["manifest"] == "Cargo.lock"

    brakeman = PARSERS["brakeman"](
        json.dumps(
            {
                "warnings": [
                    {
                        "check_name": "SQL",
                        "warning_type": "SQL Injection",
                        "message": "m",
                        "file": "a.rb",
                        "line": 1,
                        "confidence": "Weak",
                        "code": None,
                        "cwe_id": [89],
                    }
                ]
            }
        ),
        Path("."),
    )
    assert brakeman[0]["severity"] == "LOW" and brakeman[0]["type"] == "SQL_INJECTION"

    bundler = PARSERS["bundler-audit"](
        json.dumps(
            {
                "results": [
                    {"type": "insecure_source", "source": "http://rubygems.org"},
                    {
                        "type": "unpatched_gem",
                        "gem": {"name": "rack", "version": "2.0.1"},
                        "advisory": {
                            "id": "CVE-2018-1",
                            "cve": "2018-1",
                            "criticality": "high",
                            "patched_versions": ["~> 1.6.11", ">= 2.0.6"],
                        },
                    },
                ]
            }
        ),
        Path("."),
    )
    assert len(bundler) == 1 and bundler[0]["fixed_version"] == "2.0.6"
    assert bundler[0]["aliases"] == ["CVE-2018-1"]

    checkov = PARSERS["checkov"](
        json.dumps(
            [
                {
                    "check_type": "terraform",
                    "results": {
                        "failed_checks": [
                            {
                                "check_id": "CKV_1",
                                "check_name": "n",
                                "file_path": "/main.tf",
                                "file_line_range": [1, 4],
                            }
                        ]
                    },
                }
            ]
        ),
        Path("."),
    )
    assert checkov[0]["file"] == "main.tf" and checkov[0]["severity"] == "MEDIUM"

    spotbugs = PARSERS["spotbugs"](
        '<BugCollection><BugInstance type="SQL_X" priority="1" category="SECURITY" cweid="89">'
        '<ShortMessage>s</ShortMessage><SourceLine sourcepath="A.java" start="5"/></BugInstance></BugCollection>',
        Path("."),
    )
    assert spotbugs[0]["type"] == "SQL_INJECTION" and spotbugs[0]["severity"] == "HIGH"

    assert PARSERS["phpstan"](json.dumps({"files": []}), Path(".")) == []


@pytest.mark.parametrize(
    ("installed", "candidates", "expected"),
    [
        ("2.10", ["2.10.1", "3.1.6"], "2.10.1"),
        ("3.0", ["2.10.1", "3.1.6"], "3.1.6"),
        ("1.9.0", ["1.10.0"], "1.10.0"),  # numeric, not alphabetical
        ("4.0", ["3.0"], None),  # never suggest a downgrade
        (None, ["1.0", "2.0"], "2.0"),
        ("1.0", [], None),
    ],
)
def test_pick_fixed_version(
    installed: str | None, candidates: list[str], expected: str | None
) -> None:
    assert pick_fixed_version(installed, candidates) == expected


# ---------- finalize ---------------------------------------------------------------


def _code(line: int, rule: str = "R1") -> dict:
    return finding("bandit", file="a.py", line=line, rule_id=rule, title="t", severity="HIGH")


def test_id_survives_line_shift(tmp_path: Path) -> None:
    """Fixing something higher up must not make untouched findings look new."""
    src = tmp_path / "a.py"
    src.write_text("x = 1\neval(y)\n")
    before = finalize([_code(2)], tmp_path)[0]["id"]
    src.write_text("import os\nimport sys\n\nx = 1\n  eval(y)\n")
    assert finalize([_code(5)], tmp_path)[0]["id"] == before


def test_identical_lines_are_distinct(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("eval(y)\neval(y)\n")
    assert len({f["id"] for f in finalize([_code(1), _code(2)], tmp_path)}) == 2


def test_same_advisory_from_two_tools_is_merged(tmp_path: Path) -> None:
    a = finding(
        "pip-audit",
        package="Foo_Bar",
        rule_id="PYSEC-1",
        aliases=["GHSA-x", "CVE-1"],
        manifest="r.txt",
    )
    b = finding(
        "osv-scanner",
        package="foo-bar",
        rule_id="GHSA-x",
        severity="LOW",
        manifest="r.txt",
        installed_version="1",
        fixed_version="2",
    )
    out = finalize([a, b], tmp_path)
    assert len(out) == 1
    assert out[0]["tools"] == ["osv-scanner", "pip-audit"]
    assert out[0]["severity"] == "LOW"  # a real rating beats "unknown"
    assert out[0]["remediation_hint"] == "Upgrade Foo_Bar to 2 or later (currently 1)."


def test_unrated_dependency_is_high_and_says_so(tmp_path: Path) -> None:
    out = finalize([finding("pip-audit", package="foo", rule_id="X")], tmp_path)
    assert out[0]["severity"] == "HIGH" and out[0]["severity_assumed"] is True


def test_every_finding_gets_a_remediation_hint(tmp_path: Path) -> None:
    out = finalize([_code(1), finding("x", package="p", rule_id="r")], tmp_path)
    assert all(f["remediation_hint"] for f in out)


def test_hardcoded_secret_is_masked(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text('password = "hunter2-secret"\n')
    f = finding(
        "bandit",
        file="a.py",
        line=1,
        rule_id="B105",
        cwe=259,
        title="t",
        description="Possible hardcoded password: 'hunter2-secret'",
        code_snippet='1 password = "hunter2-secret"\n',
    )
    out = json.dumps(finalize([f], tmp_path))
    assert "hunter2" not in out and "REDACTED" in out


def test_source_lookup_cannot_leave_the_repo(tmp_path: Path) -> None:
    (tmp_path / "outside").write_text("private\n")
    root = tmp_path / "repo"
    root.mkdir()
    assert parse._Source(root).line("../outside", 1) == ""


def test_parser_failure_marks_scanner_as_error(tmp_path: Path) -> None:
    (tmp_path / "raw").mkdir()
    (tmp_path / "raw" / "bandit.json").write_text("{broken")
    (tmp_path / "scan_report.json").write_text(
        json.dumps({"root": str(tmp_path), "scanners": [{"name": "bandit", "status": "ok"}]})
    )
    assert parse.main(["--workspace", str(tmp_path)]) == 0
    entry = json.loads((tmp_path / "scan_report.json").read_text())["scanners"][0]
    assert entry["status"] == "error" and "could not parse" in entry["error"]


def test_sobelow() -> None:
    by_rule = {f["rule_id"]: f for f in parsed("sobelow")}
    f = by_rule["SQL.Query"]
    assert (f["type"], f["severity"], f["line"]) == ("SQL_INJECTION", "HIGH", 5)
    assert f["file"] == "lib/app_web/controllers/page_controller.ex"
    assert by_rule["Config.HTTPS"]["line"] is None  # sobelow says 0: the whole file
    assert by_rule["Config.Secrets"]["type"] == "HARDCODED_SECRET"
    assert by_rule["Config.CSRF"]["type"] == "CSRF"


def test_psscriptanalyzer() -> None:
    by_rule = {f["rule_id"]: f for f in parsed("psscriptanalyzer")}
    f = by_rule["PSAvoidUsingInvokeExpression"]
    assert (f["type"], f["severity"], f["line"]) == ("CODE_INJECTION", "MEDIUM", 2)
    f = by_rule["PSAvoidUsingConvertToSecureStringWithPlainText"]
    assert (f["type"], f["severity"]) == ("HARDCODED_SECRET", "HIGH")


def semgrep_ids(*results: tuple[str, dict]) -> list[str]:
    raw = [
        {
            "check_id": rule,
            "path": "a.kt",
            "start": {"line": 1},
            "extra": {"message": "MD5", "severity": "WARNING", "metadata": meta},
        }
        for rule, meta in results
    ]
    found = PARSERS["semgrep"](json.dumps({"results": raw}), Path("/repo"))
    return [f["rule_id"] for f in found]


NOT_SECURITY = [
    ("solidity.performance.use-nested-if.use-nested-if", {"category": "performance"}),
    ("mobsf.mobsfscan.best_practices.kotlin.tls_pinning.android_ssl_pinning", {}),
    ("mobsf.mobsfscan.swift.logging.ios_log", {}),
    ("rust.lang.security.args.args", {"category": "security"}),
]


def test_semgrep_drops_rules_that_are_not_about_security(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("YOBITSUGI_SEMGREP_CONFIG", raising=False)
    kept = ("rust.lang.security.unsafe-usage.unsafe-usage", {"category": "security"})
    assert semgrep_ids(*NOT_SECURITY, kept) == [kept[0]]
    # Rules that the user picked are all reported.
    monkeypatch.setenv("YOBITSUGI_SEMGREP_CONFIG", "mine.yml")
    assert len(semgrep_ids(*NOT_SECURITY)) == len(NOT_SECURITY)


def test_semgrep_reports_one_problem_once() -> None:
    mobsf = ("mobsf.mobsfscan.kotlin.crypto.android_kotlin_md5", {})
    own = ("kotlin.lang.security.use-of-md5.use-of-md5", {})
    assert semgrep_ids(mobsf, own) == [own[0]]
    assert semgrep_ids(mobsf) == [mobsf[0]]
