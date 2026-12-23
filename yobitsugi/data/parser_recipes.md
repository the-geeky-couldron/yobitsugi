# Adding a scanner

A scanner needs a registry entry and a parser that maps its output to the finding
schema in `SKILL.md`.

## 1. Registry entry

In `scanners.yaml`, under the language (the header of that file explains every key):

```yaml
Python:
  - name: mytool
    binary: mytool
    command: [mytool, --json, "{root}"]
    output: stdout
    format: json
    ok_codes: [0, 1] # 1 = completed, with findings
    install: { method: pip, package: mytool }
```

`command` is an argument list and never goes through a shell. Get `ok_codes` right:
any other exit code is reported as a failure, which is what keeps a crash from
looking like a clean repo. Prefer JSON output.

## 2. Parser

In `core/parse.py`:

```python
def _parse_mytool(raw: str, root: Path) -> list[dict]:
    return [
        finding(
            "mytool",
            language="Python",
            file=item["path"],
            line=item["line"],
            rule_id=item["check"],
            severity=item["severity"],
            title=item["message"],
            cwe=item.get("cwe"),
            references=[item.get("url")],
        )
        for item in json.loads(raw)["issues"]
    ]
```

Register it in `PARSERS` under the scanner's name. Always use `finding()`, and let
malformed output raise: the scanner is then reported as failed.

`finalize()` does the rest for every parser: relative paths, stable ids, merging
duplicates between scanners, redaction, and a suggested fix.

| Field | Notes |
| --- | --- |
| `rule_id` | The scanner's own stable rule key, such as `B608` |
| `severity` | Whatever the scanner says; unknown words become `UNKNOWN` |
| `cwe` | A number, string or list. Decides the finding's `type` |
| `type_override` | Only if the CWE and text give the wrong type |
| `package`, `installed_version`, `fixed_version`, `manifest`, `aliases` | For dependencies. Leave `file` and `line` out |
| `remediation_hint` | Only if the scanner suggests a specific fix |

## 3. Tests

Save a trimmed sample of the scanner's **real** output in `tests/fixtures/output/`
and test the parser with it. Then add a case to `tests/test_integration.py`, which
runs the real scanner: made-up samples don't reveal that its flags changed.
