"""Track what happened to every finding: scan history, fix log, and verification.

Each `yobitsugi scan` into a workspace is kept under `scans/<n>/`; scan 1 is the
baseline. The host assistant records what it did about a finding with
`yobitsugi record`, and a re-scan proves whether it worked. The outcome shown to
the user comes from the scanners, never from the record alone:

  fixed           gone, and every scanner that reported it ran to completion
  open            still detected
  new             detected now, but not in the baseline
  unverified      a fix is recorded or the finding is gone, but no completed
                  re-scan confirms it
  skipped / false-positive / accepted-risk
                  still detected, and the user decided not to fix it
"""

from __future__ import annotations

import datetime as dt
import json
import shutil
from pathlib import Path

from yobitsugi.core.parse import SEVERITY_ORDER
from yobitsugi.core.scan import is_complete

STATUSES = ("applied", "skipped", "false-positive", "accepted-risk")
DISPOSITIONS = STATUSES[1:]
OUTCOMES = ("new", "open", "unverified", "skipped", "accepted-risk", "false-positive", "fixed")
ACTIONABLE = ("new", "open", "unverified")

_SCAN_FILES = ("findings.json", "scan_report.json", "languages.json")


class FixError(ValueError):
    """A user-facing problem, e.g. an unknown finding id."""


def _load(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except json.JSONDecodeError as e:
        raise FixError(f"{path} is not valid JSON: {e}") from e


def scan_dirs(workspace: Path) -> list[Path]:
    base = workspace / "scans"
    if not base.is_dir():
        return []
    return sorted((d for d in base.iterdir() if d.name.isdigit()), key=lambda d: int(d.name))


def snapshot(workspace: Path) -> int:
    """Archive the scan that just finished. Returns its number."""
    existing = scan_dirs(workspace)
    number = int(existing[-1].name) + 1 if existing else 1
    target = workspace / "scans" / str(number)
    target.mkdir(parents=True)
    for name in _SCAN_FILES:
        if (workspace / name).is_file():
            shutil.copy2(workspace / name, target / name)
    return number


def previous_root(workspace: Path) -> str | None:
    dirs = scan_dirs(workspace)
    return _load(dirs[-1] / "scan_report.json", {}).get("root") if dirs else None


def _history(workspace: Path) -> list[tuple[int, dict[str, dict], dict]]:
    """[(scan number, findings by id, report)], oldest first."""
    dirs = scan_dirs(workspace)
    if not dirs:
        if not (workspace / "findings.json").is_file():
            raise FixError(f"no findings.json in {workspace}. Run `yobitsugi scan` first.")
        dirs = [workspace]
    return [
        (
            int(d.name) if d != workspace else 1,
            {f["id"]: f for f in _load(d / "findings.json", [])},
            _load(d / "scan_report.json", {}),
        )
        for d in dirs
    ]


def load_records(workspace: Path) -> list[dict]:
    return _load(workspace / "fixes.json", [])


def record(
    workspace: Path,
    finding_id: str,
    status: str,
    summary: str,
    files: list[str] | None = None,
    old_version: str | None = None,
    new_version: str | None = None,
) -> dict:
    """Append one entry to fixes.json. `finding_id` may be a unique prefix."""
    if status not in STATUSES:
        raise FixError(f"unknown status {status!r}; use one of: {', '.join(STATUSES)}")
    if not summary.strip():
        raise FixError("a summary is required: say what was changed, or why it was not")
    history = _history(workspace)
    known = {i: f for _, findings, _ in history for i, f in findings.items()}
    matches = (
        [finding_id] if finding_id in known else [i for i in known if i.startswith(finding_id)]
    )
    if not finding_id or not matches:
        raise FixError(f"no finding {finding_id!r} in {workspace}")
    if len(matches) > 1:
        raise FixError(f"{finding_id!r} is ambiguous: {', '.join(sorted(matches))}")

    found = known[matches[0]]
    entry = {
        "id": matches[0],
        "status": status,
        "summary": summary.strip(),
        "files": files
        or [p for p in (found.get("file") or found.get("manifest"),) if p and status == "applied"],
        "old_version": old_version or (found.get("installed_version") if new_version else None),
        "new_version": new_version,
        "after_scan": history[-1][0],
        "recorded_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
    }
    records = [*load_records(workspace), entry]
    tmp = workspace / "fixes.json.tmp"
    tmp.write_text(json.dumps(records, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(workspace / "fixes.json")
    return entry


def _incomplete_tools(found: dict, report: dict) -> list[str]:
    status = {s["name"]: s for s in report.get("scanners") or []}
    return [t for t in found.get("tools") or [found["tool"]] if not is_complete(status.get(t))]


def _judge(
    found: dict, rec: dict | None, *, present: bool, in_baseline: bool, latest: int, report: dict
) -> tuple[str, str]:
    """Return (outcome, explanation)."""
    applied = rec is not None and rec["status"] == "applied"
    if not present:
        if missing := _incomplete_tools(found, report):
            return (
                "unverified",
                f"No longer reported, but {', '.join(missing)} did not complete in scan {latest}.",
            )
        return "fixed", f"Not detected in scan {latest}."
    if rec is not None and rec["status"] in DISPOSITIONS:
        return rec["status"], "Still detected; decision recorded."
    if applied and rec is not None and rec["after_scan"] >= latest:
        return "unverified", "A fix is recorded. Re-scan to verify it."
    if applied:
        return "open", f"A fix is recorded, but scan {latest} still detects this."
    if not in_baseline:
        return "new", f"Not present in the first scan; detected in scan {latest}."
    return "open", f"Detected in scan {latest}."


def build_status(workspace: Path) -> dict:
    """The full picture for one workspace: every finding ever seen, with its outcome."""
    history = _history(workspace)
    first, baseline, _ = history[0]
    latest, current, report = history[-1]
    # The most recent decision about a finding wins.
    records = {r["id"]: r for r in load_records(workspace)}

    everything: dict[str, dict] = {}
    for _, findings, _ in history:
        everything.update(findings)

    rows = []
    for fid, found in everything.items():
        rec = records.get(fid)
        outcome, note = _judge(
            found,
            rec,
            present=fid in current,
            in_baseline=fid in baseline,
            latest=latest,
            report=report,
        )
        rows.append(
            {
                **found,
                "present": fid in current,
                "outcome": outcome,
                "verification": note,
                "fix": rec,
            }
        )
    rows.sort(
        key=lambda r: (
            OUTCOMES.index(r["outcome"]),
            SEVERITY_ORDER.index(r["severity"]),
            r.get("file") or r.get("manifest") or "",
            r.get("line") or 0,
            r["id"],
        )
    )
    return {
        "workspace": str(workspace),
        "root": report.get("root"),
        "scans": latest - first + 1,
        "counts": {o: sum(r["outcome"] == o for r in rows) for o in OUTCOMES},
        "scanners": report.get("scanners") or [],
        "findings": rows,
    }


def how_fixed(row: dict) -> str:
    """One sentence on how a finding was dealt with."""
    rec = row.get("fix")
    if rec is None or (row["outcome"] == "fixed" and rec["status"] != "applied"):
        return "No fix was recorded." if row["outcome"] == "fixed" else ""
    text = rec["summary"]
    if rec.get("new_version"):
        text += f" ({rec['old_version'] or '?'} → {rec['new_version']})"
    return text


def location(row: dict) -> str:
    if row.get("file"):
        return f"{row['file']}:{row['line']}" if row.get("line") else row["file"]
    if row.get("package"):
        where = f" in {row['manifest']}" if row.get("manifest") else ""
        return f"{row['package']}{where}"
    return "—"
