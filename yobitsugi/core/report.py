"""Render the fix report: every finding, how it was fixed, and whether that held.

Formats: markdown (chat / PR comment), html (self-contained page), json, and
SARIF 2.1.0 (GitHub code scanning and other security dashboards).

Everything that originates in the scanned repo is untrusted, so each renderer
escapes for its own format.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Callable
from pathlib import Path
from urllib.parse import quote

from yobitsugi import __version__
from yobitsugi.core.fixes import ACTIONABLE, DISPOSITIONS, build_status, how_fixed, location
from yobitsugi.core.parse import SEVERITY_ORDER
from yobitsugi.core.scan import is_complete

TITLES = {
    "new": "New since the first scan",
    "open": "Still open",
    "unverified": "Not verified",
    "skipped": "Skipped",
    "accepted-risk": "Accepted risk",
    "false-positive": "False positive",
    "fixed": "Fixed and verified",
}


def md(text: object, limit: int = 300) -> str:
    """Escape for a markdown table cell. No HTML, links or mentions survive."""
    s = " ".join(str(text or "").split())
    if len(s) > limit:
        s = s[: limit - 1] + "…"
    s = html.escape(s, quote=False)
    s = re.sub(r"([\\`*_\[\]|])", r"\\\1", s)
    return s.replace("@", "@\u200b")


def md_code(text: object) -> str:
    """Inline code for a table cell."""
    s = " ".join(str(text or "").split()).replace("`", "'").replace("|", "\\|")
    return f"`{s}`" if s else ""


def failed_scanners(status: dict) -> list[dict]:
    """Scanners whose silence means nothing: failed, missing, or only partly run."""
    return [s for s in status["scanners"] if not is_complete(s)]


def _why(s: dict) -> str:
    return (
        s.get("error")
        or s.get("reason")
        or {
            "skipped_missing_tool": "not installed",
            "not_selected": "excluded by --only",
        }.get(s["status"], s["status"])
    )


def render_markdown(status: dict) -> str:
    counts = status["counts"]
    out = [
        "# Security fix report",
        "",
        f"Repository: {md_code(status['root'])} · scans: {status['scans']} · yobitsugi {__version__}",
        "",
        "| Outcome | Count |",
        "| --- | ---: |",
        *(
            f"| {TITLES[o]} | {n} |"
            for o, n in counts.items()
            if n or o in ("fixed", "open", "new")
        ),
        "",
    ]
    if status["scans"] < 2:
        out += ["> Only one scan so far. Re-scan into the same workspace to verify fixes.", ""]
    for outcome, title in TITLES.items():
        rows = [r for r in status["findings"] if r["outcome"] == outcome]
        if not rows:
            continue
        out += [f"## {title} ({len(rows)})", ""]
        if outcome in ACTIONABLE:
            out += [
                "| Severity | Finding | Location | What to do | Status | Id |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        else:
            out += [
                "| Severity | Finding | Location | How it was handled | Verification | Id |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        for r in rows:
            action = how_fixed(r) or r.get("remediation_hint")
            out.append(
                f"| {r['severity']} | {md(r['title'], 120)} | {md_code(location(r))} | "
                f"{md(action)} | {md(r['verification'])} | `{r['id']}` |"
            )
        out.append("")
    if problems := failed_scanners(status):
        out += [
            "## Scanners without a result",
            "",
            "Nothing can be concluded from their silence.",
            "",
            "| Scanner | Why |",
            "| --- | --- |",
            *(f"| {s['name']} | {md(_why(s))} |" for s in problems),
            "",
        ]
    return "\n".join(out)


_CSS = """
:root{color-scheme:light dark;--bg:#fff;--fg:#1c2024;--muted:#60646c;--line:#e0e1e6;--card:#f7f7f8;
--crit:#a3121f;--high:#b8430a;--med:#7a5c00;--low:#2a5fa8;--ok:#1d7a45}
@media(prefers-color-scheme:dark){:root{--bg:#141517;--fg:#ececef;--muted:#a0a4ab;--line:#303236;
--card:#1c1e21;--crit:#ff8d92;--high:#ffa16c;--med:#e6c35c;--low:#8cb8f5;--ok:#6fcf97}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.55 system-ui,sans-serif}main{max-width:960px;overflow-wrap:anywhere;margin:0 auto;padding:40px 20px 80px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:40px 0 12px}p{margin:4px 0}
.muted{color:var(--muted)}code,pre{font:13px/1.5 ui-monospace,monospace;overflow-wrap:anywhere}
.counts{display:flex;flex-wrap:wrap;gap:8px 28px;margin:24px 0;padding:0;list-style:none}
.counts b{font-size:22px;margin-right:6px;font-variant-numeric:tabular-nums}
article{border-top:1px solid var(--line);padding:16px 0}article h3{font-size:15px;margin:0 0 4px}
.sev{font-weight:700;font-size:12px;margin-right:8px}.CRITICAL{color:var(--crit)}.HIGH{color:var(--high)}
.MEDIUM{color:var(--med)}.LOW{color:var(--low)}.fixed{color:var(--ok)}
pre{background:var(--card);padding:10px 12px;border-radius:6px;white-space:pre-wrap;margin:10px 0}
dl{display:grid;grid-template-columns:110px minmax(0,1fr);gap:2px 12px;margin:8px 0 0}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:6px 12px 6px 0;border-top:1px solid var(--line);vertical-align:top}
@media(max-width:520px){dl{grid-template-columns:minmax(0,1fr)}dt{margin-top:6px}}
"""


def _safe_links(urls: list[str]) -> str:
    links = [
        f'<a href="{html.escape(u)}" rel="noopener noreferrer">{html.escape(u)}</a>'
        for u in urls[:3]
        if u.startswith(("https://", "http://"))
    ]
    return "<br>".join(links)


def render_html(status: dict) -> str:
    e = html.escape
    parts = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        # Defence in depth: nothing in this page may load or run anything.
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        f"<title>Security fix report</title><style>{_CSS}</style></head><body><main>",
        "<h1>Security fix report</h1>",
        f"<p class='muted'><code>{e(str(status['root']))}</code> · {status['scans']} scan(s) · "
        f"yobitsugi {e(__version__)}</p><ul class='counts'>",
    ]
    parts += [
        f"<li><b class='{o}'>{n}</b>{e(TITLES[o])}</li>"
        for o, n in status["counts"].items()
        if n or o in ("fixed", "open", "new")
    ]
    parts.append("</ul>")
    if status["scans"] < 2:
        parts.append(
            "<p>Only one scan so far. Re-scan into the same workspace to verify fixes.</p>"
        )
    for outcome, title in TITLES.items():
        rows = [r for r in status["findings"] if r["outcome"] == outcome]
        if not rows:
            continue
        parts.append(f"<section><h2>{e(title)} ({len(rows)})</h2>")
        for r in rows:
            fields = [("Where", f"<code>{e(location(r))}</code>")]
            if handled := how_fixed(r):
                fields.append(("How handled", e(handled)))
            if outcome != "fixed" and r.get("remediation_hint"):
                fields.append(("What to do", e(r["remediation_hint"])))
            fields.append(("Result", e(r["verification"])))
            fields.append(
                ("Found by", e(", ".join(r.get("tools") or [r["tool"]])) + f" · {e(r['rule_id'])}")
            )
            if links := _safe_links(r.get("references") or []):
                fields.append(("References", links))
            fields.append(("Id", f"<code>{e(r['id'])}</code>"))
            snippet = f"<pre>{e(r['code_snippet'][:1000])}</pre>" if r.get("code_snippet") else ""
            parts.append(
                f"<article><h3><span class='sev {e(r['severity'])}'>{e(r['severity'])}</span>"
                f"{e(r['title'])}</h3>{snippet}<dl>"
                + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in fields)
                + "</dl></article>"
            )
        parts.append("</section>")
    if problems := failed_scanners(status):
        parts.append(
            "<section><h2>Scanners without a result</h2>"
            "<p class='muted'>Nothing can be concluded from their silence.</p><table>"
        )
        parts += [f"<tr><td>{e(s['name'])}</td><td>{e(_why(s))}</td></tr>" for s in problems]
        parts.append("</table></section>")
    parts.append("</main></body></html>")
    return "".join(parts)


_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "UNKNOWN": "warning",
}
# GitHub derives its severity label from this number.
_SARIF_SCORE = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "2.0", "UNKNOWN": "5.0"}


def render_sarif(status: dict) -> str:
    """SARIF of what is present now. Fixed findings are left out, so that
    GitHub closes their alerts."""
    rules: dict[str, dict] = {}
    results = []
    for r in status["findings"]:
        if not r["present"]:
            continue
        rule_id = f"{r['tool']}/{r['rule_id'] or r['type']}"
        rank = SEVERITY_ORDER.index(r["severity"])
        rule = rules.get(rule_id)
        if rule is None or rank < SEVERITY_ORDER.index(rule["properties"]["yobitsugi-severity"]):
            rules[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": r["title"] or rule_id},
                "fullDescription": {"text": (r["description"] or r["title"] or rule_id)[:1000]},
                "help": {"text": r.get("remediation_hint") or "See the rule documentation."},
                "properties": {
                    "security-severity": _SARIF_SCORE[r["severity"]],
                    "yobitsugi-severity": r["severity"],
                    "tags": [
                        "security",
                        r["type"],
                        *(f"external/cwe/{c.lower()}" for c in r.get("cwe") or []),
                    ],
                },
            }
            if ref := next(
                (u for u in r.get("references") or [] if u.startswith("https://")), None
            ):
                rules[rule_id]["helpUri"] = ref
        path = r.get("file") or r.get("manifest") or "."
        line = max(1, r.get("line") or 1)
        message = r["description"] or r["title"] or rule_id
        if r.get("remediation_hint"):
            message = f"{message[:2000]}\n\nHow to fix: {r['remediation_hint']}"
        result = {
            "ruleId": rule_id,
            "level": _SARIF_LEVEL[r["severity"]],
            "message": {"text": message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": quote(path), "uriBaseId": "%SRCROOT%"},
                        "region": {
                            "startLine": line,
                            "endLine": max(line, r.get("end_line") or line),
                        },
                    }
                }
            ],
            "partialFingerprints": {"yobitsugiId/v2": r["id"]},
            "baselineState": "new" if r["outcome"] == "new" else "unchanged",
        }
        if r["outcome"] in DISPOSITIONS and r["outcome"] != "skipped":
            result["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": how_fixed(r),
                }
            ]
        results.append(result)

    failed = [s for s in status["scanners"] if s["status"] in ("error", "timeout")]
    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "yobitsugi",
                            "version": __version__,
                            "informationUri": "https://github.com/the-geeky-couldron/yobitsugi",
                            "rules": list(rules.values()),
                        }
                    },
                    "invocations": [
                        {
                            "executionSuccessful": not failed,
                            "toolExecutionNotifications": [
                                {"level": "error", "message": {"text": f"{s['name']}: {_why(s)}"}}
                                for s in failed
                            ],
                        }
                    ],
                    "columnKind": "utf16CodeUnits",
                    "results": results,
                }
            ],
        },
        indent=2,
    )


def render_json(status: dict) -> str:
    return json.dumps(status, indent=2, ensure_ascii=False)


RENDERERS: dict[str, Callable[[dict], str]] = {
    "markdown": render_markdown,
    "html": render_html,
    "json": render_json,
    "sarif": render_sarif,
}


def render(workspace: Path, fmt: str) -> str:
    return RENDERERS[fmt](build_status(workspace))
