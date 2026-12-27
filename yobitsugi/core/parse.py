"""Normalise every scanner's raw output into one Finding schema → findings.json.

Adding a parser:
  1. Write `_parse_<scanner>(raw_text, root) -> list[dict]`, building each record
     with `finding(...)`.
  2. Register it in PARSERS under the name used in data/scanners.yaml.

Parsers only translate. Paths, code snippets, redaction, remediation hints and
stable ids are applied afterwards, for all scanners alike, by `finalize()`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any

from defusedxml.ElementTree import fromstring

from yobitsugi.core.scan import REDACTED, scrub

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]

SEVERITY_MAP = {
    "critical": "CRITICAL",
    "crit": "CRITICAL",
    "high": "HIGH",
    "error": "HIGH",
    "medium": "MEDIUM",
    "moderate": "MEDIUM",
    "warning": "MEDIUM",
    "low": "LOW",
    "info": "LOW",
    "note": "LOW",
    "informational": "LOW",
    "style": "LOW",
    "performance": "LOW",
    "portability": "LOW",
    "information": "LOW",
    "unknown": "UNKNOWN",
    "undefined": "UNKNOWN",
    "none": "UNKNOWN",
}

# A CWE is a far better signal than words in a message, so it is tried first.
CWE_TYPES: dict[str, str] = {
    "CWE-89": "SQL_INJECTION",
    "CWE-564": "SQL_INJECTION",
    "CWE-943": "SQL_INJECTION",
    "CWE-79": "XSS",
    "CWE-80": "XSS",
    "CWE-77": "COMMAND_INJECTION",
    "CWE-78": "COMMAND_INJECTION",
    "CWE-88": "COMMAND_INJECTION",
    "CWE-94": "CODE_INJECTION",
    "CWE-95": "CODE_INJECTION",
    "CWE-1336": "CODE_INJECTION",
    "CWE-22": "PATH_TRAVERSAL",
    "CWE-23": "PATH_TRAVERSAL",
    "CWE-73": "PATH_TRAVERSAL",
    "CWE-259": "HARDCODED_SECRET",
    "CWE-321": "HARDCODED_SECRET",
    "CWE-798": "HARDCODED_SECRET",
    "CWE-326": "WEAK_CRYPTO",
    "CWE-327": "WEAK_CRYPTO",
    "CWE-328": "WEAK_CRYPTO",
    "CWE-330": "WEAK_CRYPTO",
    "CWE-338": "WEAK_CRYPTO",
    "CWE-916": "WEAK_CRYPTO",
    "CWE-502": "INSECURE_DESERIALIZATION",
    "CWE-918": "SSRF",
    "CWE-601": "OPEN_REDIRECT",
    "CWE-611": "XXE",
    "CWE-352": "CSRF",
    "CWE-119": "MEMORY_SAFETY",
    "CWE-120": "MEMORY_SAFETY",
    "CWE-121": "MEMORY_SAFETY",
    "CWE-122": "MEMORY_SAFETY",
    "CWE-125": "MEMORY_SAFETY",
    "CWE-787": "MEMORY_SAFETY",
    "CWE-416": "MEMORY_SAFETY",
    "CWE-476": "MEMORY_SAFETY",
}

# Fallback: word patterns → type. Order matters. Matched on word starts, so
# "exec" does not fire on "unexecuted" nor "path" on every message naming a path.
TYPE_HINTS: list[tuple[str, str]] = [
    (r"sql", "SQL_INJECTION"),
    (r"xss|cross-site scripting", "XSS"),
    (r"deseriali[sz]|pickle|yaml[._ ]load|marshal", "INSECURE_DESERIALIZATION"),
    (r"path[- _]?traversal|directory[- _]?traversal|traversal|zip[- _]?slip", "PATH_TRAVERSAL"),
    (r"ssrf|server-side request", "SSRF"),
    (r"open[- _]?redirect|redirect", "OPEN_REDIRECT"),
    (r"eval\b|eval-with|code[- _]injection|template[- _]injection", "CODE_INJECTION"),
    (r"command|shell|subprocess|child[- _]process|exec\b|injection", "COMMAND_INJECTION"),
    (r"hard-?coded|secret|password|api[_-]?key|credential", "HARDCODED_SECRET"),
    (r"crypto|cipher|md5|sha-?1\b|insecure[- _]random|pseudo-?random", "WEAK_CRYPTO"),
]
_TYPE_RES = [(re.compile(rf"(?<![a-z])(?:{pat})"), typ) for pat, typ in TYPE_HINTS]

# What to do about each type, when the scanner itself has no advice.
REMEDIATION: dict[str, str] = {
    "SQL_INJECTION": "Use parameterised queries or the ORM's bind parameters; never build SQL from strings.",
    "XSS": "Escape output for its context, or use the framework's auto-escaping; avoid raw HTML sinks.",
    "COMMAND_INJECTION": "Pass arguments as a list without a shell, and allow-list any user-controlled value.",
    "CODE_INJECTION": "Remove dynamic evaluation of input; pass values as data (e.g. environment variables), not code.",
    "PATH_TRAVERSAL": "Resolve the path and verify it stays inside the intended base directory.",
    "HARDCODED_SECRET": "Revoke and rotate the secret, load it from the environment or a secret manager, and purge it from git history.",
    "WEAK_CRYPTO": "Use a current primitive: SHA-256+ for integrity, Argon2/bcrypt for passwords, a CSPRNG for tokens.",
    "INSECURE_DESERIALIZATION": "Use a data-only format (JSON, yaml.safe_load), or authenticate the data before loading it.",
    "SSRF": "Allow-list destination hosts and block private address ranges before making the request.",
    "OPEN_REDIRECT": "Redirect only to relative paths or an allow-list of hosts.",
    "XXE": "Disable external entities and DTDs in the XML parser.",
    "CSRF": "Require an anti-CSRF token or SameSite cookies on state-changing requests.",
    "MEMORY_SAFETY": "Use bounded operations and check sizes before copying or indexing.",
}


def normalize_severity(s: Any) -> str:
    if s is None:
        return "UNKNOWN"
    key = str(s).strip()
    return SEVERITY_MAP.get(key.lower(), key.upper() or "UNKNOWN")


def cvss_severity(score: Any) -> str:
    """CVSS v3/v4 base score → severity tier."""
    try:
        n = float(score)
    except (TypeError, ValueError):
        return "UNKNOWN"
    if n <= 0:
        return "UNKNOWN"
    return "CRITICAL" if n >= 9 else "HIGH" if n >= 7 else "MEDIUM" if n >= 4 else "LOW"


def normalize_cwe(values: Any) -> list[str]:
    """Accept 89, "CWE-89", "CWE-89: SQL Injection" or a list of those."""
    if values is None:
        return []
    items = values if isinstance(values, list) else [values]
    out: list[str] = []
    for v in items:
        for num in re.findall(r"CWE-(\d+)", str(v), re.I) or re.findall(r"^\d+$", str(v)):
            if (cwe := f"CWE-{num}") not in out:
                out.append(cwe)
    return out


def classify_type(text: str) -> str:
    text_lc = (text or "").lower()
    for pattern, typ in _TYPE_RES:
        if pattern.search(text_lc):
            return typ
    return "OTHER"


def make_id(*parts: Any) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:16]


def _version_key(v: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", v.split("+")[0].split("-")[0]))


def pick_fixed_version(installed: str | None, candidates: Iterable[str]) -> str | None:
    """The smallest fixed version that is an upgrade from `installed`."""
    versions = [v for v in dict.fromkeys(str(c) for c in candidates if c) if _version_key(v)]
    if not versions:
        return None
    if installed and _version_key(installed):
        newer = [v for v in versions if _version_key(v) > _version_key(installed)]
        return min(newer, key=_version_key) if newer else None
    return max(versions, key=_version_key)


def finding(
    tool: str,
    *,
    language: str = "",
    file: str | None = None,
    line: int | None = None,
    end_line: int | None = None,
    rule_id: str = "",
    severity: Any = "UNKNOWN",
    confidence: str = "",
    title: str = "",
    description: str = "",
    code_snippet: str = "",
    cwe: Any = None,
    references: list[Any] | None = None,
    remediation_hint: str | None = None,
    package: str | None = None,
    installed_version: str | None = None,
    fixed_version: str | None = None,
    aliases: list[str] | None = None,
    manifest: str | None = None,
    type_override: str | None = None,
) -> dict:
    cwes = normalize_cwe(cwe)
    if type_override:
        typ = type_override
    elif package and not file:
        typ = "VULNERABLE_DEPENDENCY"
    else:
        typ = next((CWE_TYPES[c] for c in cwes if c in CWE_TYPES), None) or classify_type(
            f"{rule_id} {title} {description}"
        )
    return {
        "id": make_id(tool, file or package or "", line or 0, rule_id),
        "tool": tool,
        "tools": [tool],
        "language": language,
        "file": file,
        "line": line,
        "end_line": end_line,
        "rule_id": str(rule_id),
        "type": typ,
        "severity": normalize_severity(severity),
        "confidence": str(confidence).upper() if confidence else "",
        "title": title,
        "description": description,
        "code_snippet": code_snippet,
        "cwe": cwes,
        "references": [r for r in references or [] if r],
        "remediation_hint": remediation_hint,
        "package": package,
        "installed_version": installed_version,
        "fixed_version": fixed_version or None,
        "aliases": aliases or [],
        "manifest": manifest,
    }


def _headline(text: str | None) -> str:
    return " ".join((text or "").split())[:120]


# ---------- Per-scanner parsers -----------------------------------------------------


TEST_FILE = re.compile(r"(^|/)(tests?/|test_[^/]*\.py$|conftest\.py$|[^/]*_test\.py$)")


def _parse_bandit(raw: str, root: Path) -> list[dict]:
    out = []
    for r in json.loads(raw).get("results", []):
        if r.get("test_id") == "B101" and TEST_FILE.search(
            (r.get("filename") or "").replace("\\", "/")
        ):
            continue  # pytest is built on assert
        out.append(
            finding(
                "bandit",
                language="Python",
                file=r.get("filename"),
                line=r.get("line_number"),
                end_line=(r.get("line_range") or [None])[-1],
                rule_id=r.get("test_id", ""),
                severity=r.get("issue_severity", ""),
                confidence=r.get("issue_confidence", ""),
                title=_headline(r.get("issue_text")) or r.get("test_name", ""),
                description=r.get("issue_text", ""),
                code_snippet=r.get("code", ""),
                cwe=(r.get("issue_cwe") or {}).get("id"),
                references=[r.get("more_info")],
            )
        )
    return out


def _parse_pip_audit(raw: str, root: Path) -> list[dict]:
    out = []
    for dep in json.loads(raw).get("dependencies", []):
        for v in dep.get("vulns") or []:
            fixed = pick_fixed_version(dep.get("version"), v.get("fix_versions") or [])
            out.append(
                finding(
                    "pip-audit",
                    language="Python",
                    rule_id=v.get("id", ""),
                    title=f"Vulnerable Python package: {dep.get('name', '?')} {dep.get('version', '')}".strip(),
                    description=v.get("description") or "",
                    package=dep.get("name"),
                    installed_version=dep.get("version"),
                    fixed_version=fixed,
                    aliases=v.get("aliases") or [],
                    references=[f"https://osv.dev/vulnerability/{v['id']}"] if v.get("id") else [],
                )
            )
    return out


# Rules that are on in the packs we use, but say nothing about a vulnerability.
SEMGREP_NOISE = re.compile(
    # mobsfscan reports the *absence* of these matches. A match in plain semgrep
    # means the opposite of its message ("does not use certificate pinning").
    r"mobsfscan\.best_practices\."
    r"|mobsfscan\..*_logging$|mobsfscan\..*\.ios_log$"
    # Any use of std::env::args() and friends.
    r"|rust\.lang\.security\.(args|args-os|current-exe|temp-dir)\."
)


def _parse_semgrep(raw: str, root: Path) -> list[dict]:
    out = []
    results = json.loads(raw).get("results", [])
    # Whoever picks their own rules wants to see all of them.
    own_rules = bool(os.environ.get("YOBITSUGI_SEMGREP_CONFIG", "").strip(" ,"))

    for r in results:
        rule = r.get("check_id", "")
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        # Packs also hold style, performance and correctness rules.
        if not own_rules and (
            meta.get("category", "security") != "security" or SEMGREP_NOISE.search(rule)
        ):
            continue
        lines = extra.get("lines", "")
        tech = meta.get("technology") or []
        out.append(
            finding(
                "semgrep",
                language=", ".join(tech) if isinstance(tech, list) else str(tech),
                file=r.get("path"),
                line=(r.get("start") or {}).get("line"),
                end_line=(r.get("end") or {}).get("line"),
                rule_id=r.get("check_id", ""),
                severity=extra.get("severity", ""),
                confidence=meta.get("confidence", ""),
                title=_headline(extra.get("message")),
                description=extra.get("message", ""),
                code_snippet="" if lines == "requires login" else lines,
                cwe=meta.get("cwe"),
                references=meta.get("references") or [],
                remediation_hint=f"Suggested by the rule: {extra['fix']}"
                if extra.get("fix")
                else None,
            )
        )
    if own_rules:
        return out
    # Where both report the same problem on a line, semgrep's own rule is enough.
    known = {(f["file"], f["line"], f["type"]) for f in out if "mobsfscan" not in f["rule_id"]}
    return [
        f
        for f in out
        if "mobsfscan" not in f["rule_id"]
        or f["type"] == "OTHER"
        or (f["file"], f["line"], f["type"]) not in known
    ]


def _parse_trufflehog(raw: str, root: Path) -> list[dict]:
    out = []
    for r in _json_stream(raw):
        if "DetectorName" not in r:
            continue
        fs = ((r.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {}
        name = r["DetectorName"]
        verified = bool(r.get("Verified"))
        out.append(
            finding(
                "trufflehog",
                file=fs.get("file"),
                line=fs.get("line"),
                rule_id=name,
                severity="CRITICAL" if verified else "HIGH",
                confidence="HIGH" if verified else "MEDIUM",
                title=f"Detected secret: {name}",
                description=(
                    "Confirmed live with the provider. Revoke it immediately."
                    if verified
                    else "Matches the format of a real credential; not checked with the provider."
                ),
                cwe="CWE-798",
                type_override="HARDCODED_SECRET",
            )
        )
    return out


def _parse_eslint(raw: str, root: Path) -> list[dict]:
    out = []
    for f in json.loads(raw):
        path = f.get("filePath") or ""
        for m in f.get("messages", []):
            # ruleId is null for syntax errors, which are not vulnerabilities.
            if not (m.get("ruleId") or "").startswith("security/"):
                continue
            is_ts = path.endswith((".ts", ".tsx", ".mts", ".cts"))
            out.append(
                finding(
                    "eslint",
                    language="TypeScript" if is_ts else "JavaScript",
                    file=path,
                    line=m.get("line"),
                    end_line=m.get("endLine"),
                    rule_id=m["ruleId"],
                    severity="HIGH" if m.get("severity") == 2 else "MEDIUM",
                    title=_headline(m.get("message")),
                    description=m.get("message", ""),
                    references=[
                        "https://github.com/eslint-community/eslint-plugin-security/blob/main/docs/rules/"
                        f"{m['ruleId'].split('/', 1)[1]}.md"
                    ],
                )
            )
    return out


def _parse_npm_audit(raw: str, root: Path) -> list[dict]:
    data = json.loads(raw)
    if data.get("error"):
        raise ValueError(f"npm audit: {data['error'].get('summary') or data['error']}")
    out = []
    for name, v in (data.get("vulnerabilities") or {}).items():
        fix = v.get("fixAvailable")
        # A string entry means "vulnerable because of that other package", which
        # has its own entry. Only advisories (dicts) are vulnerabilities.
        for adv in v.get("via") or []:
            if not isinstance(adv, dict):
                continue
            url = adv.get("url") or ""
            m = re.search(r"GHSA(?:-[0-9a-z]{4}){3}", url)
            advisory = m.group(0) if m else str(adv.get("source", ""))
            bound = re.findall(r"<(?!=)\s*([0-9][^\s|]*)", adv.get("range") or "")
            fixed = pick_fixed_version(None, bound)
            hint = None
            if isinstance(fix, dict):
                major = (
                    " (major version change: review for breaking changes)"
                    if fix.get("isSemVerMajor")
                    else ""
                )
                hint = f"Run `npm audit fix`, or upgrade {fix.get('name')} to {fix.get('version')}{major}."
                if fix.get("name") == name and not fixed:
                    fixed = fix.get("version")
            elif fix is True:
                hint = "Run `npm audit fix`; a compatible update is available."
            elif fix is False:
                hint = f"No fixed release of {name} is available: replace it or mitigate."
            out.append(
                finding(
                    "npm-audit",
                    language="JavaScript",
                    severity=adv.get("severity") or v.get("severity"),
                    rule_id=advisory,
                    title=f"Vulnerable npm package: {name} — {_headline(adv.get('title'))}",
                    description=adv.get("title", ""),
                    package=name,
                    fixed_version=fixed,
                    cwe=adv.get("cwe"),
                    references=[url],
                    remediation_hint=hint,
                    manifest="package-lock.json",
                )
            )
    return out


def _parse_osv_scanner(raw: str, root: Path) -> list[dict]:
    out = []
    for result in json.loads(raw).get("results") or []:
        source = (result.get("source") or {}).get("path")
        for pkg in result.get("packages") or []:
            info = pkg.get("package") or {}
            name, version = info.get("name", "?"), info.get("version")
            vulns = {v.get("id"): v for v in pkg.get("vulnerabilities") or []}
            # A group is one vulnerability known under several database ids.
            for group in pkg.get("groups") or [{"ids": [i]} for i in vulns]:
                ids = group.get("ids") or []
                members = [vulns[i] for i in ids if i in vulns]
                if not members:
                    continue
                aliases = sorted(
                    {
                        *ids,
                        *(group.get("aliases") or []),
                        *(a for v in members for a in v.get("aliases") or []),
                    }
                )
                summary = next((v["summary"] for v in members if v.get("summary")), "")
                severity = cvss_severity(group.get("max_severity"))
                if severity == "UNKNOWN":
                    severity = next(
                        (
                            s
                            for v in members
                            if (s := (v.get("database_specific") or {}).get("severity"))
                        ),
                        "UNKNOWN",
                    )
                fixes = [
                    e["fixed"]
                    for v in members
                    for a in v.get("affected") or []
                    if (a.get("package") or {}).get("name", "").lower() == name.lower()
                    for rng in a.get("ranges") or []
                    if rng.get("type") != "GIT"
                    for e in rng.get("events") or []
                    if e.get("fixed")
                ]
                out.append(
                    finding(
                        "osv-scanner",
                        language=info.get("ecosystem", ""),
                        severity=severity,
                        rule_id=ids[0],
                        title=f"Vulnerable {info.get('ecosystem', '')} package: {name} {version or ''}".strip()
                        + (f" — {_headline(summary)}" if summary else ""),
                        description=next(
                            (v["details"] for v in members if v.get("details")), summary
                        ),
                        package=name,
                        installed_version=version,
                        fixed_version=pick_fixed_version(version, fixes),
                        aliases=aliases,
                        cwe=[
                            c
                            for v in members
                            for c in (v.get("database_specific") or {}).get("cwe_ids") or []
                        ],
                        references=[f"https://osv.dev/vulnerability/{i}" for i in ids],
                        manifest=source,
                    )
                )
    return out


def _parse_gosec(raw: str, root: Path) -> list[dict]:
    if not raw.strip():
        return []
    out = []
    for r in json.loads(raw).get("Issues") or []:
        cwe = r.get("cwe") or {}
        span = [int(n) for n in re.findall(r"\d+", str(r.get("line") or ""))]
        out.append(
            finding(
                "gosec",
                language="Go",
                file=r.get("file"),
                line=span[0] if span else None,
                end_line=span[-1] if span else None,
                rule_id=r.get("rule_id", ""),
                severity=r.get("severity", ""),
                confidence=r.get("confidence", ""),
                title=_headline(r.get("details")),
                description=r.get("details", ""),
                code_snippet=r.get("code", ""),
                cwe=cwe.get("id") or cwe.get("ID"),
                references=[cwe.get("url") or cwe.get("URL")],
            )
        )
    return out


def _json_stream(raw: str) -> Iterator[dict]:
    """Yield objects from JSON Lines or concatenated, pretty-printed JSON."""
    decoder = json.JSONDecoder()
    pos = 0
    while True:
        while pos < len(raw) and raw[pos].isspace():
            pos += 1
        if pos >= len(raw):
            return
        obj, pos = decoder.raw_decode(raw, pos)
        if isinstance(obj, dict):
            yield obj


def _parse_govulncheck(raw: str, root: Path) -> list[dict]:
    # "osv" messages describe every advisory for every module in the build;
    # only "finding" messages say that this code is affected.
    advisories: dict[str, dict] = {}
    best: dict[str, dict] = {}
    for msg in _json_stream(raw):
        if osv := msg.get("osv"):
            advisories[osv.get("id", "")] = osv
        elif f := msg.get("finding"):
            key = f.get("osv", "")
            called = bool((f.get("trace") or [{}])[0].get("function"))
            if key not in best or (called and not best[key]["called"]):
                best[key] = {"finding": f, "called": called}
    out = []
    for vuln_id, hit in best.items():
        osv = advisories.get(vuln_id, {})
        frame = (hit["finding"].get("trace") or [{}])[0]
        module = frame.get("module") or "?"
        fixed = (hit["finding"].get("fixed_version") or "").removeprefix("v")
        reach = (
            f"Your code reaches the vulnerable function {frame.get('package', module)}.{frame['function']}."
            if hit["called"]
            else "Your code does not appear to call the vulnerable function."
        )
        is_std = module == "stdlib"
        out.append(
            finding(
                "govulncheck",
                language="Go",
                severity="HIGH" if hit["called"] else "LOW",
                rule_id=vuln_id,
                title=f"Vulnerable Go module: {module} — {_headline(osv.get('summary'))}",
                description=f"{reach} {osv.get('details', '')}".strip(),
                package=module,
                installed_version=(frame.get("version") or "").removeprefix("v") or None,
                fixed_version=fixed,
                aliases=osv.get("aliases") or [],
                references=[f"https://pkg.go.dev/vuln/{vuln_id}"],
                remediation_hint=f"Build with Go {fixed} or later." if is_std and fixed else None,
                manifest="go.mod",
            )
        )
    return out


def _parse_brakeman(raw: str, root: Path) -> list[dict]:
    out = []
    for w in json.loads(raw).get("warnings", []):
        confidence = str(w.get("confidence", ""))
        out.append(
            finding(
                "brakeman",
                language="Ruby",
                file=w.get("file"),
                line=w.get("line"),
                rule_id=str(w.get("check_name") or w.get("warning_code", "")),
                severity={"High": "HIGH", "Medium": "MEDIUM", "Weak": "LOW"}.get(
                    confidence, "HIGH"
                ),
                confidence=confidence,
                title=w.get("warning_type", ""),
                description=w.get("message", ""),
                code_snippet=w.get("code") or "",
                cwe=w.get("cwe_id"),
                references=[w.get("link")],
            )
        )
    return out


def _parse_bundler_audit(raw: str, root: Path) -> list[dict]:
    data = json.loads(raw)
    results = data.get("results") or [] if isinstance(data, dict) else data
    out: list[dict] = []
    for r in results:
        if not isinstance(r, dict) or not r.get("advisory"):
            continue  # e.g. "insecure source" results carry no advisory
        adv, gem = r["advisory"], r.get("gem") or {}
        patched = [
            n
            for spec in adv.get("patched_versions") or []
            for n in re.findall(r"[\d.]+\w*", str(spec))
        ]
        ids = [
            f"{prefix}-{adv[key]}" if not str(adv[key]).startswith(prefix) else adv[key]
            for prefix, key in (("CVE", "cve"), ("GHSA", "ghsa"))
            if adv.get(key)
        ]
        out.append(
            finding(
                "bundler-audit",
                language="Ruby",
                severity=adv.get("criticality"),
                rule_id=adv.get("id", ""),
                title=f"Vulnerable gem: {gem.get('name', '?')} — {_headline(adv.get('title'))}",
                description=adv.get("description", ""),
                package=gem.get("name") or "?",
                installed_version=gem.get("version"),
                fixed_version=pick_fixed_version(gem.get("version"), patched),
                aliases=ids,
                references=[adv.get("url")],
                manifest="Gemfile.lock",
            )
        )
    return out


def _parse_phpstan(raw: str, root: Path) -> list[dict]:
    out = []
    files = json.loads(raw).get("files") or {}
    # PHP encodes an empty map as [].
    for path, info in files.items() if isinstance(files, dict) else []:
        for m in info.get("messages", []):
            out.append(
                finding(
                    "phpstan",
                    language="PHP",
                    file=path,
                    line=m.get("line"),
                    rule_id=m.get("identifier") or "",
                    severity="LOW",
                    title=_headline(m.get("message")),
                    description=m.get("message", ""),
                    type_override="CODE_QUALITY",
                )
            )
    return out


_FLAWFINDER_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+):(?:\d+:)?\s+\[(?P<level>\d)\]\s+"
    r"\((?P<cat>[^)]*)\)\s+(?P<name>[^:]+):\s*(?P<msg>.*)$"
)


def _parse_flawfinder(raw: str, root: Path) -> list[dict]:
    # --dataonly --singleline --columns: file:line:col:  [level] (category) name:message
    out = []
    for line in raw.splitlines():
        m = _FLAWFINDER_RE.match(line)
        if not m:
            continue
        out.append(
            finding(
                "flawfinder",
                language="C/C++",
                file=m["file"],
                line=int(m["line"]),
                rule_id=f"{m['cat']}/{m['name'].strip()}",
                severity={"5": "HIGH", "4": "HIGH", "3": "MEDIUM"}.get(m["level"], "LOW"),
                title=_headline(f"{m['name'].strip()}: {m['msg']}"),
                description=m["msg"].strip(),
                cwe=normalize_cwe(m["msg"]),
            )
        )
    return out


def _parse_cppcheck(raw: str, root: Path) -> list[dict]:
    out: list[dict] = []
    for err in fromstring(raw).iter("error"):
        loc = err.find("location")
        if loc is None:
            continue  # informational notes such as missingInclude
        out.append(
            finding(
                "cppcheck",
                language="C/C++",
                file=loc.get("file"),
                line=int(loc.get("line", 0)) or None,
                rule_id=err.get("id", ""),
                severity=err.get("severity", ""),
                title=_headline(err.get("msg")),
                description=err.get("verbose", "") or err.get("msg", ""),
                cwe=err.get("cwe"),
            )
        )
    return out


def _parse_cargo_audit(raw: str, root: Path) -> list[dict]:
    out = []
    for v in (json.loads(raw).get("vulnerabilities") or {}).get("list", []):
        adv, pkg = v.get("advisory") or {}, v.get("package") or {}
        patched = [
            n
            for spec in (v.get("versions") or {}).get("patched") or []
            for n in re.findall(r"\d[\w.]*", str(spec))
        ]
        out.append(
            finding(
                "cargo-audit",
                language="Rust",
                rule_id=adv.get("id", ""),
                title=f"Vulnerable crate: {adv.get('package', '?')} — {_headline(adv.get('title'))}",
                description=adv.get("description", ""),
                package=adv.get("package") or pkg.get("name") or "?",
                installed_version=pkg.get("version"),
                fixed_version=pick_fixed_version(pkg.get("version"), patched),
                aliases=adv.get("aliases") or [],
                references=[adv.get("url"), f"https://rustsec.org/advisories/{adv.get('id')}.html"],
                manifest="Cargo.lock",
            )
        )
    return out


def _parse_shellcheck(raw: str, root: Path) -> list[dict]:
    out = []
    for doc in _json_stream(raw):
        for r in doc.get("comments", []):
            code = f"SC{r.get('code', '')}"
            out.append(
                finding(
                    "shellcheck",
                    language="Shell",
                    file=r.get("file"),
                    line=r.get("line"),
                    end_line=r.get("endLine"),
                    rule_id=code,
                    severity=r.get("level", ""),
                    title=_headline(r.get("message")),
                    description=r.get("message", ""),
                    references=[f"https://www.shellcheck.net/wiki/{code}"],
                    type_override="SCRIPT_SAFETY",
                )
            )
    return out


def _parse_hadolint(raw: str, root: Path) -> list[dict]:
    out = []
    for r in json.loads(raw):
        code = r.get("code", "")
        docs = (
            f"https://www.shellcheck.net/wiki/{code}"
            if code.startswith("SC")
            else f"https://github.com/hadolint/hadolint/wiki/{code}"
        )
        out.append(
            finding(
                "hadolint",
                language="Docker",
                file=r.get("file"),
                line=r.get("line"),
                rule_id=code,
                # hadolint's levels rate best practice, not exploitability.
                severity="MEDIUM" if r.get("level") == "error" else "LOW",
                title=_headline(r.get("message")),
                description=r.get("message", ""),
                references=[docs],
                type_override="MISCONFIGURATION",
            )
        )
    return out


# "SQL.Query: SQL injection" → the module before the first dot decides the type.
SOBELOW_TYPES = {
    "SQL": ("SQL_INJECTION", "CWE-89"),
    "XSS": ("XSS", "CWE-79"),
    "CI": ("COMMAND_INJECTION", "CWE-78"),
    "RCE": ("CODE_INJECTION", "CWE-94"),
    "Traversal": ("PATH_TRAVERSAL", "CWE-22"),
    "Misc": ("INSECURE_DESERIALIZATION", "CWE-502"),
    "Config": ("MISCONFIGURATION", None),
}


def _parse_sobelow(raw: str, root: Path) -> list[dict]:
    out = []
    groups = json.loads(raw)["findings"]
    for confidence, severity in (("high", "HIGH"), ("medium", "MEDIUM"), ("low", "LOW")):
        for r in groups.get(f"{confidence}_confidence") or []:
            rule, _, title = r["type"].partition(": ")
            typ, cwe = SOBELOW_TYPES.get(rule.split(".")[0], ("OTHER", None))
            if rule.startswith("Config.Secrets"):
                typ, cwe = "HARDCODED_SECRET", "CWE-798"
            elif rule.startswith("Config.CSRF"):
                typ, cwe = "CSRF", "CWE-352"
            detail = f" (variable: {r['variable']})" if r.get("variable") else ""
            out.append(
                finding(
                    "sobelow",
                    language="Elixir",
                    file=r.get("file"),
                    line=r.get("line") or None,
                    rule_id=rule,
                    severity=severity,
                    confidence=confidence.upper(),
                    title=title or rule,
                    description=f"{title or rule}{detail}",
                    cwe=cwe,
                    references=["https://github.com/sobelow/sobelow#modules"],
                    type_override=typ,
                )
            )
    return out


PSSA_TYPES = {
    "PSAvoidUsingInvokeExpression": ("CODE_INJECTION", "CWE-95"),
    "PSAvoidUsingBrokenHashAlgorithms": ("WEAK_CRYPTO", "CWE-328"),
    "PSAvoidUsingConvertToSecureStringWithPlainText": ("HARDCODED_SECRET", "CWE-256"),
    "PSAvoidUsingAllowUnencryptedAuthentication": ("MISCONFIGURATION", "CWE-319"),
}
_PSSA_DOCS = "https://learn.microsoft.com/powershell/utility-modules/psscriptanalyzer/rules/"


def _parse_psscriptanalyzer(raw: str, root: Path) -> list[dict]:
    out = []
    for r in json.loads(raw):
        rule = r["RuleName"]
        typ, cwe = PSSA_TYPES.get(rule, ("MISCONFIGURATION", None))
        out.append(
            finding(
                "psscriptanalyzer",
                language="PowerShell",
                file=r.get("File"),
                line=r.get("Line"),
                rule_id=rule,
                severity=r.get("Severity", ""),
                title=_headline(r.get("Message")),
                description=r.get("Message", ""),
                cwe=cwe,
                references=[_PSSA_DOCS + rule.removeprefix("PS").lower()],
                type_override=typ,
            )
        )
    return out


def _parse_zizmor(raw: str, root: Path) -> list[dict]:
    out = []
    for r in json.loads(raw):
        if r.get("ignored"):
            continue
        locations = r.get("locations") or []
        primary: dict = next(
            (loc for loc in locations if (loc.get("symbolic") or {}).get("kind") == "Primary"),
            locations[0] if locations else {},
        )
        symbolic = primary.get("symbolic") or {}
        key = symbolic.get("key") or {}
        local = key.get("Local") or {}
        concrete = primary.get("concrete") or {}
        span = concrete.get("location") or {}
        det = r.get("determinations") or {}
        fixes = [f["title"] for f in r.get("fixes") or [] if f.get("title")]
        note = symbolic.get("annotation") or ""
        out.append(
            finding(
                "zizmor",
                language="GitHub Actions",
                file=local.get("verbatim_path") or local.get("given_path"),
                line=(span.get("start_point") or {}).get("row", -1) + 1 or None,
                end_line=(span.get("end_point") or {}).get("row", -1) + 1 or None,
                rule_id=r.get("ident", ""),
                severity=det.get("severity"),
                confidence=det.get("confidence", ""),
                title=_headline(f"{r.get('desc', '')}: {note}" if note else r.get("desc")),
                description=f"{r.get('desc', '')}. {note}".strip(),
                code_snippet=(concrete.get("feature") or "")[:500],
                references=[r.get("url")],
                remediation_hint=f"zizmor suggests: {'; '.join(fixes)}." if fixes else None,
                type_override="CODE_INJECTION"
                if r.get("ident") == "template-injection"
                else "MISCONFIGURATION",
            )
        )
    return out


def _parse_checkov(raw: str, root: Path) -> list[dict]:
    data = json.loads(raw)
    out = []
    for report in data if isinstance(data, list) else [data]:
        for r in (report.get("results") or {}).get("failed_checks") or []:
            span = r.get("file_line_range") or [None, None]
            out.append(
                finding(
                    "checkov",
                    language=report.get("check_type", ""),
                    file=(r.get("file_path") or "").lstrip("/"),
                    line=span[0] or None,
                    end_line=span[-1] or None,
                    rule_id=r.get("check_id", ""),
                    severity=r.get("severity") or "MEDIUM",
                    title=_headline(r.get("check_name")),
                    description=f"{r.get('check_name', '')} ({r.get('resource', '')})",
                    references=[r.get("guideline")],
                    type_override="MISCONFIGURATION",
                )
            )
    return out


def _parse_spotbugs(raw: str, root: Path) -> list[dict]:
    out: list[dict] = []
    for bug in fromstring(raw).iter("BugInstance"):
        sl = bug.find("SourceLine")
        is_security = bug.get("category") in ("SECURITY", "MALICIOUS_CODE")
        out.append(
            finding(
                "spotbugs",
                language="Java",
                file=sl.get("sourcepath") if sl is not None else None,
                line=int(sl.get("start", 0)) or None if sl is not None else None,
                rule_id=bug.get("type", ""),
                severity={"1": "HIGH", "2": "MEDIUM"}.get(bug.get("priority", "2"), "LOW"),
                title=_headline(bug.findtext("ShortMessage")),
                description=bug.findtext("LongMessage") or "",
                cwe=bug.get("cweid"),
                type_override=None if is_security else "CODE_QUALITY",
            )
        )
    return out


PARSERS: dict[str, Callable[[str, Path], list[dict]]] = {
    "bandit": _parse_bandit,
    "pip-audit": _parse_pip_audit,
    "semgrep": _parse_semgrep,
    "trufflehog": _parse_trufflehog,
    "eslint": _parse_eslint,
    "npm-audit": _parse_npm_audit,
    "osv-scanner": _parse_osv_scanner,
    "gosec": _parse_gosec,
    "govulncheck": _parse_govulncheck,
    "brakeman": _parse_brakeman,
    "bundler-audit": _parse_bundler_audit,
    "phpstan": _parse_phpstan,
    "flawfinder": _parse_flawfinder,
    "cppcheck": _parse_cppcheck,
    "cargo-audit": _parse_cargo_audit,
    "shellcheck": _parse_shellcheck,
    "hadolint": _parse_hadolint,
    "zizmor": _parse_zizmor,
    "checkov": _parse_checkov,
    "psscriptanalyzer": _parse_psscriptanalyzer,
    "sobelow": _parse_sobelow,
    "spotbugs": _parse_spotbugs,
}


# ---------- Post-processing shared by every scanner ---------------------------------


def _relative(path: str | None, cwd: Path, root: Path) -> str | None:
    """Repo-relative POSIX path, whatever form the scanner used."""
    if not path:
        return path
    full = Path(path) if Path(path).is_absolute() else cwd / path
    for base in (root, root.resolve()):
        for candidate in (full, full.resolve()):
            try:
                return candidate.relative_to(base).as_posix()
            except ValueError:
                continue
    return Path(path).as_posix()


def _mask_literals(text: str) -> str:
    """Mask anything that could be the secret in a line flagged as containing one."""
    text = re.sub(r"""(["'`])(?:(?!\1).)+\1""", rf"\1{REDACTED}\1", text)
    return re.sub(r"""([:=]\s*)(?!\s|["'`=]|\[REDACTED\])\S+""", rf"\1{REDACTED}", text)


class _Source:
    """Cached line access to files in the scanned repo."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.cache: dict[str, list[str]] = {}

    def line(self, rel: str | None, number: int | None) -> str:
        if not rel or not number:
            return ""
        if rel not in self.cache:
            path = (self.root / rel).resolve()
            try:
                inside = path.is_relative_to(self.root)
                text = path.read_text("utf-8", errors="replace") if inside else ""
            except OSError:
                text = ""
            self.cache[rel] = text.splitlines()
        lines = self.cache[rel]
        return lines[number - 1] if 0 < number <= len(lines) else ""


def _advisory_key(f: dict) -> str:
    """One name per vulnerability, so that every tool reporting it agrees on the id."""
    names = sorted({f["rule_id"], *f["aliases"]} - {""})
    for prefix in ("GHSA-", "CVE-"):
        if match := next((n for n in names if n.startswith(prefix)), None):
            return match
    return f["rule_id"]


def dependency_hint(f: dict) -> str:
    if f["fixed_version"]:
        current = f" (currently {f['installed_version']})" if f["installed_version"] else ""
        return f"Upgrade {f['package']} to {f['fixed_version']} or later{current}."
    return f"No fixed release of {f['package']} is known: replace it, or mitigate and monitor the advisory."


def _merge(into: dict, other: dict) -> None:
    """Fold a second report of the same dependency vulnerability into the first."""
    into["tools"] = sorted({*into["tools"], *other["tools"]})
    into["severity"] = min(into["severity"], other["severity"], key=SEVERITY_ORDER.index)
    for key in ("cwe", "references", "aliases"):
        into[key] = list(dict.fromkeys([*into[key], *other[key]]))
    for key in ("installed_version", "fixed_version", "description", "remediation_hint"):
        into[key] = into[key] or other[key]


def finalize(findings: list[dict], root: Path, secrets: Iterable[str] = ()) -> list[dict]:
    """Assign stable ids, merge duplicates, redact secrets and add remediation.

    Ids deliberately exclude the line number: a fix near the top of a file must
    not make every finding below it look new. Code findings are identified by
    tool, rule, file and the text of the flagged line; identical lines are told
    apart by order. Dependency findings are identified by package, advisory and
    manifest, independent of the tool.
    """
    secrets = list(secrets)
    source = _Source(root)
    for f in findings:
        if f["severity"] not in SEVERITY_ORDER:
            f["severity"] = "UNKNOWN"
    by_id: dict[str, dict] = {}
    seen: set[tuple] = set()
    occurrences: Counter[tuple] = Counter()

    code = sorted(
        (f for f in findings if f["type"] != "VULNERABLE_DEPENDENCY"),
        key=lambda f: (f["tool"], f["file"] or "", f["line"] or 0, f["rule_id"]),
    )
    for f in code:
        where = (f["tool"], f["rule_id"], f["file"], f["line"], f["title"])
        if where in seen:
            continue
        seen.add(where)

        is_secret = f["type"] == "HARDCODED_SECRET"
        text = scrub(source.line(f["file"], f["line"]), secrets)
        if not f["code_snippet"] and f["tool"] != "trufflehog":
            f["code_snippet"] = text.strip()[:500]
        if is_secret:
            text = _mask_literals(text)
            for key in ("title", "description", "code_snippet"):
                if f["tool"] != "trufflehog":
                    f[key] = _mask_literals(f[key])
        anchor = (f["tool"], f["rule_id"], f["file"], " ".join(text.split()) or f["title"])
        f["id"] = make_id(*anchor, occurrences[anchor])
        occurrences[anchor] += 1
        docs = (
            f"See {f['references'][0]}" if f["references"] else "Review the flagged code by hand."
        )
        f["remediation_hint"] = f["remediation_hint"] or REMEDIATION.get(f["type"], docs)
        by_id[f["id"]] = f

    for f in findings:
        if f["type"] != "VULNERABLE_DEPENDENCY":
            continue
        name = re.sub(r"[-_.]+", "-", f["package"] or "").lower()
        f["id"] = make_id("dependency", name, _advisory_key(f), f["manifest"] or "")
        if f["id"] in by_id:
            _merge(by_id[f["id"]], f)
        else:
            by_id[f["id"]] = f

    result = list(by_id.values())
    for f in result:
        if f["type"] == "VULNERABLE_DEPENDENCY":
            f["remediation_hint"] = f["remediation_hint"] or dependency_hint(f)
            if f["severity"] == "UNKNOWN":
                # Unrated is not harmless: keep it in the default fix loop.
                f["severity"] = "HIGH"
                f["severity_assumed"] = True
        for key in ("title", "description", "code_snippet"):
            f[key] = scrub(f[key] or "", secrets)
    result.sort(
        key=lambda f: (
            SEVERITY_ORDER.index(f["severity"]),
            f["file"] or f["manifest"] or "",
            f["line"] or 0,
            f["id"],
        )
    )
    return result


def _read_report(workspace: Path) -> dict:
    try:
        return json.loads((workspace / "scan_report.json").read_text("utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def main(argv: list[str] | None = None, *, secrets: Iterable[str] = ()) -> int:
    p = argparse.ArgumentParser(description="Normalise raw scanner output into findings.json.")
    p.add_argument("--workspace", required=True, type=Path)
    args = p.parse_args(argv)

    raw_dir = args.workspace / "raw"
    if not raw_dir.is_dir():
        sys.stderr.write(f"[parse] no raw/ directory at {raw_dir}\n")
        return 1

    report = _read_report(args.workspace)
    root = Path(report.get("root") or args.workspace)
    scanners = {s["name"]: s for s in report.get("scanners") or []}
    cwds = {
        r["raw"]: Path(r["cwd"])
        for s in scanners.values()
        for r in s.get("runs") or []
        if r.get("raw")
    }

    all_findings: list[dict] = []
    counts: Counter[str] = Counter()
    for raw_path in sorted(raw_dir.iterdir()):
        name = raw_path.stem.split("@")[0]  # "gosec@1.json" → "gosec"
        parser = PARSERS.get(name)
        if not parser:
            sys.stderr.write(f"[parse] no parser for {name}, skipping\n")
            continue
        text = raw_path.read_text(encoding="utf-8", errors="replace")
        if not text.strip():
            continue
        cwd = cwds.get(raw_path.name, root)
        try:
            found = parser(text, root)
        except Exception as e:
            sys.stderr.write(f"[parse] {name} parser failed: {e}\n")
            # The scanner ran but we don't know what it said: that's a failure,
            # not a clean result. Keep the original error if there is one.
            entry = scanners.get(name)
            if entry and entry["status"] not in ("error", "timeout"):
                entry.update(status="error", error=f"could not parse output: {e}")
            continue
        for f in found:
            f["file"] = _relative(f["file"], cwd, root)
            if f["type"] == "VULNERABLE_DEPENDENCY":
                manifest = f["manifest"] or _run_file(scanners.get(name), raw_path.name)
                f["manifest"] = _relative(manifest, cwd, root)
        counts[name] += len(found)
        all_findings.extend(found)

    findings = finalize(all_findings, root, secrets)
    for name, entry in scanners.items():
        if entry["status"] == "ok" and not counts[name]:
            entry["status"] = "clean"
        if entry["status"] in ("ok", "clean"):
            entry["findings"] = counts[name]
            print(f"[parse] {name}: {counts[name]} findings")
    if report:
        (args.workspace / "scan_report.json").write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )

    out_path = args.workspace / "findings.json"
    out_path.write_text(json.dumps(findings, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[parse] wrote {len(findings)} unique findings to {out_path}")
    return 0


def _run_file(entry: dict | None, raw_name: str) -> str | None:
    """The input file of a per-file scanner run (e.g. which requirements.txt)."""
    runs = (entry or {}).get("runs") or []
    return next((r.get("file") for r in runs if r.get("raw") == raw_name), None)


if __name__ == "__main__":
    sys.exit(main())
