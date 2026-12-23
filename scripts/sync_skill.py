#!/usr/bin/env python3
"""Regenerate the copies of the assistant runbook from yobitsugi/data/SKILL.md.

  SKILL.md                             for people who drop the repo into ~/.claude/skills/
  yobitsugi/templates/slash_command.md the same text without frontmatter, for other assistants

Usage: python scripts/sync_skill.py [--check]
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "yobitsugi" / "data" / "SKILL.md"


def expected() -> dict[Path, str]:
    text = SOURCE.read_text(encoding="utf-8")
    body = text.split("---\n", 2)[2].lstrip("\n")
    return {ROOT / "SKILL.md": text, ROOT / "yobitsugi" / "templates" / "slash_command.md": body}


def main() -> int:
    stale = [p for p, t in expected().items() if p.read_text(encoding="utf-8") != t]
    if "--check" in sys.argv[1:]:
        for p in stale:
            print(f"{p.relative_to(ROOT)} is out of date; run: python scripts/sync_skill.py")
        return 1 if stale else 0
    for p in stale:
        p.write_text(expected()[p], encoding="utf-8", newline="\n")
        print(f"updated {p.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
