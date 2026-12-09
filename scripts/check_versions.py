#!/usr/bin/env python3
"""Check that every place that states the version states the same one.

The Python package (`src/bountyproof/__init__.py`), the Claude Code plugin (`.claude-plugin/plugin.json`
and any version in `marketplace.json`) and the newest `## x.y.z` heading of `CHANGELOG.md`. With
`--tag vX.Y.Z` (a release), the tag too. With `--installed <bountyproof executable>`, what an installed
wheel reports with `--version`.

Exit code 0 = all match, 1 = a mismatch. Stdlib only.

Usage:
    python scripts/check_versions.py
    python scripts/check_versions.py --tag v0.2.1
    python scripts/check_versions.py --installed .venv/bin/bountyproof
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def stated(root: Path = ROOT) -> dict[str, str]:
    """Where -> version, for every place in the repo that states one."""
    out: dict[str, str] = {}
    init = (root / "src" / "bountyproof" / "__init__.py").read_text(encoding="utf-8")
    m = re.search(r'^__version__ = "([^"]+)"', init, re.MULTILINE)
    out["src/bountyproof/__init__.py"] = m.group(1) if m else ""
    plugin = json.loads((root / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    out[".claude-plugin/plugin.json"] = str(plugin.get("version", ""))
    market = json.loads((root / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
    for entry in market.get("plugins") or []:
        if "version" in entry:
            out[f".claude-plugin/marketplace.json ({entry.get('name')})"] = str(entry["version"])
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    m = re.search(r"^## v?(\d+\.\d+\.\d+\S*)", changelog, re.MULTILINE)
    out["CHANGELOG.md (newest entry)"] = m.group(1) if m else ""
    return out


def installed(executable: str) -> str:
    proc = subprocess.run([executable, "--version"], capture_output=True, text=True, encoding="utf-8")
    m = re.search(r"(\d+\.\d+\.\d+\S*)", proc.stdout + proc.stderr)
    return m.group(1) if m else ""


def check(found: dict[str, str]) -> list[str]:
    package = found.get("src/bountyproof/__init__.py", "")
    errors = [f"{where}: no version found" for where, v in found.items() if not v]
    errors += [f"{where}: {v}, but the package is {package}" for where, v in found.items() if v and v != package]
    return errors


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--tag", help="the release tag, e.g. v0.2.1")
    p.add_argument("--installed", metavar="EXE", help="an installed `bountyproof` to ask for --version")
    args = p.parse_args(argv)
    found = stated()
    if args.tag:
        found["the release tag"] = args.tag[1:] if args.tag.startswith("v") else args.tag
    if args.installed:
        found["the installed wheel"] = installed(args.installed)
    errors = check(found)
    for e in errors:
        print(f"::error::{e}" if "GITHUB_ACTIONS" in os.environ else e)
    package = found.get("src/bountyproof/__init__.py")
    print(f"check_versions: {package} in {len(found)} place(s), {len(errors)} mismatch(es)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
