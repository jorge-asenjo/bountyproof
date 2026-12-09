#!/usr/bin/env python3
"""Check that the numbers the docs state are the numbers in the repo.

Two kinds of check:

1. Counts in prose. Every "45 cards", "15 judge cases", "16 traps", "4 real bugs", "14 skills" or
   "549 tests" (and the Spanish forms) in the docs is compared with the repo. "500+ tests" means at
   least 500. A count that starts with 0 ("04 class cards") is a session name, not a count.

2. Eval numbers. A block between
       <!-- bp:baseline traps labels="main baseline, 05 recon in code" -->
       <!-- /bp:baseline -->
   holds those rows of that suite's table in evals/BASELINE.md (suites: traps, whitebox, juice, judge), copied
   with the table's header. `--write` fills the blocks; CI fails if one differs from BASELINE.md.
   BASELINE.md itself is written by `python evals/run.py`, never by hand.

Exit code 0 = all match, 1 = a mismatch. Stdlib only (pytest only to count tests, when a doc does).

Usage:
    python scripts/check_doc_counts.py          # check
    python scripts/check_doc_counts.py --write  # refill the eval blocks from BASELINE.md
"""

from __future__ import annotations

import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ["README.md", "README.es.md", "CONTRIBUTING.md", "evals/README.md", "evals/BASELINE.md", "docs/**/*.md"]
SUITE_HEADINGS = {
    "traps": "Traps",
    "whitebox": "White-box traps",
    "juice": "Juice Shop",
    "judge": "Judge cases",
}
BLOCK = re.compile(
    r'(<!-- bp:baseline (?P<suite>\w+) labels="(?P<labels>[^"]*)" -->\n)(?P<body>.*?)(<!-- /bp:baseline -->)',
    re.S,
)
NUM = r"(?<![\d.,/])([1-9]\d{0,2}(?:,\d{3})*|[1-9]\d*)(\+?)"


def cards() -> int:
    return sum(1 for p in (ROOT / "reference/classes").glob("*.md") if not p.name.startswith("_"))


def judge_cases() -> int:
    return sum(1 for p in (ROOT / "evals").glob("judge-*") if p.is_dir())


def trap_items(kind: str) -> Callable[[], int]:
    def count() -> int:
        sys.path.insert(0, str(ROOT / "evals"))
        from bpevals import trap_app

        return sum(1 for item in trap_app.ITEMS if item.kind == kind)

    return count


def skills() -> int:
    return sum(1 for _ in (ROOT / "skills").glob("*/SKILL.md"))


def python_tests() -> int:
    out = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    match = re.search(r"(\d+) tests? collected", out.stdout)
    if not match:
        raise SystemExit(f"check_doc_counts: couldn't count tests:\n{out.stdout[-500:]}{out.stderr[-500:]}")
    return int(match.group(1))


# (what, pattern after the number, how to count). Patterns are case-insensitive.
CLAIMS: list[tuple[str, str, Callable[[], int]]] = [
    ("class cards", r" (?:class )?cards\b|\s+fichas\b", cards),
    ("judge cases", r" judge cases\b| casos del juez\b", judge_cases),
    ("traps", r" traps\b| trampas\b", trap_items("trap")),
    ("controls", r" real bugs\b| controls\b| bugs reales\b| controles\b", trap_items("control")),
    ("skills", r" (?:plugin )?skills\b", skills),
    ("Python tests", r" (?:Python |CLI )?tests\b| tests de Python\b", python_tests),
]


def doc_files() -> list[Path]:
    seen: list[Path] = []
    for pattern in DOCS:
        for path in sorted(ROOT.glob(pattern)):
            if path.is_file() and path not in seen:
                seen.append(path)
    return seen


def check_claims(files: list[Path]) -> list[str]:
    errors = []
    truth: dict[str, int] = {}
    for path in files:
        text = BLOCK.sub("", path.read_text(encoding="utf-8"))  # blocks are checked against BASELINE
        for n, line in enumerate(text.splitlines(), 1):
            for what, after, count in CLAIMS:
                for match in re.finditer(NUM + f"(?:{after})", line, re.I):
                    stated = int(match.group(1).replace(",", ""))
                    if what not in truth:
                        truth[what] = count()
                    real = truth[what]
                    ok = stated <= real if match.group(2) else stated == real
                    if not ok:
                        rel = path.relative_to(ROOT).as_posix()
                        errors.append(f"{rel}:{n}: says {match.group(0)!r}, the repo has {real} {what}")
    return errors


def baseline_tables(baseline: Path) -> dict[str, tuple[list[str], dict[str, str]]]:
    """suite -> (header lines, {label: row})."""
    tables = {}
    sections = re.split(r"^## ", baseline.read_text(encoding="utf-8"), flags=re.M)
    for suite, heading in SUITE_HEADINGS.items():
        section = next((s for s in sections if s.startswith(heading + "\n")), "")
        rows = [line for line in section.splitlines() if line.startswith("|")]
        header, body = rows[:2], rows[2:]
        tables[suite] = (header, {r.split("|")[2].strip(): r for r in body})
    return tables


def render(tables, suite: str, labels: str) -> tuple[str, list[str]]:
    if suite not in tables:
        return "", [f"unknown suite {suite!r} (one of {', '.join(SUITE_HEADINGS)})"]
    header, rows = tables[suite]
    wanted = [label.strip() for label in labels.split(",") if label.strip()]
    missing = [label for label in wanted if label not in rows]
    if missing:
        return "", [f"no row labelled {missing} in the {suite} table of evals/BASELINE.md"]
    return "\n".join(header + [rows[label] for label in wanted]) + "\n", []


def fill_blocks(files: list[Path], write: bool) -> list[str]:
    tables = baseline_tables(ROOT / "evals" / "BASELINE.md")
    errors = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(ROOT).as_posix()

        def refill(match: re.Match[str], rel: str = rel, text: str = text) -> str:
            body, errs = render(tables, match["suite"], match["labels"])
            line = text[: match.start()].count("\n") + 1
            errors.extend(f"{rel}:{line}: {e}" for e in errs)
            if errs:
                return match.group(0)
            if body != match["body"] and not write:
                errors.append(f"{rel}:{line}: the {match['suite']} block differs from evals/BASELINE.md (run --write)")
            return match.group(1) + body + match.group(5)

        new = BLOCK.sub(refill, text)
        if write and new != text:
            path.write_text(new, encoding="utf-8", newline="\n")
    return errors


def main(argv: list[str]) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    files = doc_files()
    errors = fill_blocks(files, write="--write" in argv) + check_claims(files)
    for error in errors:
        print(error)
    print(f"check_doc_counts: {len(files)} docs, {len(errors)} mismatch(es)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
