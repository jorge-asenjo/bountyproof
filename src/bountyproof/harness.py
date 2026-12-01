"""Export the class cards as Agent Skills for other coding agents (Codex, OpenCode, Gemini CLI).

Only the knowledge travels: one skill per card in ``reference/classes/`` plus an index skill that
routes a signal to its card. The chain (the discoverer, validator and judge agents, the phases and
the scope-guard hook) runs only in Claude Code, so in another harness nothing keeps requests in
scope: the hunter does.

Each exported folder carries a ``.bountyproof`` marker. Reinstalling replaces only marked folders
and removes marked ones whose card is gone; a folder of the same name without the marker is left
alone and reported.
"""

from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from .assets import assets_root

PREFIX = "bountyproof-"
INDEX = PREFIX + "class-index"
MARKER = ".bountyproof"
SUPPORT = ("vuln-class-gotchas.md", "cvss-cheat-sheet.md")  # cards cite them as ../<name>
MAX_DESC = 1024

CHAIN_NOTE = (
    "Only the class knowledge goes to {harness}. The agents, the phases and the scope guard run only in "
    "Claude Code: in {harness}, nothing keeps your requests in scope but you."
)


def harness_dirs() -> dict[str, Path]:
    home = Path.home()
    config = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config")
    return {
        "codex": home / ".agents" / "skills",  # Codex's user skills; OpenCode and Gemini CLI read it too
        "opencode": config / "opencode" / "skills",
        "gemini": home / ".gemini" / "skills",
    }


class HarnessError(RuntimeError):
    pass


@dataclass
class Result:
    target: Path
    written: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


def _cards(reference: Path) -> dict[str, str]:
    cards = reference / "classes"
    return {p.stem: p.read_text(encoding="utf-8") for p in sorted(cards.glob("*.md")) if not p.name.startswith("_")}


def _signals(index: str) -> dict[str, list[str]]:
    """card -> the index's signal cells that route to it."""
    out: dict[str, list[str]] = {}
    for line in index.splitlines():
        match = re.fullmatch(r"\|\s*(.+?)\s*\|\s*\[([a-z0-9-]+)\]\([a-z0-9-]+\.md\)\s*\|", line.strip())
        if match:
            out.setdefault(match.group(2), []).append(match.group(1).replace("`", ""))
    return out


def _quote(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _description(title: str, signals: list[str]) -> str:
    base = (
        f"bountyproof class card: {title}. When to suspect it, how to test it, the check that separates a "
        "real bug from a 200 OK, what triagers reject, chains and typical severity. Use when a lead, a "
        f"recon signal or the target's stack points at {title}."
    )
    if not signals:
        return base
    hint = " Signals: " + "; ".join(signals)
    room = MAX_DESC - len(base) - 1
    if len(hint) > room:
        hint = hint[: room - 1].rsplit(" ", 1)[0].rstrip(";,") + "…"
    return base + hint


def _relink(text: str, names: set[str]) -> str:
    text = re.sub(r"`\.\./([a-z0-9-]+\.md)`", rf"`../{INDEX}/\1`", text)
    text = text.replace("`_index.md`", f"`../{INDEX}/SKILL.md`")

    def card(match: re.Match[str]) -> str:
        name = match.group(2)
        return f"{match.group(1)}../{PREFIX}{name}/SKILL.md{match.group(3)}" if name in names else match.group(0)

    text = re.sub(r"(`)([a-z0-9-]+)\.md(`)", card, text)
    return re.sub(r"(\]\()([a-z0-9-]+)\.md(\))", card, text)


def render(reference: Path) -> dict[str, dict[str, str]]:
    """skill folder name -> {file name: content}."""
    cards = _cards(reference)
    if not cards:
        raise HarnessError(f"no class cards in {reference / 'classes'}")
    names = set(cards)
    index = (reference / "classes" / "_index.md").read_text(encoding="utf-8")
    signals = _signals(index)
    skills: dict[str, dict[str, str]] = {}
    for name, text in cards.items():
        title = text.splitlines()[0].removeprefix("# ").strip()
        front = f"---\nname: {PREFIX}{name}\ndescription: {_quote(_description(title, signals.get(name, [])))}\n---\n\n"
        skills[PREFIX + name] = {"SKILL.md": front + _relink(text, names)}
    desc = (
        "Pick which bountyproof class card to load for a bug bounty lead: tables that map a stack "
        "fingerprint, a parameter, a path or a response to one card. Use before testing a lead, and load "
        "only the cards it points at."
    )
    files = {"SKILL.md": f"---\nname: {INDEX}\ndescription: {_quote(desc)}\n---\n\n" + _relink(index, names)}
    for extra in SUPPORT:
        path = reference / extra
        if path.is_file():
            files[extra] = path.read_text(encoding="utf-8")
    skills[INDEX] = files
    return skills


def _ours(folder: Path) -> bool:
    return (folder / MARKER).is_file()


def install(target: Path, *, dry_run: bool = False, reference: Path | None = None) -> Result:
    skills = render(reference or assets_root() / "reference")
    result = Result(target)
    if target.exists() and not target.is_dir():
        raise HarnessError(f"{target} exists and isn't a folder")
    for folder in sorted(target.glob(PREFIX + "*")) if target.is_dir() else []:
        if folder.name not in skills and folder.is_dir() and _ours(folder):
            result.removed.append(folder.name)
            if not dry_run:
                shutil.rmtree(folder)
    for name, files in skills.items():
        folder = target / name
        if folder.exists() and not _ours(folder):
            result.skipped.append(name)
            continue
        result.written.append(name)
        if dry_run:
            continue
        if folder.exists():
            shutil.rmtree(folder)
        folder.mkdir(parents=True)
        for file_name, content in files.items():
            (folder / file_name).write_text(content, encoding="utf-8", newline="\n")
        (folder / MARKER).write_text("exported by `bountyproof install`; safe to delete\n", encoding="utf-8")
    return result


def uninstall(target: Path, *, dry_run: bool = False) -> Result:
    result = Result(target)
    for folder in sorted(target.glob(PREFIX + "*")) if target.is_dir() else []:
        if folder.is_dir() and _ours(folder):
            result.removed.append(folder.name)
            if not dry_run:
                shutil.rmtree(folder)
    return result
