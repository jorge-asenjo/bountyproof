"""Before discovery: how much code there is, how it will be split and roughly what that costs.

Discovery is where a white-box hunt spends most of its tokens: each discoverer searches its shard of
the source and re-reads what it found on every turn. `bountyproof estimate` measures the source (no
agents, no tokens), reads the hunt budget from `STRATEGY.md` and prints a rough size band, so the
hunter can cut shards or pick a cheaper discoverer model before the window is gone.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

DEFAULT_SHARDS = 4
MAX_SHARDS = 8
DEFAULT_MODEL = "inherit"  # agents/discoverer.md sets no model: the session's
MODELS = ("inherit", "opus", "sonnet", "haiku")
BYTES_PER_TOKEN = 4  # rough, for code
MAX_FILE = 512 * 1024  # bigger files are data, bundles or generated code nobody reads whole

CODE_EXT = {
    ".c", ".cc", ".cfg", ".cjs", ".conf", ".cpp", ".cs", ".dart", ".ex", ".exs", ".go", ".gradle", ".graphql",
    ".groovy", ".h", ".hpp", ".html", ".ini", ".java", ".js", ".json", ".jsx", ".kt", ".kts", ".lua", ".m",
    ".mjs", ".mm", ".php", ".pl", ".properties", ".proto", ".py", ".rb", ".rs", ".scala", ".sh", ".sql",
    ".svelte", ".swift", ".tf", ".toml", ".ts", ".tsx", ".vue", ".xml", ".yaml", ".yml",
}  # fmt: skip
SKIP_DIRS = {
    ".git", ".gradle", ".idea", ".next", ".venv", "__pycache__", "bower_components", "build", "coverage",
    "dist", "node_modules", "out", "target", "vendor", "venv",
}  # fmt: skip

# The one real data point so far (0.2, a white-box hunt on a mid-size Java codebase): about 470k tokens
# of code in 5 shards, discoverers on Opus, used a whole 5-hour Pro window without finishing discovery.
REFERENCE_LINES = (
    "about 470k tokens of code in 5 shards, discoverers on Opus, used a whole 5-hour",
    "Pro window without finishing discovery.",
)
BANDS = (  # (upper bound in tokens of code, band, what to expect)
    (50_000, "small", "discovery should take a small part of a 5-hour window"),
    (200_000, "medium", "discovery can take a large part of a 5-hour window, more on Opus"),
    (None, "large", "expect discovery alone to take one 5-hour window or more"),
)


@dataclass(frozen=True)
class Budget:
    model: str = DEFAULT_MODEL
    shards: int = DEFAULT_SHARDS
    source: str = "default"  # where it came from: default, STRATEGY.md or the command line


@dataclass(frozen=True)
class Size:
    files: int = 0
    lines: int = 0
    bytes: int = 0
    skipped_large: int = 0

    @property
    def tokens(self) -> int:
        return self.bytes // BYTES_PER_TOKEN


def read_budget(ws: Path) -> Budget:
    """The `## Hunt budget` lines of STRATEGY.md; anything missing or unreadable keeps the default."""
    try:
        text = (ws / "STRATEGY.md").read_text(encoding="utf-8")
    except OSError:
        return Budget()
    model, shards, found = DEFAULT_MODEL, DEFAULT_SHARDS, False
    m = re.search(r"^\s*-\s*Discoverer model:\s*`?([A-Za-z0-9._-]+)", text, re.MULTILINE | re.IGNORECASE)
    if m and m.group(1).lower() in MODELS:
        model, found = m.group(1).lower(), True
    m = re.search(r"^\s*-\s*Max shards:\s*`?(\d+)", text, re.MULTILINE | re.IGNORECASE)
    if m and 1 <= int(m.group(1)) <= MAX_SHARDS:
        shards, found = int(m.group(1)), True
    return Budget(model, shards, "STRATEGY.md" if found else "default")


def measure(root: Path) -> Size:
    """Source files under ``root``, without VCS folders, dependencies, build output or huge files."""
    files = lines = size = skipped = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in filenames:
            path = Path(dirpath) / name
            if path.suffix.lower() not in CODE_EXT or path.is_symlink():
                continue
            try:
                length = path.stat().st_size
                if length > MAX_FILE:
                    skipped += 1
                    continue
                data = path.read_bytes()
            except OSError:
                continue
            if b"\0" in data[:4096]:
                continue
            files += 1
            size += length
            lines += data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0)
    return Size(files, lines, size, skipped)


def band(tokens: int) -> tuple[str, str]:
    for limit, name, expect in BANDS:
        if limit is None or tokens < limit:
            return name, expect
    raise AssertionError("unreachable")  # pragma: no cover


def _k(n: int) -> str:
    return f"{n / 1000:.0f}k" if n >= 10_000 else f"{n:,}"


def estimate(ws: Path, budget: Budget) -> dict:
    source = ws / "source"
    size = measure(source) if source.is_dir() else Size()
    out = {"model": budget.model, "shards": budget.shards, "budget_from": budget.source}
    if not size.files:
        surface = ws / "notes" / "attack-surface.md"
        out.update({"mode": "blackbox", "surface_bytes": surface.stat().st_size if surface.is_file() else 0})
        return out
    name, expect = band(size.tokens)
    out.update(
        {
            "mode": "whitebox",
            "files": size.files,
            "lines": size.lines,
            "tokens": size.tokens,
            "skipped_large": size.skipped_large,
            "tokens_per_shard": size.tokens // max(budget.shards, 1),
            "band": name,
            "expect": expect,
        }
    )
    return out


def render(est: dict) -> str:
    model = "the session's model" if est["model"] == "inherit" else est["model"]
    origin = "default" if est["budget_from"] == "default" else f"from {est['budget_from']}"
    plan = f"at most {est['shards']} shard(s), discoverers on {model} ({origin})"
    if est["mode"] == "blackbox":
        return "\n".join(
            [
                "Discovery estimate (rough)",
                "  Source:    none in source/ (black-box). Discoverers reason over notes/attack-surface.md",
                "             and the captured traffic: discovery costs little next to validation.",
                f"  Plan:      {plan}",
            ]
        )
    skipped = f", {est['skipped_large']} file(s) over 512 KB left out" if est["skipped_large"] else ""
    lines = [
        "Discovery estimate (rough)",
        f"  Source:    {est['files']:,} files, {est['lines']:,} lines, about {_k(est['tokens'])} tokens of code",
        f"             (source/, without .git, dependencies or build output{skipped})",
        f"  Plan:      {plan}",
        f"             = about {_k(est['tokens_per_shard'])} tokens of code per discoverer, searched in part and",
        "             re-read on every turn",
        f"  Size:      {est['band']}: {est['expect']}.",
    ]
    if est["band"] != "small":
        lines += [
            f"  Reference: {REFERENCE_LINES[0]}",
            f"             {REFERENCE_LINES[1]}",
            "  To spend less: shard only the UNTRUSTED components in notes/threat-model.md, fewer shards",
            "  (`Max shards` in STRATEGY.md), or a cheaper discoverer (`Discoverer model`).",
        ]
    return "\n".join(lines)
