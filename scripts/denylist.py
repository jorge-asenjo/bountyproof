#!/usr/bin/env python3
"""Keep private names out of this public repo without publishing them.

The maintainer keeps the real list outside the repo, in `.git/info/denylist.txt`, where the local
pre-commit and pre-push hooks read it. This script turns it into keyed hashes
(`scripts/.denylist.sha256`) that CI checks against every tracked file, every file a pull request's
commits touch, their paths and their commit messages. Nothing in the repo or in the CI log ever shows
a name: a match prints the file and line, never the text.

Hashes are HMAC-SHA256 with a key that lives only in the maintainer's `.git/info/denylist.key` and
in the repository secret `DENYLIST_KEY`. A plain SHA-256 of a short name can be reversed by hashing a
list of names; without the key it can't.

How a term matches (the text and the term are both case-folded, accents dropped, split into words):
  - `foo`, `foo bar`: anywhere inside a word (`xfooy`), and a multi-word term also as consecutive
    words with any separator (`Foo-Bar`, `foo.bar`) or run together (`FooBar`).
  - `\\bfoo\\b`: only as a whole word (or whole consecutive words).
The local list may use the few regex pieces the hooks need: `\\b`, `\\.`, ` ?`, `-?` and `[\\/]+`.

Fails closed: no key, no list, a malformed line, or a key that doesn't match the list (the canary
entry, which `build` always adds, isn't found) exits 2.

Exit codes: 0 clean, 1 a match, 2 can't check.

Usage:
    python scripts/denylist.py build            # maintainer: .git/info/denylist.txt -> .denylist.sha256
    python scripts/denylist.py scan             # every tracked file
    python scripts/denylist.py scan --range A..B  # also each commit in A..B: changed files, paths, message
    python scripts/denylist.py scan FILE...     # these files only

Stdlib only.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import subprocess
import sys
import unicodedata
from collections.abc import Iterable, Iterator
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HASHES = REPO / "scripts" / ".denylist.sha256"
KEY_ENV = "DENYLIST_KEY"

MIN_SUB = 4  # shortest term matched inside a word
MAX_SUB = 40  # longest
MAX_WORDS = 4  # longest run of consecutive words a term may span
# Written backwards so no source line holds it (the scan also joins neighbouring words).
CANARY = "q7yranackaelpb"[::-1]

BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".pdf", ".zip", ".gz", ".tar",
    ".tgz", ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".mov", ".mp3", ".wav", ".exe", ".whl",
}  # fmt: skip
_HEX = re.compile(r"[0-9a-f]{64}")


class CantCheck(Exception):
    """Something that makes the scan meaningless: the caller exits 2."""


def words(text: str) -> list[str]:
    folded = unicodedata.normalize("NFKD", text.casefold())
    plain = "".join(c for c in folded if not unicodedata.combining(c))
    return re.findall(r"[a-z0-9]+", plain)


def _digest(key: bytes, text: str) -> str:
    return hmac.new(key, text.encode(), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------- build


def parse_term(raw: str) -> tuple[bool, list[str]] | None:
    """A local-list line -> (whole_word, words). None for blanks and comments."""
    line = raw.strip()
    if not line or line.startswith("#"):
        return None
    whole = line.startswith(r"\b") and line.endswith(r"\b")
    body = line.replace(r"\b", "")
    body = body.replace(r"[\/]+", "/").replace(r"\.", ".").replace(" ?", " ").replace("-?", "-")
    if re.search(r"[\\^$|?*+()\[\]{}]", body):
        raise CantCheck("a local-list line uses a regex piece build doesn't understand")
    terms = words(body)
    if not terms:
        raise CantCheck("a local-list line has no letters or digits")
    if len(terms) > MAX_WORDS:
        raise CantCheck(f"a local-list line has more than {MAX_WORDS} words")
    return whole, terms


def entries(key: bytes, lines: Iterable[str]) -> list[str]:
    """Hash lines for the committed file: `w <hex>` whole words, `s <hex>` inside a word."""
    out = {f"w {_digest(key, CANARY)}"}
    for raw in lines:
        term = parse_term(raw)
        if term is None:
            continue
        whole, terms = term
        joined = "".join(terms)
        if len(terms) > 1:
            out.add(f"w {_digest(key, ' '.join(terms))}")
        if whole:
            out.add(f"w {_digest(key, joined)}")
        elif MIN_SUB <= len(joined) <= MAX_SUB:
            out.add(f"s {_digest(key, joined)}")
        else:
            out.add(f"w {_digest(key, joined)}")  # too short or long to look for inside words
    return sorted(out)


def build(key: bytes, source: Path, target: Path = HASHES) -> int:
    lines = source.read_text(encoding="utf-8").splitlines()
    rows = entries(key, lines)
    header = [
        "# Private names this repo must never contain, as HMAC-SHA256 hashes (scripts/denylist.py).",
        "# w = whole word(s), s = inside a word. Regenerate with `python scripts/denylist.py build`.",
    ]
    target.write_text("\n".join(header + rows) + "\n", encoding="utf-8", newline="\n")
    return len(rows)


# ---------------------------------------------------------------- scan


def load(key: bytes, path: Path = HASHES) -> tuple[set[str], set[str]]:
    if not path.is_file():
        raise CantCheck(f"{path.name} is missing")
    whole: set[str] = set()
    inside: set[str] = set()
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        kind, _, digest = line.partition(" ")
        if kind not in ("w", "s") or not _HEX.fullmatch(digest):
            raise CantCheck(f"{path.name}:{n} is not `w <sha256>` or `s <sha256>`")
        (whole if kind == "w" else inside).add(digest)
    if _digest(key, CANARY) not in whole:
        raise CantCheck(
            f"the key doesn't match {path.name} (its canary entry isn't there): "
            "wrong DENYLIST_KEY, or the list was built with another key"
        )
    return whole, inside


class Scanner:
    def __init__(self, key: bytes, whole: set[str], inside: set[str]):
        self._base = hmac.new(key, digestmod=hashlib.sha256)
        self.whole = whole
        self.inside = inside
        self._seen: dict[str, bool] = {}

    def _h(self, text: str) -> str:
        h = self._base.copy()
        h.update(text.encode())
        return h.hexdigest()

    def line_hits(self, line: str) -> bool:
        ws = words(line)
        for i in range(len(ws)):
            for n in range(1, MAX_WORDS + 1):
                if i + n > len(ws):
                    break
                if self._h(" ".join(ws[i : i + n])) in self.whole:
                    return True
                if n > 1 and self._h("".join(ws[i : i + n])) in self.whole:
                    return True
        return any(self._word_holds_one(w) for w in set(ws))

    def _word_holds_one(self, word: str) -> bool:
        if not self.inside:
            return False
        if word not in self._seen:  # words repeat a lot across a repo
            self._seen[word] = any(
                self._h(word[start : start + size]) in self.inside
                for size in range(MIN_SUB, min(len(word), MAX_SUB) + 1)
                for start in range(len(word) - size + 1)
            )
        return self._seen[word]

    def text_hits(self, text: str) -> list[int]:
        return [n for n, line in enumerate(text.splitlines(), 1) if self.line_hits(line)]


def _git(*args: str) -> bytes:
    out = subprocess.run(["git", "-C", str(REPO), *args], capture_output=True)
    if out.returncode != 0:
        raise CantCheck(f"git {args[0]} failed: {os.fsdecode(out.stderr).strip()[:200]}")
    return out.stdout


def _is_text(path: str, data: bytes) -> bool:
    return Path(path).suffix.lower() not in BINARY_EXT and b"\0" not in data[:8192]


def _skip(path: str) -> bool:
    return path.replace("\\", "/").endswith("scripts/.denylist.sha256")


def tracked() -> Iterator[tuple[str, bytes]]:
    for raw in _git("ls-files", "-z").split(b"\0"):
        if not raw:
            continue
        rel = os.fsdecode(raw)
        yield rel, (REPO / rel).read_bytes() if (REPO / rel).is_file() else b""


def commits(rev_range: str) -> Iterator[tuple[str, str, bytes]]:
    """(label, path, blob) for each file each commit in the range adds or changes, plus messages."""
    for sha in _git("rev-list", "--reverse", rev_range).decode().split():
        short = sha[:9]
        yield f"commit {short} message", "", _git("log", "-1", "--format=%B", sha)
        raw = _git("diff-tree", "--root", "-r", "-z", "--no-renames", "--diff-filter=AMT", sha)
        parts = raw.split(b"\0")
        for meta, path in zip(parts[1::2], parts[2::2], strict=False):
            fields = meta.split()
            if len(fields) < 4:
                continue
            rel = os.fsdecode(path)
            yield f"commit {short} {rel}", rel, _git("cat-file", "blob", fields[3].decode())


def scan(scanner: Scanner, items: Iterable[tuple[str, str, bytes]]) -> int:
    found = 0
    in_actions = bool(os.environ.get("GITHUB_ACTIONS"))
    for label, path, data in items:
        if path and _skip(path):
            continue
        hits = []
        if path and scanner.line_hits(path):
            hits.append("path")
        if not path or _is_text(path, data):
            hits += [str(n) for n in scanner.text_hits(data.decode("utf-8", errors="ignore"))]
        for where in hits:
            msg = f"{label}:{where}: a denylisted private name (hash match; the name isn't shown)"
            print(f"::error::{msg}" if in_actions else f"ERROR {msg}")
            found += 1
    return found


def read_key() -> bytes:
    key = os.environ.get(KEY_ENV, "").strip()
    if not key:
        local = Path(_git("rev-parse", "--git-common-dir").decode().strip())
        local = local if local.is_absolute() else REPO / local
        path = local / "info" / "denylist.key"
        key = path.read_text(encoding="utf-8").strip() if path.is_file() else ""
    if not key:
        raise CantCheck(
            f"no key: set {KEY_ENV} (CI) or write .git/info/denylist.key. Pull requests from forks "
            "don't get the secret, so a maintainer runs this check for them."
        )
    return key.encode()


def main(argv: list[str]) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    cmd, *rest = argv or ["scan"]
    try:
        if cmd == "build":
            common = Path(_git("rev-parse", "--git-common-dir").decode().strip())
            path = (common if common.is_absolute() else REPO / common) / "info"
            key_file = path / "denylist.key"
            if not key_file.is_file() and not os.environ.get(KEY_ENV):
                key_file.write_text(secrets.token_hex(32) + "\n", encoding="utf-8")
                print(f"new key in {key_file}: put the same value in the {KEY_ENV} secret")
            n = build(read_key(), path / "denylist.txt")
            print(f"{HASHES.relative_to(REPO)}: {n} entries")
            return 0
        if cmd != "scan":
            print(__doc__)
            return 2
        key = read_key()
        scanner = Scanner(key, *load(key))
        if rest[:1] == ["--range"] and len(rest) == 2:
            items = [(f, f, d) for f, d in tracked()] + list(commits(rest[1]))
        elif rest:
            items = [(f, f, Path(f).read_bytes()) for f in rest]
        else:
            items = [(f, f, d) for f, d in tracked()]
        found = scan(scanner, items)
    except CantCheck as exc:
        msg = f"denylist: can't check, so this fails: {exc}"
        print(f"::error::{msg}" if os.environ.get("GITHUB_ACTIONS") else f"ERROR {msg}")
        return 2
    print(f"denylist: {len(items)} item(s) scanned, {found} match(es)")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
