# Contributing

Thanks for helping. bountyproof is a harness, so most contributions are prompts, reference docs,
class cards, guard rules or CLI code.

The most useful report is a false positive: something the judge let through that a triager would
close. There's an issue form for it, and one for a new class card and one for friction.

## Ground rules
- Every change keeps the core contract: discovery never confirms itself, the judge gates every
  report, the scope guard stays deterministic, and the agent never submits.
- No real program names, report IDs, targets or credentials in examples. Use `example.com`,
  `target.example`, `attacker.example` and placeholders.
- Methodology over payloads. Reference docs describe evidence standards and process; this repo
  doesn't collect exploit payloads.
- The CLI uses only Python's standard library. Optional tools (gau, katana, httpx) are detected by
  `bountyproof doctor`, never required.

## Development

```bash
git clone https://github.com/jorge-asenjo/bountyproof && cd bountyproof
uv sync --group dev                     # or: python -m pip install -e . pytest ruff
uv run pytest                           # CLI tests
node --test tests/*.test.mjs            # scope-guard battery
uv run ruff check . && uv run ruff format --check .
python scripts/lint_skills.py           # skills, agents, hooks, class cards, Windows-safe I/O
uv run python scripts/check_doc_counts.py  # the numbers the docs state match the repo
claude plugin validate .                # plugin manifest, skills, agents
```

Try the plugin from your checkout without installing it: `claude --plugin-dir .`

CI runs all of this on Linux, Windows and macOS, installs the package and the plugin from scratch,
and scans every file and commit for private names (see below).

## Adding a class card
1. Open a "New class card" issue first, so two people don't write the same one.
2. Write `reference/classes/<name>.md` (lowercase, hyphens). Start with `# Title`, then exactly these
   sections, in this order: When to suspect, Tests, The check that separates a real bug from a
   200 OK, What triagers reject, Chains that make it pay, Typical severity, Public reports, Credits.
   1,000 to 2,000 words. Copy the shape of an existing card such as `idor.md`.
3. Public reports are https links to disclosed reports, in your own words. If there are none, say
   "None in the reference library's verified set for this class." Never paste report text.
4. Add its signals to `reference/classes/_index.md`, with a link `[<name>](<name>.md)`. That's how
   agents and `bountyproof recon` find it.
5. Add the name to `CLASSES` in `tests/test_class_cards.py`, and to `docs/credits.md` if it adapts
   someone else's work.
6. Run `python scripts/lint_skills.py` and `uv run pytest tests/test_class_cards.py tests/test_harness.py`:
   the card is also exported as an Agent Skill by `bountyproof install --harness`.

## Changing the scope guard
- Add a case to `tests/scope-guard.test.mjs` (or `tests/scope-holes.test.mjs` for a bypass) for every
  behavior you change or fix. Rules both sides apply go in `tests/scope-cases.json`, which Node and
  Python both run.
- A broken or unconfirmed `scope.json` blocks every network command. An internal error lets the call
  through but says so ("NOT checked") and logs it. Keep both.
- If you touch the scope hash, keep `src/bountyproof/scope.py` in sync; the parity test will tell you.

## Windows
- PowerShell scripts are ASCII only: Windows PowerShell 5.1 reads a file without a BOM in the local
  code page, and a typographic quote or dash can break the parse.
- Python opens, reads, writes and runs text with `encoding="utf-8"` (Windows defaults to cp1252).
  `scripts/lint_skills.py` checks both.

## Private names (maintainers)
The maintainer's list of private names lives outside the repo, in `.git/info/denylist.txt`, and
local pre-commit and pre-push hooks read it. CI checks the same list as keyed hashes
(`scripts/.denylist.sha256`, built by `python scripts/denylist.py build`), so the names are never
published. The key is the `DENYLIST_KEY` secret, which pull requests from forks don't get: a
maintainer runs that check for them.

## Layout
| Path | What it is |
|---|---|
| `.claude-plugin/` | plugin and marketplace manifests |
| `skills/`, `agents/`, `hooks/` | the Claude Code plugin |
| `mcp/` | MCP servers the plugin starts (HackerOne, read-only) |
| `prompts/` | phase instructions (copied into each workspace) |
| `reference/` | methodology docs and class cards (copied into each workspace) |
| `template/` | the workspace scaffold |
| `src/bountyproof/` | the CLI |
| `evals/` | trap app, Juice Shop and judge suites, and `BASELINE.md` |
| `scripts/` | repo checks and maintenance scripts |
| `radar/` | program watcher (GitHub Actions templates) |
| `lab/` | local demo target |
