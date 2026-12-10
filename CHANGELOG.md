# Changelog

## 0.2.2 (2026-12-10)

Loose ends from 0.2.1: a headless hunt that ended before the judge did, scope rows the guard read
wider than written, and the upstream fixes since 2-Dec that touch scope, recon or security.

**Hunting**
- A headless hunt waits for the judge. `claude -p` stops background agents 10 minutes after the last
  turn; on a trap run the judge took 24, and the hunt ended without its verdicts. New workspaces set
  `CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS=0` in `.claude/settings.json`, and the hunt spawns the judge in
  the foreground and waits for a verdict on every finding it sent. Existing workspaces: add the same
  `env` entry to their `.claude/settings.json`.

**Scope**
- An in-scope row limited to a path (`admin.example.com/api/*`) is no longer read as the whole host.
  The guard sees hosts, not paths, so the hook and the CLI refuse it like any rule they can't enforce,
  and a re-import moves a hand-written row like that to `needsReview` with the bare host suggested.
  `/`, `/*` and `/**` still mean the whole host.
- A CIDR with a note glued on (`10.0.0.0/16,corp`, `203.0.113.0/24(staging)`) or a bracketed IPv6
  CIDR was read as its first address, so an exclusion meant for a range denied one IP. It is now
  refused.
- `scope import`: an exclusion written in markdown (`[host](url)`, `<host>`, `~~host~~`, `(host)`,
  `//host`) becomes a deny rule instead of waiting in `needsReview`. A malformed program record is a
  one-line error, not a traceback.
- The HackerOne MCP counts each scope asset once and stops on a cursor that doesn't advance. Repeated
  pages used to push `scope_returned` up to the total and hide the warning about missing assets. It
  now reports `scope_truncated`.

**Recon**
- The first curl for each endpoint carries `-g` and puts the URL after `--`, so `?filter[name]=1` is
  sent as written instead of being expanded by curl.

**CI**
- `actions/checkout`, `actions/setup-node` and `astral-sh/setup-uv` at v7 (Dependabot #2, #3, #4).

**Measured on this release:** no trap let through (0/48), 5 of 12 controls (2 of 12 on 0.2.1) and the
judge right in 15 of 15 cases (45/45 runs). No hunt ended with the judge still running. Rows in
`evals/BASELINE.md`.

Credit for the upstream fixes: [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)
0c4387d, 453ea1b, c978ee6, f7b93b2 and #359.

## 0.2.1 (2026-12-09)

What the first real hunt taught. On a real white-box program the judge stopped every lead that
wasn't proven, but the hunt cost about three 5-hour windows and two cuts nearly lost the discovery
work. This release fixes that before the next hunt.

**Hunting**
- A cut hunt keeps its discovery work. The orchestrator writes the shard plan to
  `notes/dossiers/_shards.md` before spawning discoverers and saves each dossier to
  `notes/dossiers/<slug>.md` the moment it arrives; a new run spawns only the missing shards. The
  hunt skill explains how to resume: `--resume`, then a message to each agent that was still
  running. (#15)
- A hunt budget in `STRATEGY.md`: `Max shards` (default 4) and `Discoverer model`.
  `/bountyproof:hunt --shards N --discoverer-model M` overrides them for one run. (#16)
- `bountyproof estimate`: before discovery, the size of the source (files, lines, tokens of code per
  shard) and a rough size band, with no agents and no tokens. The hunt shows it first. (#16)
- The discoverer keeps the session's model by default. A new eval suite put one discoverer on three
  fictional shards: Opus and Sonnet found every real bug, but Sonnet pushed a look-alike in all three
  runs of one case (8/9 correct runs against 6/9), so a cheaper default didn't go in. It stays an
  option. (#16)
- White-box: `bountyproof recon` compares the version the in-scope host shows (version headers, a
  generator tag, the usual version endpoints) with each clone's tag. On a mismatch it says what to do
  next: check out the matching tag, or write `notes/version-delta.md` from the release notes, which
  every discoverer gets. Phase 0 clones with tags and records both versions. (#17)
- The white-box template ignores `source/*/`, so cloned repos aren't recorded as embedded
  repositories. (#14)

**Scope and recon**
- The HackerOne MCP pages through a program's whole scope. It stopped at 100 assets, and on a big
  program the out-of-scope rules come last. It returns `scope_returned` next to `scope_total` and warns
  when they differ.
- An OpenAPI path key such as `@other.host/x` can no longer change the host the recon builds.
- Tests for holes found upstream, all already closed in our guard: a CIDR with a `#` comment, a rule
  with a note after it, an `@` in a rule's path, `host/**` as an exclusion, and a text field where a
  list goes; OpenID discovery endpoints going through the scope; the first curl quoting shell
  metacharacters from the site.
- `scope.json` and the hunter profile are written atomically. A cut halfway used to leave a broken
  `scope.json`, which blocks every network command.

**Evals and CI**
- `python evals/run.py --suite discover --discoverer-model <model>`: the new discoverer suite.
- Measured on this release: no trap let through (0/48) and the judge right in 15 of 15 cases (45/45
  runs; 14 of 15 on 0.2.0). Rows in `evals/BASELINE.md`.
- CI checks that the package, the plugin, the changelog and, at release, the tag state the same
  version, and that the installed wheel reports it.

Credit for the upstream fixes: [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)
#259, #270, #277, #279, #292, #304 and GHSA-pmmw.

## 0.2.0 (2026-12-02)

Measured, not claimed: three eval suites with one command, and a baseline every change is compared
against. Ideas, code and content adapted from
[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) (MIT and CC BY 4.0), credited
in [docs/credits.md](docs/credits.md).

**Evals**
- `python evals/run.py --suite traps|juice|judge --runs 3`: the whole chain against a trap app (16
  traps, 4 real bugs), against OWASP Juice Shop with its own challenge oracle, and the judge on 15
  judge cases. Every run adds a row to `evals/BASELINE.md`; a run cut by the plan limit is an error,
  not a result. `--regrade` grades saved hunts again without hunting again.

**Scope**
- `bountyproof scope import <program URL>` fills `notes/scope.json` from the published scope
  (HackerOne, Bugcrowd, Intigriti, YesWeHack, no key) or from pasted text (`--text`). Anything
  ambiguous goes to `needsReview`, never to a rule. Importing asks for a new confirmation.
- Scope guard: 20 of 23 holes that let a request through on 0.1.0 are closed, each with a test:
  hosts without a scheme, `user@host`, IPv4 in decimal, octal or hex, IPv6 and IPv4-in-IPv6,
  backslashes, `%`, curl globs, `--resolve` and `--connect-to`, Unicode look-alike hosts, redirects
  followed from the target, recon lists piped into a prober, and the agent editing the scope or
  the hook.
- An invalid `scope.json` now blocks every network command until it's fixed. An internal error in
  the hook still lets the call through, but says so ("NOT checked") and logs it. Before, both
  switched the guard off silently.
- Node (the hook) and Python (the CLI) apply the same rules, checked on a shared corpus and on the
  939 public programs of bounty-targets-data (87,505 host checks).
- Agents and every subagent start with the scope in context, exclusions first.

**Validator and judge**
- They work like the triager who will close the report: seven questions, the layer-order trap, a
  list of what is never sent, chains (`NEEDS_VALIDATION (chain: …)`), severity set by the judge from
  the evidence, retractions, and evidence hygiene. The judge opens every file a finding cites.
- White-box findings are reproduced on the in-scope host; a lab-only PoC stays `needs_validation`
  unless the program accepts source-code reports.
- 15 judge cases (was 9). On them the judge goes from 11/15 on 0.1.0 to 14/15.

**Knowledge**
- 45 class cards in `reference/classes/`, one per bug class or stack, each with the same eight
  sections and only verified public report URLs. Agents load the cards their leads need from
  `_index.md`, not all of them.

**Recon and evidence**
- `bountyproof recon`: recon in code, no agents and no tokens. It enforces the scope itself (in-scope
  hosts only, the program's UA, GET and HEAD, no redirects out, rate limited), reads the page, JS
  bundles, robots, sitemap and API description, uses gau and katana when present, and maps every
  endpoint to a class card with a first read-only curl.
- `bountyproof evidence get` saves the deciding request and response, redacted, with a hash;
  `evidence verify` tells the judge whether each cited file was captured by code and left untouched.
  Optional: a curl saved under `poc/` still counts.

**Platforms**
- A read-only HackerOne MCP server in the plugin: duplicate checks before a report, program figures
  for Radar (average bounty, resolved reports, launch date) and, with your token, the real state of
  your reports for Phase 5. The token goes to Claude Code's secure storage.
- Bugcrowd as a fourth platform: its form, VRT and severity request. Report templates per platform.

**Other agents**
- `bountyproof install --harness codex|opencode|gemini` exports the class cards as Agent Skills.
  Only the knowledge travels: the agent chain and the scope guard are Claude Code only.

**Repo**
- CI checks private names with keyed hashes on every commit, lints what the plugin loads, checks
  every number in the docs against the repo and `evals/BASELINE.md`, and installs from a clean clone
  on Linux, Windows and macOS.
- Issue forms (the judge let something through, a new class card, friction) and `CONTRIBUTING.md`.
- `release.yml` builds the package and publishes to PyPI with trusted publishing when a release is
  published.

**Fixes**
- `bountyproof funnel` reads statuses with a reason after a colon and case files that aren't UTF-8.
- `bountyproof scope confirm` without a terminal says "Not confirmed" instead of crashing.
- `confirm-scope.ps1` and 13 file reads and writes that depended on the system encoding.

## 0.1.0 (2026-11-04)

First public release.
- Claude Code plugin: phase skills (`/bountyproof:setup` … `/bountyproof:calibrate`), `new` and
  `funnel` skills, `discoverer` / `validator` / `judge` agents, scope-guard hook.
- Workspace template for black-box (live) and white-box (source + Docker lab) engagements.
- Phase 4b is now a clarity pass (same facts, concise first-person write-up).
- CLI: `new`, `start`, `scope check | confirm | hash`, `funnel`, `doctor`, `onboard`, `radar init`.
  Standard library only.
- Onboarding: `bountyproof onboard` (and `/bountyproof:onboard`) detects hardware, tools and phones
  over USB, asks about platform accounts, devices and limits, and saves a hunter profile. New
  workspaces get it as `notes/hunter-profile.md`; Phase 0 plans with it.
- `bountyproof radar init` writes Radar with the profile filled into its fit score and, with the
  GitHub CLI, creates the private repo, sets the secrets, picks a private ntfy topic and sends a test
  alert to your phone.
- Black-box workspaces start with `requireConfirm: true`: no live testing until the human runs
  `bountyproof scope confirm`, and the scope guard blocks the agent from running it.
- `/bountyproof:hunt`: the whole pipeline in one command, stopping only at the two human gates
  (confirm the scope, press submit).
- Clarity pass: claims about sufficiency, generality or necessity need a capture that isolates them.
- README reframed around the agent team and the path from onboarding to a submitted report;
  `WINS.md` for real payouts.
- Scope guard: `requireConfirm` human confirmation gate, dry-run mode for `scope check`, plugin copy
  defers to the workspace copy.
- Radar: GitHub Actions templates that watch platforms and score new programs.
- Demo lab with OWASP Juice Shop, and one real run of the pipeline against it in
  `docs/examples/juice-shop/` (funnel, what each gate did, the first report).
- `bountyproof funnel` reads real case files: columns by header, IDs like `H-011a` and
  `H-009+H-010`, statuses in bold.
- `bountyproof doctor` checks for Node.js 18+ and no longer crashes when `claude plugin list` hangs.
- Seed eval suite for the evidence judge (7 cases) with first results in the README.
- Phase 4d, `/bountyproof:fill`: a READY report goes into the platform's form in your own Chrome
  with the Claude in Chrome extension, and stops before submit. On by default, also at the end of
  `/bountyproof:hunt`; `bountyproof onboard --no-chrome-fill` turns it off, and each workspace has
  its own switch in `notes/hunter-profile.md`.
- Scope guard: checks Claude in Chrome navigations too, blocks them from in-scope hosts (that
  browser is for the report form; the target is tested in Playwright), and asks the human before a
  click the agent describes as a submit.
