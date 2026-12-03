# Changelog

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
