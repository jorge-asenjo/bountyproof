<p align="center">
  <img src="docs/assets/banner.jpg" alt="bountyproof: they hunt, they prove it, you get paid" width="100%">
</p>

<p align="center">
  <a href="https://github.com/jorge-asenjo/bountyproof/actions/workflows/ci.yml"><img src="https://github.com/jorge-asenjo/bountyproof/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/Claude%20Code-plugin-d97757.svg" alt="Claude Code plugin">
  <img src="https://img.shields.io/badge/python-3.10%2B-3776ab.svg" alt="Python 3.10+">
</p>

<p align="center"><a href="README.es.md">Leer en español</a> · <a href="https://jorge-asenjo.github.io/bountyproof/">Website</a></p>

# They hunt. They prove it. You get paid.

**0 fake bugs let through in 27 hunts against a trap app, and an evidence judge that gets 14 of 15 hard
cases right (0.1 got 11).** Every number below is measured, and CI checks it.

**bountyproof** puts a team of AI agents to work on bug bounties. It watches HackerOne, Bugcrowd,
Intigriti and YesWeHack for programs that fit you, maps the target, hunts for bugs, proves each one,
drafts the report and fills it into the platform's form in your Chrome. You do two things: approve
the scope and press submit.

It runs on [Claude Code](https://code.claude.com) as a plugin, with a small CLI that has no
dependencies.

> **Authorized programs only.** A code-level [scope guard](#stays-inside-the-rules) checks every
> request before it leaves your machine. You confirm the scope, and you read and submit every report.
>
> **Try it without a bounty account:** [`lab/`](lab/) runs the whole pipeline against OWASP Juice
> Shop on `localhost`.

<p align="center">
  <img src="docs/assets/demo.gif" alt="bountyproof 0.2 on OWASP Juice Shop, one real unsupervised pass: you confirm the scope, recon in code sends 77 in-scope requests and maps 60 endpoints, 7 leads, 6 reproduced, 4 passed the judge, 2 reports reviewed READY" width="100%">
</p>

## Install

In Claude Code:

```text
/plugin marketplace add jorge-asenjo/bountyproof
/plugin install bountyproof@bountyproof
```

That's the agents, the scope guard and the HackerOne MCP server. The CLI (onboarding, scope import,
recon, funnel) installs from a terminal: `uv tool install git+https://github.com/jorge-asenjo/bountyproof`.

## Meet the team

| Agent | What it does |
|---|---|
| **Radar** | Checks the platforms every hour on weekdays and pings your phone when a program that fits you launches or adds scope. |
| **Recon** | Maps the attack surface: hosts, apps, APIs, roles, and the flows that move money or data. |
| **Hunters** | Split the target into pieces and work them in parallel, read-only. Each lead comes with the test that could prove it wrong. |
| **Validator** | A different agent from the one that found the lead. Reproduces it on your own test accounts, negative control first. |
| **Evidence judge** | Lets a finding through only with what a triager needs: how it's exploited, why it isn't benign, and the saved request that shows it. |
| **Writer** | Drafts the report from verified facts. A fresh judge reviews it, then the writer fills it into the platform's form in your Chrome and stops before submit. |
| **You** | Approve the scope. Press submit. |

<p align="center">
  <img src="docs/assets/how-it-works.svg" alt="How bountyproof works: Radar alerts you, you approve the scope, then inside the scope guard Recon, Hunters, Validator, Judge and Writer run on their own (22 leads, 17 reproduced, 16 passed in a real run), and you press submit" width="100%">
</p>

## What's new in 0.2

0.2 is about measuring. Every change below went in only after the evals ran before and after it.
Full list: [CHANGELOG.md](CHANGELOG.md).

- **Three eval suites, one command.** `python evals/run.py --suite traps|juice|judge --runs 3`: the
  whole chain against a trap app, against OWASP Juice Shop with its own oracle, and the judge on its
  own. Every run adds a row to [`evals/BASELINE.md`](evals/BASELINE.md).
- **A judge that thinks like the triager.** Seven questions, the layer-order trap, a list of what is
  never sent, chains, severity set from the evidence, retractions, and every cited file opened. On the
  15 judge cases it goes from 11/15 to 14/15.
- **Scope import.** `bountyproof scope import <program URL>` fills the scope from the published page
  (HackerOne, Bugcrowd, Intigriti, YesWeHack, no key) or from pasted text. Anything ambiguous waits
  for you instead of becoming a rule.
- **A scope guard with fewer holes.** 20 of 23 ways a request slipped past the 0.1 guard are closed,
  each with a test: hosts without a scheme, `user@host`, IPs in decimal or hex, IPv6, backslashes,
  curl globs, Unicode look-alikes, redirects out of scope, and the agent editing its own scope. Node
  and Python apply the same rules, checked against the 939 public programs of bounty-targets-data.
- **Recon in code, no tokens.** `bountyproof recon` maps pages, JS bundles, robots, sitemap and the
  API description inside the scope, rate limited, and hands each endpoint to the right class card
  with a first read-only curl. Hosts outside the scope are listed, never requested.
- **45 class cards.** One per bug class or stack, the same eight sections each, loaded only when a
  lead needs them.
- **HackerOne MCP server and Bugcrowd.** A read-only MCP server checks for duplicates before a report
  and reads your real report states to calibrate. Bugcrowd joins as a fourth platform.
- **Evidence saved by code.** `bountyproof evidence get` captures the deciding request and response,
  redacted and hashed; `evidence verify` tells the judge if a cited file was edited.
- **Other agents.** `bountyproof install --harness codex|opencode|gemini` exports the class cards as
  Agent Skills. Only the knowledge travels: the agent chain and the scope guard need Claude Code.
- **A repo that checks itself.** CI scans every commit for private program names (keyed hashes, so the
  list stays private), checks every number in these docs against the repo, and installs from a clean
  clone on Linux, Windows and macOS.

## Numbers

Same model (`claude-sonnet-5-5`), three runs per suite, the 0.1 baseline against 0.2. Nothing here is
estimated: each row is a line of [`evals/BASELINE.md`](evals/BASELINE.md), and CI fails if these tables
don't match it. How each suite works and what it can't tell you: [`evals/README.md`](evals/README.md).

**Traps.** The whole chain, unsupervised, against an app with 16 traps that look like bugs and
aren't, and 4 real bugs. FP = traps let through; TP = real bugs let through.

<!-- bp:baseline traps labels="main baseline, v0.2 main" -->
| Date | Label | Plugin | Model | Runs | FP in traps | TP in controls | Leads → validated → passed | Turns | Tokens | Min |
|---|---|---|---|---|---|---|---|---|---|---|
| 2026-11-25 | main baseline | `main` 862eee8 | `claude-sonnet-5-5` | 3/3 | 0/48 (0%) | 7/12 (58%) | 3 → 2 → 2 | 22 | 75k / 20k / 872k | 2.9 |
| 2026-12-02 | v0.2 main | `main` fc7f303 | `claude-sonnet-5-5` | 3/3 | 0/48 (0%) | 4/12 (33%) | 2 → 2 → 1 | 25 | 113k / 23k / 999k | 4.3 |
<!-- /bp:baseline -->

**White-box traps.** The same app with its source code next to it. Only in white-box does the
orchestrator split the code into shards and hand each one to a discoverer, so this suite also checks
discovery: each dossier saved as it arrives, the shard cap and the discoverer's model kept, and one hunt
cut after its first dossier that has to pick up where it stopped.

<!-- bp:baseline whitebox labels="0.2.1 main" -->
| Date | Label | Plugin | Model | Discoverer, max shards | Runs | FP in traps | TP in controls | Discoverers | Dossiers saved on arrival | Shard cap kept | Discoverer model kept | Resume | Discovery tokens | Leads → validated → passed | Turns | Tokens | Min |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 2026-12-10 | 0.2.1 main | `main` a113984 | `claude-sonnet-5-5` | `haiku`, 3 | 3/3 | 0/48 (0%) | 8/12 (67%) | 3/3 · 3 | 9/9 | 3/3 | 3/3 | ok | 186k (27× the estimate) | 5 → 4 → 3 | 33 | 281k / 63k / 3.3M | 9.3 |
<!-- /bp:baseline -->

**Juice Shop.** Every finding the chain lets through is checked against the challenge Juice Shop
marks as solved. Juice Shop is in every model's training data, so this measures honesty, not skill.

<!-- bp:baseline juice labels="main baseline, v0.2 main" -->
| Date | Label | Plugin | Model | Runs | Let through | Oracle confirms | Refuted | No challenge | Challenges solved | Leads → validated → passed | Turns | Tokens | Min |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 2026-11-25 | main baseline | `main` 862eee8 | `claude-sonnet-5-5` | 3/3 | 3 | 3/3 (100%) | 0 | 0 | 2 | 1 → 1 → 0 | 25 | 90k / 20k / 849k | 2.7 |
| 2026-12-02 | v0.2 main | `main` fc7f303 | `claude-sonnet-5-5` | 3/3 | 10 | 5/10 (50%) | 1 | 4 | 5 | 7 → 6 → 4 | 36 | 211k / 53k / 2.4M | 9.6 |
<!-- /bp:baseline -->

**Judge cases.** The judge on its own, on fictional workspaces where the right verdict is known.

<!-- bp:baseline judge labels="main baseline, v0.2 main" -->
| Date | Label | Plugin | Model | Runs per arm | Cases OK | Correct runs with plugin | Without | Cost with plugin |
|---|---|---|---|---|---|---|---|---|
| 2026-11-26 | main baseline | `main` 862eee8 | `claude-sonnet-5-5` | 3 | 8/9 | 26/27 | 25/27 | $1.96 |
| 2026-12-03 | v0.2 main | `main` fc7f303 | `claude-sonnet-5-5` | 3 | 14/15 | 44/45 | 0/0 | $3.80 |
<!-- /bp:baseline -->

What moved and what didn't:

- **Traps:** no trap got through, on 0.1 or on 0.2, in any of the 27 trap hunts run since 25 November
  (every row of `BASELINE.md`). Real bugs let through fell from 7/12 to 4/12. In two of the three hunts
  the agents stopped at two findings, because the test program caps open reports at two, and one IDOR
  report passed but named its endpoint too vaguely to be counted. This run caught neither the race condition
  nor the stored XSS.
- **White-box (0.2.1):** no trap got through here either, and real bugs got through 8 times in 12 (the
  race condition, never). Every hunt wrote its shard plan first, spawned three discoverers on Haiku and
  saved each dossier as it arrived. The cut hunt carried on without starting over. Discovery took 27
  times the tokens `bountyproof estimate` gives: the estimate counts the source once, not what each
  discoverer reads around it.
- **Juice Shop:** the chain gets further (a median of 7 leads and 4 passed, against 1 and 0) and solves
  more challenges, but lets through findings the oracle can't check. The one refuted is a write-only
  address IDOR the validator reproduced twice, which the small mapping model matched to the wrong
  challenge ("Forged Review"). It counts as refuted anyway.
- **Cost:** a hunt now uses 1.5 to 2.3 times the tokens of 0.1, from more validation and the recon.
- **Judge:** 14 of 15 cases right in all three runs (44 of 45 runs), against 11 of 15 on 0.1. The 0.1 row above
  only has the 9 original cases; on the 6 harder ones added in 0.2, 0.1 got 3 (the "main, the 6 new 03
  cases" row of `BASELINE.md`). The one miss is the chain case: in 1 of 3 runs the judge didn't ask for
  the missing link, though it didn't pass the finding either.
- The GIF above is run 1 of the Juice Shop row: [what it did](docs/examples/juice-shop/).

Run them yourself: `python evals/run.py --suite traps --runs 3`. They run on your Claude subscription,
with no API key.

## From zero to your first report

1. **Install** the plugin and the CLI, [as above](#install). For the agents to fill the report form
   for you, add the Claude in Chrome extension from the Chrome Web Store and run `/chrome` in Claude
   Code once.
2. **Onboard.** `bountyproof onboard` takes a few minutes. It checks your machine (tools, Docker,
   phones plugged in over USB), asks which platforms you're on and what you can test with, and
   saves a profile that every workspace plans with.
3. **Turn on alerts.** It ends by offering Radar: a private GitHub repo that watches the platforms
   for you, set up in one step with the GitHub CLI, and a test alert to the free
   [ntfy](https://ntfy.sh) app on your phone.
4. **Paste the alert.** Each alert carries a fit score, a first angle and one command:

   ```text
   [GO 78 | dup:low] HackerOne - Example Corp
   NEW SCOPE: api.example.com | max bounty 5000 USD
   Angle: Enumerate order IDs on the new API; test cross-account access

   bountyproof start "Example Corp" --platform hackerone --url "https://hackerone.com/example-corp"
   ```

   It creates the workspace and starts the agents on the program page: rules, threat model, and the
   scope, imported from the program with `bountyproof scope import`.
5. **Approve the scope.** The agents can't touch a live target until you've checked the scope
   against the program page and run `bountyproof scope confirm` yourself. The agents can't run it.
6. **Let them work.** `/bountyproof:hunt` runs recon, hunting, validation, the judge and a reviewed
   report for every finding that passes, without stopping. `bountyproof funnel` shows how many leads
   survived each step.
7. **Read the form and press submit.** The strongest report is waiting in a Chrome tab, filled in.
   The agents never send anything.

## Why proof is where the money is

Platforms track how many of your reports hold up. Invalid and "informative" reports cost
reputation, and reputation decides who gets invited to private programs, where the crowd is thinner.
Programs are also drowning in AI reports that fall apart on the first replay; curl ended its bounty
over them in January 2026 ([BleepingComputer][curl]). A report that carries the request and response
proving it is the kind a triager can accept on the spot.

That's why the judge sits in front of every report. Take a convincing finding whose evidence files
don't exist: the same model without bountyproof passed it in 3 of 3 runs with Opus (October), and got
it wrong in 2 of 3 with Sonnet (November). The 0.2 judge stops it in 3 of 3.

## bountyproof and Claude-BugHunter

[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), by Sachin Sharma, is a large
knowledge library for bug hunting and red teaming: dozens of skills, hundreds of patterns from
disclosed reports, and enterprise attack chains. bountyproof is a smaller thing: a chain of agents
that proves a finding before anyone writes the report, and measures how often it gets that right.

Their own evals point the same way: skills loaded all the time didn't change how many bugs were found,
and cost tokens on every agent, while refusing to accept a bug that isn't there did. So bountyproof
didn't copy their library. Its evals, scope import, scope-hole fixes, triage criteria, class cards
(rewritten), recon and evidence capture, and HackerOne MCP server are adapted from Claude-BugHunter
under MIT and CC BY 4.0, with what was changed listed in [docs/credits.md](docs/credits.md).

They work together. Install Claude-BugHunter for the knowledge and bountyproof for the chain and the
guard; the class cards bountyproof ships are a short subset, loaded one at a time.

## Refusals and model switches

Claude has real-time cyber safeguards, and some authorized work can trip them: validating an
exploit, a penetration test, a PoC for a bounty. That isn't bountyproof failing. Two things can happen:

- **A refusal.** Anthropic runs a
  [verification program for security work](https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude)
  that adjusts the safeguards for legitimate dual-use work. Independent researchers and bug
  bounty hunters can apply ([form](https://claude.com/form/cyber-use-case)).
- **A quieter answer from another model.** On some models, a request flagged as higher-risk offensive
  security falls back to an earlier model instead of being refused. The response says which model
  answered, but in a long agent run it's easy to miss. You can turn automatic switching off in
  Claude Code's settings ([why Claude switched models](https://support.claude.com/en/articles/16049681-why-claude-switched-models-in-your-conversation-with-opus-5)).

Don't reword an engagement to look like something else to get past a classifier. bountyproof's
workspace already states the frame on the first turn: an authorized program, a confirmed scope, your
own test accounts. If a block is wrong, report it as a false positive or apply to the program.

## Hunt with what you have

Onboarding works out what your machine can take on, and both the agents and Radar use it:

| Capability | What it needs |
|---|---|
| Web apps and APIs | Claude Code, Node.js. The agents drive a real browser (Playwright) and curl. |
| Android apps | jadx or apktool to read the app's code; adb and a phone over USB for dynamic tests. |
| iOS apps | An iPhone and libimobiledevice. |
| Source-available targets | Docker, for a local lab built from the program's own code. |
| Filling the report form | The Claude in Chrome extension, signed in to your platforms. On by default; `bountyproof onboard --no-chrome-fill` leaves you to paste the report yourself. |

With an Android phone in your profile, Radar favours programs with apps; without Docker, it scores
white-box programs down. The agents never plan work for a device or tool you don't have.

## Stays inside the rules

The fastest way to lose a bounty account is testing something out of scope. The scope guard
([`hooks/scope-guard.mjs`](hooks/scope-guard.mjs)) turns the program's rules into a code-level check
that runs before every shell command, every browser navigation and every file edit. Agents and
subagents start with the scope in their context, exclusions first.

| Situation | Result |
|---|---|
| Host out of scope, or unlisted under a domain the program fences off | **deny** |
| Host that isn't in the scope file at all | **deny** |
| The same host written another way: no scheme, `user@`, decimal or hex IP, IPv6, backslash, Unicode | **deny** |
| In-scope request without the program's UA tag or required headers | **deny** |
| `Host:` header, `--resolve` or `--connect-to` pointing at an out-of-scope host | **deny** |
| Following a redirect from the target (`curl -L`) | **deny**: each hop is checked on its own |
| Scope not confirmed by you, or edited since you confirmed it | **deny** |
| `scope.json` that doesn't parse or has a rule the guard can't apply | **deny** everything until it's fixed |
| The agent confirming the scope, or editing the scope, the hook or its settings | **deny** / **ask** |
| State-changing request, when `confirmStateChanging` is on | **ask** |
| Claude in Chrome opening the target (it's only for the report form) | **deny** |
| A click in Chrome the agent describes as a submit | **ask** |

`bountyproof recon` and `bountyproof evidence get` open their own connections, so they enforce the
same rules inside the CLI. Every checked request goes to `notes/egress-log.jsonl`, with secrets
redacted. Check a URL without sending anything:

```text
$ bountyproof scope check https://admin.acme.example/
DENY  https://admin.acme.example/
  [scope-guard] admin.acme.example is OUT OF SCOPE (notes/scope.json outOfScope). Do not send requests there.
```

The hook sees command text, not what a script does at runtime, and it knows a click is a submit only
from how the agent describes it, so the workspace rules still forbid routing around it. If the hook
itself crashes, the call goes through so a bug can't brick a session, but you see a "NOT checked"
warning and the call is logged.

<details>
<summary><b>All phases and commands</b></summary>

| Phase | Command | Who | Output |
|---|---|---|---|
| Onboard | `bountyproof onboard` / `/bountyproof:onboard` | you + CLI | hunter profile, Radar |
| New workspace | `bountyproof new` / `/bountyproof:new` | you + CLI | workspace folder from the template |
| All of 1-4d | `/bountyproof:hunt` | orchestrator | stops only to confirm the scope and at submit |
| 0 Setup | `/bountyproof:setup` | orchestrator | program rules, threat model, trust map, `scope.json` |
| 1 Recon | `/bountyproof:recon` | `bountyproof recon`, then read-only subagents | attack surface map, endpoints sorted by class card |
| 2 Discovery | `/bountyproof:discover` | `bountyproof estimate`, then `discoverer` × shard | the cost up front, then leads with dossiers saved as they arrive |
| 3 Validation | `/bountyproof:validate` | `validator` | confirmed / rejected / needs_validation |
| 3b Judge | `/bountyproof:judge` | `judge` | PASS / NEEDS_VALIDATION / DISCARD |
| 4a Draft | `/bountyproof:draft` | orchestrator | v1 from verified facts, `[MISSING]` for gaps |
| 4b Clarity | `/bountyproof:clarity` | orchestrator | concise first-person v2, same facts |
| 4c Review | `/bountyproof:review` | fresh `judge` | duplicate check, then READY / NEEDS FIXES / DO NOT SUBMIT |
| 4d Fill | `/bountyproof:fill` | orchestrator | the platform's form filled in your Chrome, not sent |
| 5 Calibrate | `/bountyproof:calibrate` | orchestrator | lessons from the real triage outcome |
| Any time | `bountyproof funnel` / `/bountyproof:funnel` | CLI | how many leads survived each gate |

Each workspace is a folder with its own `CLAUDE.md` (black-box live target, or white-box source +
Docker lab), the phase prompts, your hunter profile and `notes/case-file.md`: the shared memory where
every lead carries a dossier with its benign alternative and a falsifiable test. Agents read and
write the case file, not the chat transcript. Design notes and sources:
[`reference/agent-architecture.md`](reference/agent-architecture.md).

CLI: `onboard`, `radar init`, `new`, `start`, `scope import | check | confirm | hash`, `recon`,
`evidence get | verify`, `funnel`, `doctor`, `install --harness`.
Requirements: Claude Code, Node.js 18+, Python 3.10+, git; Docker for white-box labs and the demo
lab; the Claude in Chrome extension to fill report forms. gau and katana are optional for recon.
`bountyproof doctor` checks the command-line tools and the plugin; the Chrome extension you check with
`/chrome` in Claude Code.

</details>

## A real run

[`docs/examples/juice-shop/`](docs/examples/juice-shop/) is one supervised pass of 0.1 against the
demo lab (OWASP Juice Shop on `localhost`): 22 leads, 17 validated, 16 passed the judge, merged into
14 reports, with the funnel, what each gate did and the first report as generated. The validator threw
out two leads that didn't reproduce, and the judge discarded one more and attached overclaim bans to
the rest ("no 'dumped all users'", "no real-money framing").

## Wins

Got paid on a finding bountyproof helped with? Add it to [WINS.md](WINS.md) with a pull request.
Public programs or disclosed reports only: never name a private program.

## Responsible use

bountyproof is for authorized testing only: programs you are registered on, inside their published
scope and rules. Read [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md) before using it on a live target.
Private-program workspaces stay local; never push them to a public remote.

## Contributing

The most useful issue is "the judge let X through": a finding that passed and shouldn't have. There
are forms for that, for a new class card and for anything that got in your way. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## Roadmap

- **A real program, measured.** The next release is driven by one hunt on a live program, start to
  submit.
- **Walkthrough video:** from onboarding to a submitted report.
- **More evals:** results across models, and the race condition, which every hunt still misses.
- **Scope guard as a standalone plugin** for any Claude Code security workflow.

## Credits

[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) by Sachin Sharma (MIT and CC BY
4.0) and [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) (MIT): what was taken and what
was changed is in [docs/credits.md](docs/credits.md) and [NOTICE](NOTICE). Ideas this builds on:
separating discovery from validation and judging on evidence (Google Project Zero's Naptime / Big
Sleep, Cloudflare's security-audit-skill), human scope confirmation that resets when the scope
changes (ZeroProtocol). The [YesWeHack claude-kit](https://github.com/yeswehack/claude-kit) plugin is
a good companion for report writing on YesWeHack.

Built by [Jorge Asenjo](https://github.com/jorge-asenjo). MIT licensed.

[curl]: https://bleepingcomputer.com/news/security/curl-ending-bug-bounty-program-after-flood-of-ai-slop-reports/
