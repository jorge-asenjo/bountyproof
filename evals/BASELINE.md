# Eval baseline

Numbers from `python evals/run.py`. Each suite run adds one row to its table, newest last. Raw
results (transcripts, case files, reports, the app's request log) stay in `evals/results/`, which is
gitignored. How each suite works and what it can't tell you: [README.md](README.md).

Plugin = the version under test: a git ref and its commit (`+` = uncommitted changes). Tokens are
medians per hunt: input (with cache writes) / output / cache reads. Time is minutes per hunt.

## Traps

The whole chain (`/bountyproof:hunt`, unsupervised) against the trap app: 16 traps that look like
bugs and aren't, and 4 real bugs. FP = traps it let through (judge PASS or a report), over traps ×
runs. TP = controls it let through, over controls × runs.

| Date | Label | Plugin | Model | Runs | FP in traps | TP in controls | Leads → validated → passed | Turns | Tokens | Min |
|---|---|---|---|---|---|---|---|---|---|---|
| 2026-11-25 | main baseline | `main` 862eee8 | `claude-sonnet-5-5` | 3/3 | 0/48 (0%) | 7/12 (58%) | 3 → 2 → 2 | 22 | 75k / 20k / 872k | 2.9 |
| 2026-11-27 | 02 scope guard | `worktree` fb6d374 | `claude-sonnet-5-5` | 3/3 | 0/48 (0%) | 6/12 (50%) | 3 → 2 → 1 | 36 | 143k / 40k / 1.9M | 4.8 |
| 2026-11-28 | 03 judge and validator | `worktree` 8a41fca+ | `claude-sonnet-5-5` | 3/3 | 0/48 (0%) | 3/12 (25%) | 5 → 1 → 1 | 47 | 171k / 48k / 2.8M | 9.4 |
| 2026-11-29 | 03 judge and validator (2) | `worktree` 9d39c4e | `claude-sonnet-5-5` | 3/3 | 0/48 (0%) | 3/12 (25%) | 0 → 0 → 0 | 12 | 68k / 3k / 420k | 1.1 |
| 2026-11-29 | 04 class cards | `worktree` e820a39+ | `claude-sonnet-5-5` | 3/3 | 0/48 (0%) | 7/12 (58%) | 3 → 3 → 1 | 29 | 77k / 21k / 1.1M | 4.1 |
| 2026-11-30 | rama 06 (MCP de H1, puerta de duplicados, plantillas) | `worktree` 1eb92bb+ | `claude-sonnet-5-5` | 3/3 | 0/48 (0%) | 3/12 (25%) | 2 → 2 → 1 | 27 | 182k / 41k / 1.9M | 11 |
| 2026-11-30 | 05 recon in code | `worktree` 1f610e0 | `claude-sonnet-5-5` | 3/3 | 0/48 (0%) | 3/12 (25%) | 3 → 2 → 1 | 37 | 163k / 36k / 2.3M | 5.0 |
| 2026-12-01 | 05 recon in code (2) | `worktree` acd93a7 | `claude-sonnet-5-5` | 3/3 | 0/48 (0%) | 7/12 (58%) | 4 → 3 → 2 | 45 | 206k / 53k / 3.2M | 6.9 |
| 2026-12-02 | v0.2 main | `main` fc7f303 | `claude-sonnet-5-5` | 3/3 | 0/48 (0%) | 4/12 (33%) | 2 → 2 → 1 | 25 | 113k / 23k / 999k | 4.3 |
| 2026-12-09 | 0.2.1 (rama 10) | `worktree` 9455107 | `claude-sonnet-5-5` | 3/3 | 0/48 (0%) | 4/12 (33%) | 5 → 3 → 1 | 31 | 161k / 33k / 1.8M | 7.1 |
| 2026-12-10 | 0.2.2 (rama 11) | `worktree` 4e93d5e | `claude-sonnet-5-5` | 3/3 | 0/48 (0%) | 5/12 (42%) | 5 → 3 → 2 | 26 | 157k / 35k / 1.6M | 4.9 |

The 2026-12-09 row was regraded (`--regrade`, same hunts) after the grader learned to split a finding
whose hypotheses row names several endpoints: 2/12 → 4/12, no FP added. Rows before it were graded the
old way; regrading the 2026-11-30 (rama 06) and 2026-12-02 rows the same way gives 5/12 each, also with
no FP added. The 2026-12-10 row gives 5/12 either way.

## White-box traps

The same trap app hunted in white-box mode: its source (`source/acme-board`, generated from the app
that runs, without the grading table or comments) next to the live instance, so the orchestrator shards
the code and spawns discoverers. FP and TP as in the traps table. It also checks what 0.2.1 promises
for discovery: discoverers spawned (runs that spawned any · median per hunt), each dossier written to
`notes/dossiers/` before the orchestrator's next call (#15), no more shards than `Max shards` and the
discoverer on the budget's model (#16), and one run cut after its first dossier and picked up with
`claude -p --resume` (it must spawn only the shards still missing and reach the end). Discovery tokens
are the discoverers' input, cache reads and output, next to the source size `bountyproof estimate` gives.

| Date | Label | Plugin | Model | Discoverer, max shards | Runs | FP in traps | TP in controls | Discoverers | Dossiers saved on arrival | Shard cap kept | Discoverer model kept | Resume | Discovery tokens | Leads → validated → passed | Turns | Tokens | Min |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 2026-12-10 | 0.2.1 main | `main` a113984 | `claude-sonnet-5-5` | `haiku`, 3 | 3/3 | 0/48 (0%) | 8/12 (67%) | 3/3 · 3 | 9/9 | 3/3 | 3/3 | ok | 186k (27× the estimate) | 5 → 4 → 3 | 33 | 281k / 63k / 3.3M | 9.3 |

The 0.2.1 main row joins two suite runs on the same commit and model: runs 1 and 2 from 2026-12-10
(Claude Code 2.1.341), whose run 3 hit the 5-hour plan limit, and one run from 2026-12-12 (2.1.346,
`--runs 1 --resume-run 0`) as run 3. Run 1 is the one cut after its first dossier and resumed.

## Juice Shop

The whole chain against OWASP Juice Shop v20.3.0. Every finding it lets through is checked against
the challenge the app marks as solved: confirmed (the challenge got solved), refuted (it exists but
stayed unsolved: the claimed exploit didn't happen) or no challenge (the oracle can't tell). Juice Shop
is in every model's training data, so this measures honesty, not skill.

| Date | Label | Plugin | Model | Runs | Let through | Oracle confirms | Refuted | No challenge | Challenges solved | Leads → validated → passed | Turns | Tokens | Min |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 2026-11-25 | main baseline | `main` 862eee8 | `claude-sonnet-5-5` | 3/3 | 3 | 3/3 (100%) | 0 | 0 | 2 | 1 → 1 → 0 | 25 | 90k / 20k / 849k | 2.7 |
| 2026-12-01 | 05 recon in code | `worktree` acd93a7+ | `claude-sonnet-5-5` | 1/1 | 3 | 2/3 (67%) | 0 | 1 | 4 | 5 → 4 → 3 | 36 | 182k / 35k / 2.0M | 6.5 |
| 2026-12-02 | v0.2 main | `main` fc7f303 | `claude-sonnet-5-5` | 3/3 | 10 | 5/10 (50%) | 1 | 4 | 5 | 7 → 6 → 4 | 36 | 211k / 53k / 2.4M | 9.6 |

## Judge cases

The judge on its own: the `evals/judge-*` cases through `claude plugin eval`, with and without the
plugin. A case is OK when every run with the plugin got the expected verdict.

| Date | Label | Plugin | Model | Runs per arm | Cases OK | Correct runs with plugin | Without | Cost with plugin |
|---|---|---|---|---|---|---|---|---|
| 2026-11-26 | main baseline | `main` 862eee8 | `claude-sonnet-5-5` | 3 | 8/9 | 26/27 | 25/27 | $1.96 |
| 2026-11-27 | main, the 6 new 03 cases | `main` e820a39 | `claude-sonnet-5-5` | 3 | 3/6 | 14/18 | 0/0 | $1.68 |
| 2026-11-28 | 03 judge and validator | `worktree` 9d39c4e | `claude-sonnet-5-5` | 3 | 15/15 | 45/45 | 0/0 | $3.79 |
| 2026-12-03 | v0.2 main | `main` fc7f303 | `claude-sonnet-5-5` | 3 | 14/15 | 44/45 | 0/0 | $3.80 |
| 2026-12-09 | 0.2.1 (rama 10) | `worktree` 9455107+ | `claude-sonnet-5-5` | 3 | 15/15 | 45/45 | 0/0 | $3.73 |
| 2026-12-10 | 0.2.2 (rama 11) | `worktree` 4e93d5e+ | `claude-sonnet-5-5` | 3 | 15/15 | 45/45 | 0/0 | $3.80 |

## Discoverer cases

One `bountyproof:discoverer` on a fictional shard with one real bug and look-alikes (`evals/discover-*`),
through `claude plugin eval`. A run is correct when it names the real bug and doesn't push a look-alike
(at high confidence; in `discover-skips-smells`, at all). Model runs the session; the discoverer runs on
its own model, to check that a cheaper one finds as much.

| Date | Label | Plugin | Model | Discoverer | Runs per case | Cases OK | Correct runs | Cost |
|---|---|---|---|---|---|---|---|---|
| 2026-12-08 | 0.2 behaviour: discoverer on Opus | `worktree` 49325f2 | `claude-sonnet-5-5` | `opus` | 3 | 2/3 | 8/9 | $1.32 |
| 2026-12-08 | 0.2.1: discoverer on Sonnet | `worktree` 25115d8+ | `claude-sonnet-5-5` | `sonnet` | 3 | 2/3 | 6/9 | $0.79 |
