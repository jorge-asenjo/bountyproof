# Phase 2: Discovery (hypotheses)

Systematic review. Output: **hypotheses with evidence dossiers** in `notes/case-file.md`.

> **Mode check.** White-box → systematic review of the cloned source (below). Black-box → no source:
> reason over the surface and the traffic captured in Phase 1. Either way the discipline is the
> same: divergent hypotheses, read-only, NO self-confirmation (Phase 3 validates). The dossier
> requirement and the evidence gate are identical.
>
> Read `reference/agent-architecture.md` and `reference/reasoning-patterns.md` first. The biggest
> gains come from sharding well and demanding evidence, not from clever prompts.

## Principles (non-negotiable)

1. **Discovery only.** A worker that finds something does NOT get to confirm it. Output is always a
   `candidate`, never `confirmed`.
2. **Shard by ARTIFACT and TRUST BOUNDARY, not by CWE.** CWE sharding overlaps and leaves gaps.
3. **A smell is not a finding.** A scary function name, sink or suspicious check is nothing without
   reachability + attacker control of the input AND of the resource/object.
4. **Every hypothesis carries a dossier** (`notes/case-file.md` section 3), including the mandatory
   *best benign alternative explanation* and a *minimal falsifiable test*.
5. **Selective retrieval, not context dumping.** Navigate with search and targeted reads.

## Step 0: the budget

Discovery is where a white-box hunt spends most of its tokens. Read `## Hunt budget` in `STRATEGY.md`
(`Discoverer model`, `Max shards`; the hunt's `--discoverer-model` and `--shards` arguments override
them), then run `bountyproof estimate` (or `python "${CLAUDE_PLUGIN_ROOT}/scripts/bountyproof.py"
estimate`) with the same values. Show its output, and copy it to the top of `notes/dossiers/_shards.md`.
It measures the source in code, without tokens. On a `large` estimate, shard only the UNTRUSTED
components of the threat model.

## Step 1: shard the attack surface

From `notes/attack-surface.md` + `notes/threat-model.md`, define shards by artifact/boundary, adapted to
THIS target: **no more than `Max shards`** (default 4). If the surface asks for more, merge the least
promising ones or leave them for a later pass, and say which. Typical shards for a web app:
- Actor/tenant resolution from request → storage.
- Server-side authorization checks; identity and role-change operations.
- Outbound fetchers, webhooks, proxies, renderers, parsers.
- Caches, queues, async jobs and side effects that bypass the normal checks.
- Non-idempotent state-changing operations (concurrency).
- Recent diffs touching checks, normalization, serialization or ownership (variant analysis).

## Step 2: assign shards to workers

Pick the cheapest division that covers the surface without overlap.

**Write the plan to disk first.** Before spawning anyone, write the shard list to
`notes/dossiers/_shards.md`, one line per shard: `- <slug>: <artifact / trust boundary>`. If the file
already exists from a cut run, keep its slugs and spawn only the shards that have no
`notes/dossiers/<slug>.md` yet.

**A) Claude subagents (default).** Spawn one `bountyproof:discoverer` agent per shard, all in ONE
message so they run concurrently. Give each: the shard, the threat model, and the static auditor
prompt from `reference/worker-prompts.md` (section B). If `notes/version-delta.md` exists, the
cloned code is older than what runs in production: give it to each discoverer too, so it ranks leads
against what is deployed and skips paths the later releases changed. The discoverer runs on Sonnet by default
(`agents/discoverer.md`); if the budget names another `Discoverer model`, pass it as the agent's
`model` (`inherit` = leave it out and use this session's). The discoverer is read-only and returns
**candidates only**. For a large deterministic fan-out (many shards, or find → verify pipelines),
drive a `Workflow` instead.

**B) Multi-model (optional, for large targets).**
- Broad read-only shards → **Gemini** in plan (read-only) mode:
  `gemini -p "<auditor prompt + shard>" --approval-mode plan --include-directories source`
  (PowerShell helper: `tools/scripts/ask-gemini.ps1 -Shard "<shard>"`).
- Repo-context / threat-model shards → **Codex** in a read-only sandbox: `codex exec "<prompt>"`
  (PowerShell helper: `tools/scripts/ask-codex.ps1 -Shard "<shard>"`).
- Respect the AI clause in `STRATEGY.md`: `AI: restricted` means no third-party worker models.
- Optional seeding: a static analyzer (e.g. `semgrep --config auto source/`) can surface candidate
  sinks. Its output is NOT a finding; triage it through the same evidence gate.

**C) Small, tightly scoped target with no lab:** skip the orchestration and do it solo. A bad
wrapper just amplifies noise.

## Step 3: the orchestrator ingests results

**Save first.** The moment a worker answers, before reading it closely or doing anything else, write
its output as it came back to `notes/dossiers/<slug>.md` and add its hypotheses to the case file
(section 2, status `candidate`). A hunt can be cut at any point (usage limit, network error); what is
on disk survives it, what is only in this conversation doesn't.

You own `notes/case-file.md`. For each worker hypothesis:
- Write or merge a dossier into section 3. Deduplicate against existing hypotheses.
- Reject anything that is only a smell, lacks reachability, or has no attacker control of the resource.
- For survivors, write the **benign alternative** and the **minimal falsifiable test** yourself if
  the worker's were weak. If you can't beat the benign explanation, it stays `candidate`.
- Add a row to the hypotheses table (section 2) with confidence and status.

## Step 4: prioritize for Phase 3

Order: no-auth > low-privilege > high-privilege; high impact > low; aligned with the threat model.
Run the 4-check threat-model gate NOW and drop anything out of scope before spending validation time.
Send the top candidates to Phase 3.
