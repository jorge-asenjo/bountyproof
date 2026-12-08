# Phase 1: Reconnaissance

Map the architecture and the attack surface → `notes/attack-surface.md`. Code does the breadth;
you do the judgement.

## Step 1: deterministic recon (code, no tokens)

Black-box, or white-box once the lab is up, run this first:

```bash
bountyproof recon [<seed URL> ...]      # no URL: https://<host>/ for every exact host in inScope
```

(Not installed? `python <plugin root>/scripts/bountyproof.py recon ...`.) It applies the scope
itself: in-scope hosts only, the UA tag and required headers, GET/HEAD only, no redirect out of
scope, rate-limited. It reads the page, robots.txt, the sitemap, API descriptions and the JS bundles,
runs gau and katana if installed, and writes the top block of `notes/attack-surface.md` (stack,
masked secrets, hosts seen but not in scope, every endpoint ranked with its class cards and a first
curl, the items grouped by card) and `notes/recon-manifest.json` (all of it).

- Don't redo it: no re-crawling, no re-mining the bundles, no copying its table.
- A host it lists as not in scope stays out: never request it, never add it to the scope.
- A secret it found is masked on purpose: never look for its value or use it.
- It can't see behind a login, business flows or the auth model. That's step 2.
- **White-box: the version line.** It asks the host's usual version endpoints and compares what it
  shows with each clone's tag (`Version deployed:` in its block). If it says **DIFFERS**, fix that
  before discovery: check out the matching tag if the clone has it (`git fetch --tags` first). If
  there is none (the source lags production), write `notes/version-delta.md`: the deployed version,
  the clone's tag, and what the release notes, changelog or manual list as changed in between,
  feature by feature. Discovery hands it to every discoverer. If it found no version, look for one by
  hand (manual, release notes, footer) and write it in the case-file facts.

> **Mode check.** White-box → map the cloned code as below. Black-box → there is no source: drive
> the target in the browser (Playwright MCP) as an authenticated user and record the real surface
> (endpoints, parameters, object IDs, auth tokens' shape) from the captured network requests into
> `notes/case-file.md`. See `reference/browser-playbook.md`. The output format below applies to
> both modes.

> **Wildcard scope (black-box)?** For a `*.target.com` scope, widen the map passively before
> touching anything: certificate-transparency subdomain sources (`crt.sh` is allowed by default)
> and a resolver/prober such as `httpx` to see what is alive. Both carry the UA tag and pass
> through the scope-guard. Do **not** reach for mass vulnerability scanners here: most programs
> forbid them, and their output is reachability, not impact. Map breadth passively; prove impact by
> hand in Phases 2-3.

## Small target (<50k LOC, or a handful of live surfaces)
Do it directly, or with a single read-only subagent. No fan-out.

## Large target (>50k LOC, or many live surfaces): fan out

Spawn 2-3 parallel read-only subagents in ONE message so they run concurrently, each with a
distinct area:

- "Map all HTTP endpoints / API routes / GraphQL operations, their methods and required permissions."
- "Map the auth and authz model: how users and sessions are created, roles, tenant/ownership model."
- "Map trust boundaries: where unauthenticated and authenticated zones meet, where user input enters
  server-side processing, external integrations (fetchers, webhooks, file handling, crypto)."

Then you (the orchestrator) compile their returns into `notes/attack-surface.md`. For very large
source trees you can also delegate a broad read-only pass to Gemini (see
`reference/agent-architecture.md`).

## Step 2: judgement (you)

Write under the recon block, in its "Judgement" section, only what code can't know. Start from the
HIGH items; drop any the recon over-rated, and say why in one line.

### Output format for the Judgement section
For each area:
- Area name
- Entry points (URLs, methods, operations)
- Required permissions
- Key source files (white-box) or observed requests (black-box)
- Plausible bug classes, as card names from `reference/classes/_index.md` (the recon's, kept or
  corrected): the discoverer and the validator load those cards and only those
- Priority (HIGH / MEDIUM / LOW), based on alignment with the threat model

### When done
Proceed to Phase 2.
