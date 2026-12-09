# Strategy - {{PROGRAM_NAME}}

## Program overview
| Field | Detail |
|-------|--------|
| Platform | {{PLATFORM_NAME}} |
| Engagement mode | TO FILL (white-box source + Docker / black-box live) |
| Authorization | Registered on the program. In scope = authorized; out of scope = off limits. |
| Selection scorecard | TO FILL (result of `reference/program-selection-scorecard.md`) |
| Duration | TO FILL |
| Max reward | TO FILL |
| URL | TO FILL |
| Required UA tag / headers | TO FILL, mirrored in `notes/scope.json` |
| AI clause | TO FILL: `AI: allowed` / `AI: disclosure required` / `AI: restricted` (Phase 0 step 2b) |
| Consequence level | TO FILL: `normal` / `HIGH-CONSEQUENCE` (payments, banking, health, energy) |

## Hunt budget
Read by the hunt before discovery (`bountyproof estimate` shows what they cost on this source). The
validator and the judge run on the session's model: start the hunt on your best one.
- Discoverer model: inherit
- Max shards: 4

`Discoverer model` is `inherit` (the session's model), `opus`, `sonnet` or `haiku`. A cheaper one saves a
lot on a big codebase, but in the discoverer evals Sonnet found the same real bugs and pushed more
look-alikes than Opus (`evals/BASELINE.md`, Discoverer cases). `Max shards` is 1 to 8.
`/bountyproof:hunt --shards N --discoverer-model M` overrides both for one run.

## Scope
| Asset | Type | Notes |
|-------|------|-------|
| TO FILL | | |

## Reward grid
TO FILL from the program page

## Threat model summary
| Component | Trust level | Notes |
|-----------|-------------|-------|
| TO FILL | | |

## Tech stack
- Languages: TO FILL
- Frameworks: TO FILL
- Auth / identity: TO FILL

## High-value bug classes (for this target)
1. TO FILL based on the stack and the threat model

## Known previous findings
- Check public reports, changelogs, advisories and CVE databases
