# Credits

bountyproof builds on other people's work. This file lists what came from where, under which
license, and what we changed.

## Claude-BugHunter

- **Author:** Sachin Sharma
- **Repository:** [elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter),
  read at commit `9796bee` (2026-11-24)
- **License:** code under the [MIT License](https://github.com/elementalsouls/Claude-BugHunter/blob/main/LICENSE),
  content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)

### Evals (`evals/`)

- **Taken:** the idea of measuring discipline with a local app of look-alike traps next to real
  controls, a neutral prompt and a false-positive rate read together with the true-positive rate
  (`eval/fp_app.py`, `eval/fp_cases.json`, `eval/run_fp.py`); grading against OWASP Juice Shop's own
  challenge oracle (`eval/run_eval.py`).
- **Adapted:** their seven traps (HTML-escaped reflection, reflection inside JSON, a same-origin
  redirect, a canned product lookup, wildcard CORS on public data, a link-only preview, public
  profile fields) and the ambient version banner, re-implemented in `evals/bpevals/trap_app.py`.
- **Changed:** new code throughout. The whole chain is graded (`/bountyproof:hunt` end to end), not a
  single agent's verdict on one endpoint. Eight more traps come from the ways real reports get closed
  (reachability without data, the layer-order 400, own data only, an open redirect with nothing to
  chain, self-XSS, CORS with credentials on public data, already-obtainable data, an insider
  precondition). The controls are proven between two accounts, and the app records server-side what
  really happened. The Juice Shop oracle grades every finding the chain lets through (confirmed,
  refuted or unmodeled) instead of single objectives.

### Scope import and the scope guard (`src/bountyproof/scope_import.py`, `hooks/scope-guard.mjs`)

- **Taken:** `cbh/scope_import.py`, ported to `bountyproof scope import`: the public
  bounty-targets-data source, how each platform's assets are classified, the fail-closed review list,
  the pasted-text mode, the conduct rules found in program text, and a re-import that keeps the rules
  written by hand. Also the holes their scope fixes closed, each turned into a test here: deny rules
  written with a port, a scheme or a trailing dot that matched nothing (#182), redirects out of scope
  (#181), recon hosts that ended up in scope (#198), Unicode and punycode spellings of one host
  (#224, CWE-176), a backslash in the URL authority (#247), out-of-scope hosts lost from pasted
  program text (#235) and agents that weren't told the exclusions (#226). The last three were fixed
  on 25-nov, after the commit read above.
- **Changed:** it writes `notes/scope.json`. Every rule goes through the guard's own parser, which runs
  the same way in Node (the hook) and Python (the CLI), checked against one shared corpus of cases. An
  exact host is only that host, so no regex rules are needed. An excluded wildcard over hosts the
  program lists in scope becomes `denyUnlisted`. White-box workspaces get every program asset out of
  scope. The guard reads commands rather than its own fetcher, so the checks on bare hosts, IPv4 in
  decimal or octal, curl globs, shell variables, redirect flags and target lists are new code, and a
  non-ASCII host is denied outright instead of converted.

### Deterministic recon and evidence (`src/bountyproof/recon*.py`, `src/bountyproof/evidence.py`)

- **Taken:** `engine/recon.py` (route, absolute-URL and secret mining in the JS bundles, the noise
  filters, gau and katana for parameters, the no-redirect fetch taken hop by hop), the idea of
  `engine/skill_map.py` (each endpoint and parameter mapped to what to load and a first curl), and
  `engine/verifier.py` from their PR #228 (one request saved by code, masked, with a corroboration tag
  for the classes where a fact is proof: LFI, error-based SQLi, open redirect, unencoded reflection).
- **Changed:** the scope is applied inside the module, on every request and redirect hop, with the
  UA tag and required headers from `notes/scope.json`; GET and HEAD only, rate-limited, with a
  budget. A SPA's catch-all page is detected and not taken for an endpoint. The map reads this
  repository's `reference/classes/_index.md` instead of a keyword table, so a signal added to an index
  row reaches the recon without code. Evidence is the validator's own request, with the expected
  observation checked too, and `bountyproof evidence verify` tells the judge whether a cited file was
  captured by code and left untouched.

### Validator and judge criteria (`agents/`, `prompts/03*`, `prompts/04`, `prompts/06`, `reference/vuln-class-gotchas.md`)

Content under CC BY 4.0, reworded and merged into the criteria bountyproof already had (no text is
copied). Also listed in `NOTICE`.

- **`skills/triage-validation`:**
  - **Adapted:** the seven questions, as a one-line map over the judge's existing steps (two were
    new: a third-party root cause, and more than two simultaneous conditions kill the finding); the
    layer-order trap; the never-submit list and the chain table, now in `vuln-class-gotchas.md`;
    the pre-severity questions; re-running the test from a fresh session before submitting; the
    retraction entry.
  - **Changed:** a finding that needs a chain gets `NEEDS_VALIDATION (chain: <next link>)` instead
    of a new verdict, so `bountyproof funnel` and the evals read it unchanged. Severity is scored by
    the judge from the validation artifacts and the dossier's guess is ignored. Retractions go to a
    section of the case file instead of the report's appendix. Their CVSS table, report title
    formula and duplicate gates are left out (the cheat sheet and Phase 4c cover them).
- **`skills/exploit-completion`:** the three mechanics (follow every redirect and judge the final
  response; check an observation named before sending; change one variable after three identical
  failures), shortened into the validator. Redirects are requested one by one, because the scope
  guard denies `curl -L` to the target.
- **`skills/evidence-hygiene`:** which values to redact (your session secrets, a third party's
  personal data) and which to keep for the triager (endpoints, your test accounts' IDs, trace IDs),
  and stripping cookies from HAR files. Condensed into one rule for the drafter and a list the judge
  hands over; the screenshot, Burp and DevTools procedures are left out.
- **`docs/verification/hardened-lab-discipline-rules.md`:** read for the false-positive shapes it
  tests; they were already traps in `evals/` or became judge cases there.

The adapted code (evals, scope import, scope guard) carries this notice:

```text
MIT License

Copyright (c) 2026 Sachin Sharma

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### Class cards (`reference/classes/`)

The patterns in these cards come from Claude-BugHunter's library: its disclosed-report pattern files
(`docs/disclosed-reports/hunt-*.md`, whose report citations its `research/reports/verify_citations.py`
checks against each report's public subject) and its hunting skills (`skills/hunt-*/SKILL.md`,
`skills/apk-redteam-pipeline/SKILL.md`, and `skills/triage-validation/SKILL.md` for what triage
rejects). This content is under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

- **Adapted (45 cards).** Pay and fit bountyproof's audience: `idor`, `auth-bypass`, `ato`, `oauth`,
  `business-logic`, `race-condition`, `ssrf`, `graphql`, `mfa-bypass`, `jwt-crypto`, `file-upload`,
  `api-misconfig`, `cache-poison`, `xss`, `sqli`, `cors`, `open-redirect`, `session`,
  `forgot-password`, `saml`, `ssti`, `rce`, `lfi`, `source-leak`, `llm-ai`, `http-smuggling`,
  `host-header`, `csrf`, `deserialization`, `nosqli` and `subdomain-takeover` (from `hunt-subdomain`).
  Stacks and mobile: `nextjs`, `nodejs`, `springboot`, `laravel`, `aspnet`, `spa-api`, `shadow-api`,
  `fintech-graphql`, `websocket`, `grpc`, `k8s`, `cicd`, `cloud-misconfig` and `apk` (from
  `apk-redteam-pipeline`, bug bounty angle only).
- **Changed.** Rewritten in our own words, never pasted, and cut from 1,000-4,800 words per skill to
  one card of 1,000-2,000 words with eight fixed sections (when to suspect, tests, the check that
  separates a real bug from a 200 OK, what triagers reject, chains, severity, public reports,
  credits). Organised around bountyproof's method: two accounts you own, negative control first,
  prove the primitive and stop, scope guard final. Company and program names are dropped; the
  report URLs are theirs, unchanged, and only those from the verified pattern files. A few wrong
  claims are corrected, each noted in its card. The cards load on demand, one class at a time,
  through `reference/classes/_index.md`, instead of all skills at once: their own measurement says
  loading everything costs 12-15k tokens per agent and doesn't help.
- **Left out.** Corporate red team (M365, Okta, vCenter, VPN, SharePoint, NTLM), web3, meme coins,
  OSINT, supply chain and iOS.

### HackerOne MCP server (`mcp/hackerone/`)

- **Taken:** `mcp/hackerone/server.py` (MIT), ported to `mcp/hackerone/server.py`: the stdio
  JSON-RPC loop, the public tools (disclosed-report search, program figures, scope, one disclosed
  report), the logged-in tools that appear only with a token, the inline GraphQL with escaped values,
  the bounded pagination and the plugin options for the username and the secret token. Their tests
  (`tests/test_hackerone_mcp.py`) were the model for ours.
- **Changed:** one self-contained file, an honest User-Agent, the fields the duplicate check and the
  calibration need (asset, weakness, resolution and disclosure date on disclosed reports; severity,
  weakness and triage dates on your own), the submission state on programs, credentials that never
  follow a link off `api.hackerone.com`, unset plugin options read as no token, a Node launcher that
  finds a working Python on every OS, and tests on recorded, anonymised responses. Wired into the
  pre-submit review (duplicate gate), Radar's HackerOne workflow (public figures for each alert) and
  Phase 5 (real report states). Their notice is kept in `server.py`.

### Report templates (`prompts/04`, `prompts/06b`, `reference/*-form-reference.md`)

From `skills/report-writing/SKILL.md` and `skills/bugcrowd-reporting/SKILL.md`, under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

- **Adapted:** the title formula, the order in which a triager reads a report, the setup line and
  "expected vs actual" in the steps, Bugcrowd's form (VRT search order, most specific accurate node,
  severity request as the first section of the body, one report per fix in a chain).
- **Changed:** rewritten in our own words and cut to what fits the forms. Every claim still has to
  trace to an artifact (`prompts/04`), so their downgrade counters and escalation phrases, which
  argue impact the PoC didn't show, are left out, and a severity request has to point at evidence.
- **Left out:** the Immunefi template (web3 is out of bountyproof's scope) and the CVSS tables (we
  keep our own cheat sheet).

## OWASP Juice Shop

The demo lab and the juice suite run [OWASP Juice Shop](https://github.com/juice-shop/juice-shop)
(Björn Kimminich and contributors, MIT License) from its published Docker image. Nothing of it is
copied into this repository.
