# Shadow and zombie APIs

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **More than one version answers.** Paths `/v1/` next to `/v2/`, dated versions
  (`/api/2023-01-01/`), `beta`, `legacy`, `internal`, `old`; version headers
  (`Accept: application/vnd.<name>.v1+json`, `X-API-Version`, `Api-Version`); query parameters
  (`?version=`, `?api-version=`); hosts such as `api-v1.`, `legacy-api.`, `old-api.`. Fixes tend
  to land in the newest version and stop there.
- **Several specs.** `openapi.json`, `swagger.json`, `/v2/api-docs`, `/v3/api-docs`,
  `swagger-ui/`, an `info.version` in one spec that implies others, and archived copies of specs
  that are no longer linked.
- **Clients that lag behind.** A mobile app (see `apk.md`), a desktop client, an SDK, a partner
  integration, or an older bundle build calling paths the current web app no longer uses.
- **Deprecation traces.** Changelogs and release notes, `Deprecation` and `Sunset` response
  headers, docs that say a version "will be removed", `robots.txt` entries for API paths.
- **Response markers.** An old version returns fields the new one dropped; the two versions have
  different error formats (a hint that they run different code); rate-limit headers
  (`RateLimit-*`, `X-RateLimit-*`) on the new version and none on the old.
- **White-box smells (with reachability, not alone).** Old controllers still registered in the
  router; a security fix applied to the v2 handler only; middleware mounted on `/v2` and not on
  `/v1`; a feature flag that hides a route in the UI while the server still serves it; internal or
  debug routes in the same router as public ones.

## Tests

**Setup.** Two accounts you own, A (attacker) and B (victim), with a valid token for each in every
version you test. Also an expired token of A's and, if the product has roles, one from a
lower-privilege role. Put a unique marker (`bp-victim-<random>`) in a private field of B's data.
Read specs, bundles and app builds offline.

1. **Inventory.** List every version, host and spec you can reach, and the operations that exist in
   more than one of them. Note which version the current web app calls.
2. **Negative control for "live".** Request a version that cannot exist (`/api/v97/`,
   `X-API-Version: 97`) and an invented path inside a real old version. Many gateways answer `401`
   or `403` to any path at all. An old version counts as live only when its answers differ from
   those invented ones.
3. **Is it really old code?** Before diffing, show that the old version is not a thin alias of the
   current one: a field only one version knows, a different error format, a behaviour the
   changelog says changed. Without that, any difference you find may be noise.
4. **Behaviour diff, one operation at a time.** The same request to both versions, changing one
   thing per pair:
   - no token; A's expired token; A's token on B's object; the low-role token on an admin operation;
   - an input the current version now refuses (an over-long value, a wrong type, a field it
     strips), carrying a harmless marker, never a destructive payload;
   - the response fields: list what the old version sends that the current one has stopped
     sending (internal IDs, emails, staff notes, data about other users).
5. **Rate limits, only where they protect a secret.** If a limit guards something guessable (OTP,
   reset code, voucher), send a small number of wrong attempts against A's own code on both
   versions, enough to see whether the old one ever blocks (about 15 to 30), then stop. This is not
   a load test.
6. **Operations only the old docs list.** For each path present in the old spec and absent from the
   new, call it as A, on A's own objects, and see whether it still runs.
7. **Undocumented internal routes.** Paths like `/internal/`, `/debug/`, `/_admin/` or `/test/`
   seen in clients or `robots.txt`: the same invented-path baseline, then no token, then A's token.

## The check that separates a real bug from a 200 OK

An old version answering is inventory, not a vulnerability. Deprecated routes often return `200`
with a notice, gateways answer every path the same way, and response shapes drift for harmless
reasons. The finding is real only when all three of these hold:

1. **A security difference, not a shape difference.** For the same operation and the same account,
   the old version lets through something the current one blocks: a missing or stale token, a
   cross-account ID, a role, an input. Renamed fields and new formats are not it.
2. **The operation runs.** The old path returns real data (B's marker, a field that is not public)
   or makes a change you can see from B's side or through the current version. A deprecation
   message served with `200` is not execution.
3. **Side by side.** The current version's denial and the old version's success, for the same
   object and the same credentials, in one place. That pair is the report.

Then stop. One operation on one object, in both versions, is the proof. State the regression and
leave the reach to the triager; do not sweep every endpoint of the old version for data.

## What triagers reject

- **"v1 still answers."** Reachability on its own, with behaviour identical to the current version.
- **Shape differences.** Extra fields that are not sensitive, different error wording, a version
  string in the body.
- **Rate-limit gaps with nothing behind them,** or shown only by flooding.
- **Versions or hosts outside the scope list,** and staging hosts the program never named.
- **Old versions the program documents as supported.** Then they are just another API to test; the
  "forgotten" framing adds nothing.
- **A public spec by itself.** Exposed Swagger is usually informative; only what it unlocks counts
  (see `api-misconfig.md`).
- **An alias mistaken for old code,** where both versions hit the same handler and the "regression"
  came from different test data.

## Chains that make it pay

- **Old version without authentication → current data.** Same database behind a weaker door (see
  `auth-bypass.md`).
- **Old version skips the owner check → read or change B's objects** (see `idor.md`).
- **Old version still accepts the extra field → mass assignment** of role, price or owner (see
  `api-misconfig.md`).
- **Old version without a rate limit → OTP or reset code guessed on your own account** (see
  `mfa-bypass.md` and `forgot-password.md`).
- **Old version without input validation → an injection the new one blocks** (see `sqli.md`,
  `nosqli.md`, `ssti.md`).
- **Old version with older token handling → forged or expired tokens accepted** (see
  `jwt-crypto.md`).
- **A retired API host left in DNS → takeover** (see `subdomain-takeover.md`).
- **Mobile-only endpoints → checks the web never got** (see `apk.md`).
- **Old routes behind a newer front end → hidden calls found in bundles** (see `spa-api.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Old version answers and does exactly what the current one does | Informative |
| Old version returns extra fields that are not sensitive | Low |
| Old version lacks a rate limit, shown on a guessable code of your own within a realistic window | Medium |
| Old version returns PII or other accounts' data that the current one redacts | Medium to High |
| Old version accepts an input the current one refuses, chained to a proven injection | High |
| Old version skips authentication or authorization on sensitive operations | High to Critical |

Rate the bug behind the old door, not the door: what the old version lets an attacker read or
change that the current one does not, and for how many accounts.

## Public reports

None in the reference library's verified set for this class. The patterns come from its
methodology notes, not from cited disclosures.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`skills/hunt-shadow-api/SKILL.md` and `skills/triage-validation/SKILL.md`. Rewritten in our own
words, cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. One claim in the source (that any
`401` or `403` on an old version path shows the version is live) is corrected here: it needs an
invented version as a control first. The library has no disclosed-reports file for this class, so
no report URLs are cited. See `docs/credits.md`.
