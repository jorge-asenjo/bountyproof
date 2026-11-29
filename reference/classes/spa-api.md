# SPA backend API

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **A thin HTML shell and heavy scripts.** The page is little more than `<div id="root">` or
  `<app-root>` plus large bundles under `/static/js/`, `/_next/static/`, `/assets/index-*.js`,
  `/build/`, `main.*.js` or `*.chunk.js`. React, Vue, Angular, Svelte, or Next.js used as a client
  app. The browser holds the whole client, so it also holds the list of calls the client makes.
- **Host names that mean "the app".** `app.`, `console.`, `dashboard.`, `portal.`, `admin.`,
  `manage.`, `internal.`, and any host with `api` in it (`api.`, `*-api.`, `backend.`,
  `gateway.`). Also `dev-`, `beta-` or `staging-` twins of those hosts, when the scope lists them.
- **The login belongs to someone else.** The SPA signs in through SSO or an identity provider, then
  calls its own API with `Authorization: Bearer …`. A locked-looking front door says nothing about
  the API. What matters is whether every route group of the API checks the token on its own.
- **Bundles that carry the map.** Base URLs and build variables (`baseURL`, `API_URL`,
  `REACT_APP_*`, `VITE_*`, `NEXT_PUBLIC_*`), route fragments like `"account/payment/list"` glued
  to a base at runtime, role names, feature flags, and admin screens shipped to every visitor.
  Lazy chunks listed in the runtime's chunk map hold the routes of screens you never opened.
- **Response markers.** One route group answers `401` with a JSON error while another answers
  `200` or a field-validation message; framework 404 pages that echo the path back (handy for
  finding the right base); `Access-Control-Allow-Origin` echoing the app host.
- **White-box smells (with reachability, not alone).** Auth middleware attached per router file
  instead of globally; a route group added later without the guard; role checks that live only in
  the front end (`if (user.isAdmin) showAdminMenu()`); handlers that take `role`, `is_admin`,
  `account_type`, `requested_by` or `tenant_id` from the body.

## Tests

**Setup.** Two accounts you own: A (low privilege, the attacker) and B (the victim, same or higher
role, in a second org if the product has orgs). Put a unique marker (`bp-victim-<random>`) in a
private field of B's data. Save the bundles once and read them offline instead of fetching them
again and again. Check that every API host you found is in scope and belongs to the target, not to
a vendor with a similar name.

1. **Route list.** From the bundles, write down API hosts, base paths and route fragments, and for
   each the method and body shape the client code uses. Include the lazy chunks. Mark the routes the
   UI never calls for A's role: admin, export, internal, report, billing, user management.
2. **Calibrate before you judge.** Send three well-formed requests: a route the app calls right after
   login, once with no credentials and once with A's token, and then a route name you invented.
   Record status, length and body for each. Those are "rejected", "allowed" and "does not exist"
   on this API, and every later answer is compared with them.
3. **Every route without credentials.** Use the client's method and the smallest well-formed body it
   accepts (`{}` or the fields the client normally sends). A malformed body can be refused by a
   parser that runs before authentication, which tells you nothing about the auth layer.
4. **Routes for other roles, with A's token.** Admin, staff or owner routes called by a low-privilege
   user. This is the vertical check.
5. **Routes that take an ID, with A's token and B's ID.** This is the horizontal check; continue
   with `idor.md` from here.
6. **Privilege fields sent by the client.** If a body already carries `role`, `is_admin`,
   `account_type`, `requested_by` or `tenant_id`, change it on a request about A's own account and
   see whether the server keeps the new value.
7. **Twins.** Repeat the routes that behaved oddly against in-scope `dev`, `beta` or `staging` hosts
   and older base paths that the bundles mention. A weaker twin is a `shadow-api.md` lead.
8. **Credentials in the bundle.** For each key-looking string, find which service it belongs to and
   whether it is meant to be public. Where the program allows it, confirm what a non-public one
   grants with one read-only call that returns metadata and nothing else.

## The check that separates a real bug from a 200 OK

An SPA backend produces convincing noise. The shell answers `200` with `index.html` for any path,
gateways return friendly errors, and validation often runs before the auth check. The finding is
real only when all three of these hold:

1. **Data or an effect, not a message.** The unauthenticated or low-privilege request returns B's
   marker or other records that are not public, or causes a change you can see from B's side. A
   `400` naming a missing field, a stack trace, a database error, an empty list or the SPA shell
   proves nothing about authentication on its own.
2. **One route, two answers.** With a valid token the route returns the data; without one, or with
   A's low-privilege token, it returns the same data. Show both next to the invented route's
   answer, so the triager can see it is not a catch-all.
3. **Not public by design.** The same data is not on a public page, a marketing endpoint or an API
   the program documents as anonymous. Check the docs before you claim exposure.

Then stop. One request showing one record, or a total count, is the proof. Read routes prove a
missing check without creating anything: do not call create, signup, upload or delete routes to
show impact, and never page through a table.

## What triagers reject

- **"Endpoints found in the JS."** A route list is recon. Without a route that misbehaves, there is
  nothing to report.
- **A validation error offered as proof** of missing authentication, with no well-formed request
  that returns data.
- **The shell answering `200` everywhere.** Client-side routing serves `index.html` for any path,
  including `/admin`.
- **Keys meant to be public.** Map keys, analytics IDs, Firebase web config, publishable payment
  keys. Only a secret with shown, unintended access counts (see `source-leak.md`).
- **Hosts outside the scope list,** including staging and dev twins it does not name, and APIs that
  belong to a third-party vendor the target merely uses.
- **Hidden admin screens in the bundle** whose API calls all come back `401` or `403`.
- **A CORS wildcard on an unauthenticated API.** Anyone can already call it with curl; the header
  only matters when the API is reachable from the victim's network and not from yours.
- **Mass reads or created records.** Thousands of rows pulled "to show scale", or test data written
  through a route that turned out to be open.

## Chains that make it pay

- **Open route group → IDs → write routes.** A list route leaks account or order IDs that the
  update, cancel or refund routes accept (see `idor.md` and `business-logic.md`).
- **Client-sent privilege field → admin.** `role` or `is_admin` kept on update gives A an admin
  role (see `api-misconfig.md` and `auth-bypass.md`).
- **Server-side secret in the bundle → backend access.** A key shipped by mistake that reads a
  storage bucket or an internal API (see `source-leak.md` and `cloud-misconfig.md`).
- **Source maps → original source → white-box review** of the handlers behind each route (see
  `source-leak.md`).
- **A Next.js front end → its own checks** on middleware and `/_next/data` routes, run after
  these (see `nextjs.md`).
- **A route that takes a URL → SSRF** from the API's network (see `ssrf.md`).
- **Credentialed CORS on the authenticated API → cross-origin reads** of a logged-in victim's data
  (see `cors.md`).
- **Token checked but not decoded properly → forged identity** (see `jwt-crypto.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Route list, hidden screens, publishable keys | Informative |
| Unauthenticated read of non-sensitive or aggregate data | Low to Medium |
| Unauthenticated or low-privilege read of PII or financial records | High |
| Unauthenticated write, or a client-sent role kept that makes A an admin | High to Critical |

Score `PR:N` only when the request truly carried no credential, and say which route group lacks
the check and what it holds. The rating follows the data behind the route, not the size of the
bundle.

## Public reports

None in the reference library's verified set for this class. The patterns come from its
methodology notes, not from cited disclosures.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`skills/hunt-spa-api/SKILL.md` and `skills/triage-validation/SKILL.md`. Rewritten in our own words,
cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. Two claims in the source are corrected
here: a "field is mandatory" error on an unauthenticated request does not by itself prove missing
authentication, and a CORS wildcard adds nothing to an API anyone can already call. The library has
no disclosed-reports file for this class, so no report URLs are cited. See `docs/credits.md`.
