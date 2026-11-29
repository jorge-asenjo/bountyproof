# Next.js

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Fingerprints.** Assets under `/_next/static/`, a `<script id="__NEXT_DATA__">` block (Pages
  Router), `self.__next_f.push(` in the HTML (App Router flight data), `X-Powered-By: Next.js`,
  `x-nextjs-cache: HIT|MISS|STALE` and other `x-nextjs-*` headers, `Vary: RSC, Next-Router-State-Tree`.
  In a browser console, `window.next.version` usually gives the exact version.
- **Framework routes.** `/_next/image?url=…&w=…&q=…` (the image optimiser),
  `/_next/data/<buildId>/<page>.json` (Pages Router props), requests carrying `RSC: 1` or `?_rsc=`,
  POSTs with a `Next-Action` header (Server Actions), route handlers under `/api/`, an on-demand
  revalidation route that takes a secret.
- **Auth that lives in middleware.** A protected section that bounces to `/login` before any page
  code runs. If middleware is the only gate, anything that skips it skips the check.
- **Self-hosted, not managed.** Several advisories only bite when the app trusts the `Host` header or
  runs `next start` behind its own proxy. Note which one you face.
- **Shipped by mistake.** `.map` files next to the chunks, `//# sourceMappingURL=` comments, secrets
  under names without the `NEXT_PUBLIC_` prefix, a dev server (`next dev`) answering in production.
- **White-box smells (with reachability, not alone).** A `'use server'` function that never reads the
  session or checks ownership; auth enforced only in `middleware.ts` or in a layout; a
  `remotePatterns` entry with `hostname: '**'`; `getServerSideProps` returning whole database rows;
  `redirect()` to a relative path inside a Server Action on an old self-hosted version; a
  revalidation secret compared with `==` or logged.

## Tests

**Setup.** Two accounts you own: A (attacker) and B (victim), plus an anonymous browser. Record the
build ID, the version, the router (Pages or App) and the hosting model. An OOB collector with a fresh
subdomain per test. A marker (`bp-<random>`) written into one of B's objects. For anything that
touches a cache, isolate by path, not by query string: the framework's own page cache keys on the
path, so `?cb=123` does not keep your test away from other users. Use a dynamic route value nobody
else requests (`/posts/bp-<random>`) or a page that belongs to A.

1. **Version against advisories.** Look the version up in the framework's security advisories. A
   version in range is a lead; the request tests below decide.
2. **Baseline the protected area.** As anonymous, request one protected page and one path that does
   not exist. As A, request the same protected page logged in. Keep the three bodies: redirect,
   404 and the real content are your references.
3. **Skip the middleware.** Repeat the anonymous request with `x-middleware-subrequest` set to the
   middleware's name (`middleware`, `src/middleware`, or `pages/_middleware` on old versions),
   repeated with `:` up to five times on recent ones. Then the same page through its data route,
   through an RSC request, with a trailing slash, with a changed case and with one encoded segment.
   Compare each body with A's logged-in one, not just the status.
4. **Server Actions.** As A, use a feature that calls an action and capture the `Next-Action` ID and
   argument format. Replay it: unchanged as A (baseline), with no cookies, as B against one of A's
   object IDs, and as a low-privileged user against an admin action whose ID you found in the client
   chunks (`createServerReference` calls). Check the result from the owner's side.
5. **Props that say too much.** As A, read `__NEXT_DATA__`, the data route JSON and the flight
   payload of every page. Look for fields the UI never shows: emails of other users, hashes, tokens,
   internal keys, flags. Load the same page as anonymous and as B to see whether anything personal
   is shared.
6. **Image optimiser.** Send an allowed remote URL (expect an image) and a foreign host (expect a 400
   saying the URL is not allowed). Only if a host you control is accepted, check the OOB hit, then
   compare one internal address against one closed port. The optimiser hands back only images, so
   expect a status or error-text differential, never the internal body. `file:` is not fetched.
7. **Server Action fetch through `Host`.** On a self-hosted version in the advisory range, call an
   action that ends in a relative `redirect()` with `Host` and `Origin` pointing at your collector.
   A request from the target's servers to your host is the primitive; one internal differential
   from there is the proof (see `ssrf.md`).
8. **Caches.** On an isolated path, send a request with one header or flag the page may read but
   the cache does not key on, carrying your marker. Fetch the same path from a second clean client
   and look for the marker with `x-nextjs-cache: HIT`. Never test on a shared production path.
   On the revalidation route, try only without a secret and with an empty one; no guessing loops.
9. **Leftovers.** One `.map` file: does it hold original source? An answer other than 404 from
   `/__nextjs_original-stack-frame` means a dev server is exposed; one snippet of the app's own code
   proves it. Secret-shaped values in chunks go through the read-only check in `source-leak.md`.

## The check that separates a real bug from a 200 OK

Next.js pages often return 200 with an empty shell that fetches its data later and gets a 401
there. A status code tells you almost nothing here. The finding is real when:

1. **Protected content, not a shell.** The body you got around the gate holds data that A only sees
   when logged in, and the same trick on a path that does not exist gives something different. A
   login page, a client-side redirect or a skeleton with no data is not a bypass.
2. **The server did the work.** For Server Actions, the change is visible when the owner looks at
   the object again, or the response carries data of an object the caller does not own. The action
   being callable is by design; the missing check inside it is the bug.
3. **Reach, not fetch.** For SSRF, the OOB hit comes from the target's address space and an internal
   differential repeats. A 400 from the optimiser is its allowlist working; a 200 is just an image.
4. **Someone else gets it.** For caches, the second clean client receives your marker.

Then stop. One protected page, one action on B's object, one internal differential or one cached
marker is the proof. Do not crawl the admin area or call destructive actions.

## What triagers reject

- **Version banners,** `X-Powered-By: Next.js`, the build ID, or "the version is old" with no
  working request.
- **`NEXT_PUBLIC_` values** and client keys that are public by design (analytics IDs, map keys,
  publishable payment keys, client config).
- **Source maps on their own,** when the code holds no secret and no endpoint with impact.
- **Optimiser noise:** 400s, images from allowed hosts, DNS-only callbacks.
- **Middleware "bypasses"** where the page code checks again, or where only the shell came back.
- **Server Action IDs found in the bundle.** They are public endpoints; only a missing check counts.
- **Your own data in `__NEXT_DATA__`.**
- **404 on dev endpoints** written up as filtered or partly reachable.
- **Cache tests that hit other users** or cache-based DoS. Programs exclude these, and they break
  bountyproof's conduct.

## Chains that make it pay

- **Middleware skipped → admin pages or route handlers that trusted it** (see `auth-bypass.md`).
- **Server Action without an ownership check → write on B's objects,** or an extra field it should
  drop (see `idor.md` and `api-misconfig.md`).
- **Image optimiser with a wildcard host, or the Server Action fetch → internal service → cloud
  metadata** (see `ssrf.md` and `cloud-misconfig.md`).
- **Props leaking tokens or reset links → session of another user** (see `ato.md`, `session.md`).
- **Personalised data route cached without the user in the key** (see `cache-poison.md`).
- **Source map → hidden routes and secrets** (see `source-leak.md`, `shadow-api.md`, `spa-api.md`).
- **`dangerouslySetInnerHTML` fed by user content, or a user-supplied `redirect()` target** (see
  `xss.md`, `open-redirect.md`, `oauth.md`).
- **Route handlers that take cookie-authenticated POSTs without the origin check that Server
  Actions get by default,** or a widened `allowedOrigins` (see `csrf.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Version, build ID, source maps with nothing secret | Informative |
| Server props leaking internal but non-sensitive fields | Low |
| Middleware skipped, protected pages with real data | Medium to High |
| Server Action missing authorisation, write on another account | High |
| SSRF with an internal differential | Medium to High (higher only with what the internal answer shows) |
| Shared page cached with your script or another user's data | High |

The mechanism is framework-specific but the rating is not: score what crossed the boundary, as you
would for the underlying class.

## Public reports

None in the reference library's verified set for this class. The patterns come from its
methodology notes, not from cited disclosures.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`skills/hunt-nextjs/SKILL.md` and `skills/triage-validation/SKILL.md`. Rewritten in our own words,
cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. Two claims in the source are corrected
here: Server Actions have no client-side auth to bypass (they are public POST endpoints that must
check the session themselves), and a `../` after `/_next/static/` is normalised before it reaches
the server, so it is dropped as a middleware bypass. See `docs/credits.md`.
