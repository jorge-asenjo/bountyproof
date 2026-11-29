# Web cache poisoning and deception

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **A shared cache sits in front.** Headers such as `Age`, `X-Cache: HIT`/`MISS`,
  `CF-Cache-Status`, `X-Cache-Status`, `X-Served-By`, `X-Varnish`, `Surrogate-Control`, a `Via`
  naming a cache, `Cache-Control: public` with `max-age` or `s-maxage`. The same URL answers MISS,
  then HIT, and `Age` keeps growing.
- **Inputs that change the response but may be left out of the key.** `X-Forwarded-Host`,
  `X-Host`, `X-Forwarded-Server`, `X-Forwarded-Scheme`, `X-Forwarded-Proto`, `X-Forwarded-Port`,
  `Forwarded`, `X-Original-URL`, `X-Rewrite-URL`, `X-HTTP-Method-Override`, `Origin`, cookies, and
  query parameters many caches drop from the key (`utm_*`, `fbclid`, `gclid`). Watch where they land:
  script `src`, canonical and `og:url`, `Location`, `Link` preloads, a CSP `report-uri`, JSON config
  embedded in the page.
- **Deception surface.** Pages with per-user data (`/account`, `/settings`, `/api/me`, `/dashboard`)
  on a framework that ignores trailing segments or suffixes, so `/account/x.css` still renders the
  account. Delimiters the origin cuts and the cache keeps (`;`, `%23`, `%3F`, encoded slashes), and
  cache rules by extension or by prefix (`/static/`, `/assets/`).
- **Assets the whole site loads.** Main JS bundles, CSS, redirects and error pages that the cache
  stores: these are where a bad entry hurts most, and where you must be most careful.
- **White-box smells (with reachability, not alone).** Absolute URLs built from forwarded headers;
  CDN rules that cache by extension whatever the origin's `Cache-Control` says; a response that
  depends on a header missing from `Vary`; 3xx, 4xx or 5xx answers marked cacheable; a key that skips
  the query string or some parameters.

## Tests

**Setup.** A cache buster on every probe: a random query parameter (`?cb=<random>`), or another
keyed component if the query is not keyed. Every poisoning attempt goes to a key that only you will
ever request. A clean second client: other IP, no cookies, none of your extra headers. A unique
marker per test (`bp-cache-<random>`) and a host of your own (`attacker.example`). For deception,
B (the victim, logged in, with the marker written into a private field) and an anonymous client as
the attacker. Low rate, one request at a time.

1. **Is it cached, and how long?** The same busted URL twice: MISS, then HIT with `Age` rising. Note
   `max-age` and `s-maxage`. No HIT, no cache bug; stop here.
2. **Find the key.** On fresh busters, change one input at a time (a parameter, a header, a cookie).
   An input that changes the body while a request without it still gets the same stored entry is
   unkeyed. Header-guessing tools are fine on busted keys at low rate.
3. **Reflection.** Send `X-Forwarded-Host: bp-cache-<random>.attacker.example` on a busted URL and
   search body and headers for the marker. Repeat for each candidate header, one per request.
4. **Poison your own key.** One request with the header, then the same busted URL from the clean
   client without it. Marker in that response means the poison stuck. Repeat once on a new buster.
5. **Unkeyed parameters.** Put the marker in a parameter the cache drops (`utm_content`), in a
   duplicate where cache and app read different copies, after a `;` the app treats as a separator,
   or in the body of a GET the app reads and the cache ignores.
6. **Method and scheme headers.** `X-HTTP-Method-Override: HEAD` or `POST` on a cached GET;
   `X-Forwarded-Scheme: http` or an odd `X-Forwarded-Port` to see whether a redirect is generated
   and stored. Busted keys only.
7. **Stored errors.** On a busted key, send an input the origin rejects (an oversized or malformed
   header) and check whether the clean client gets the error from cache. The busted key is the
   proof; the live asset is the impact you describe, never the thing you break.
8. **Deception.** As B, request `/account/bp<random>.css`, then `.js`, `.avif`, `;bp.css` and an
   encoded `?` or `#` before the suffix. Keep the variant that returns B's page and comes back HIT on
   a second request. Then fetch the same URL from the anonymous client.
9. **Normalisation.** Case, trailing slash, backslash, encoded slash and dot segments: send B's
   session to `/static/..%2Faccount` and similar, and see whether the cache files the origin's
   account page under a static key.
10. **Reach of the entry.** Fetch the poisoned busted key from a client in another region. Caches
    are often per edge; write down which edges served it.

## The check that separates a real bug from a 200 OK

A HIT proves caching and a reflection proves reflection. Only both together, seen from someone
else's client, make a bug. The finding is real when these hold:

1. **Your marker reaches a clean client.** A request with none of your poison (no header, no cookie,
   other IP) gets your marker back, on the same busted key. A HIT without the marker is the old clean
   entry.
2. **The input is unkeyed, not just reflected.** If requests with and without the header are stored
   as separate entries (`Vary` covers it, or the cache keys it), nobody else can get your version.
   That is self-reflection, which may still be XSS on its own (see `xss.md`).
3. **For deception, it is B's private data, served from cache.** The anonymous response holds B's
   marker and private fields, and it came from the cache (HIT, rising `Age`), not from a page that
   is public anyway.
4. **The stored response does harm.** A script or redirect pointing to your host, an error in place
   of a needed asset, private data. Name it. A changed canonical link on its own rarely counts.

Then stop. One poisoned busted key, seen once from the clean client, is the proof. Let it expire, or
purge it if the program gives you a way. Never poison a key real users request, and never repeat
requests to keep an entry alive.

## What triagers reject

- **A HIT with no marker in it.**
- **Reflection with no shared cache:** `Cache-Control: private` or `no-store`, `Age` always 0, or
  only your browser's cache.
- **Keyed inputs.** `Vary: X-Forwarded-Host` or `Vary: Origin` means each variant lives apart.
- **Cache denial of service.** Often out of scope, and breaking a live asset to show it breaks the
  rules. Show it on a busted key and say what the real key would do.
- **One edge sold as global.** Rate the edges you saw serve it.
- **Deception of pages with nothing private,** or of data the page shows publicly. A response
  forced to download (`Content-Disposition: attachment`) still leaks, but carries no script.
- **Deception framed as zero-click.** B has to open your link; say so.
- **Canonical or `og:url` reflection** with no script, redirect or data behind it.

## Chains that make it pay

- **Unkeyed host header → cached script `src` on your host → stored XSS for every visitor** (see
  `xss.md` and `host-header.md`).
- **Reflected or self-XSS in an unkeyed input → served from cache to everyone** (see `xss.md`).
- **Request smuggling → poison any URL, even with no unkeyed input** (see `http-smuggling.md`).
- **Deception on a page carrying tokens (API keys, CSRF tokens, session data) → account takeover**
  (see `ato.md` and `csrf.md`).
- **Cached `Access-Control-Allow-Origin` echoing your origin with credentials → cross-origin reads**
  (see `cors.md`).
- **Cached open redirect → every visitor of that path sent to you** (see `open-redirect.md`).
- **Cached per-user API answers → one user's data served to another** (see `idor.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Reflection with no shared cache, or a stored change with no harmful effect | Informative or Low |
| Stored redirect, error or broken asset, shown on a busted key, class allowed by the program | Low to Medium |
| Deception exposing one user's private data after one click | Medium to High |
| Stored script or redirect served to every visitor of a page | High |
| Deception leaking tokens that give takeover, or poisoning of a site-wide asset | High to Critical |

Rate what the clean client received and who else requests that key. Deception needs the victim to
open a link (`UI:R`); poisoning usually does not.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/622122 (a malformed `Transfer-Encoding` header let one request
  replace cached content and break core features, $9,700)
- https://hackerone.com/reports/1695604 (cache and origin disagreeing on backslashes, on CDN
  domains, $3,800)
- https://hackerone.com/reports/1096609 (web cache poisoning through the `Host` header, $2,900)
- https://hackerone.com/reports/409370 (a poisoned cached redirect that broke redirects for
  everyone, $2,500)
- https://hackerone.com/reports/591302 (a JSON API endpoint taken offline through the cache)

More in the same class:
https://hackerone.com/reports/977851,
https://hackerone.com/reports/488147,
https://hackerone.com/reports/510152,
https://hackerone.com/reports/1181946,
https://hackerone.com/reports/84601.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-cache-poison.md`, `docs/disclosed-reports/hunt-http-smuggling.md`
(two URLs, a desync used to poison a cached sign-in page), `skills/hunt-cache-poison/SKILL.md` and
`skills/triage-validation/SKILL.md`. Rewritten in our own words, cut to what the discoverer and the
validator need, and reorganised around bountyproof's two accounts, negative control first and stop
at the primitive. The skill counts a reflected value or a 2xx as proof of poisoning; here the proof
is the marker served to a second clean client, and its advice to re-poison in a loop before expiry
is dropped. The report URLs are theirs, unchanged. See `docs/credits.md`.
