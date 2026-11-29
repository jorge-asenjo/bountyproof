# CORS

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **The response names an origin.** `Access-Control-Allow-Origin` that echoes whatever `Origin` you
  send, together with `Access-Control-Allow-Credentials: true`. `Vary: Origin` hints that the value
  is computed per request.
- **Authenticated reads worth stealing.** Endpoints that answer with the session's own data:
  `/api/me`, `/api/user`, `/account`, `/settings`, and anything that returns API keys, tokens, CSRF
  tokens, addresses, balances or messages.
- **A front end and an API on different hosts.** `app.` calling `api.`, partner widgets, embedded
  dashboards, mobile web views. Someone had to write an allowlist, and allowlists are where the
  mistakes live.
- **Allowlists built from strings.** Answers that differ between your origin, a lookalike of the
  target and `null`; a trusted origin on plain `http` next to the `https` one.
- **Cookies that travel cross-site.** A session cookie marked `SameSite=None`. Without it, a
  credentialed read from a foreign site carries no session in Chromium, and the bug shrinks to
  same-site origins.
- **White-box smells (with reachability, not alone).** The request's `Origin` copied into the
  response (`add_header Access-Control-Allow-Origin $http_origin`, `origin: true` or an origin
  callback that always allows, next to `credentials: true`); `allowedOriginPatterns("*")` with
  `allowCredentials(true)`; checks written with `endsWith`, `includes`, `startsWith` or a regex;
  `null` in the allowlist "for local files".

## Tests

**Setup.** B, an account you own, signed in on a current Chromium browser with default settings,
with a marker (`bp-victim-<random>`) in B's profile. A page you control on another site
(`attacker.example`) that runs the PoC and prints what it read on the page itself. A short list of
authenticated GET endpoints that return B's private data. Origins below are written without their
scheme; send them with the scheme the target uses.

1. **Baseline.** Send the request with no `Origin`, then with the app's own front-end origin. Record
   `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials` and `Vary`. That is what
   "allowed" looks like here.
2. **Foreign origin.** `Origin` set to `attacker.example`. Your origin reflected with credentials
   allowed is the lead.
3. **`null`.** `Origin: null`, which sandboxed iframes, `data:` documents and some cross-origin
   redirects produce.
4. **Allowlist flaws, one per shape.** A name that ends in the target's without a dot before it
   (`attackertarget.example`); the target followed by your domain
   (`target.example.attacker.example`) for checks that miss the end anchor or only match a prefix;
   the trusted host on plain `http`; a sibling subdomain, only meaningful if you can lawfully control
   one. Match each payload to the flaw you suspect, and only report origins you can actually hold.
5. **Preflight.** `OPTIONS` with `Access-Control-Request-Method: PUT` (or `DELETE`) and a custom
   header in `Access-Control-Request-Headers`. If your origin gets that method and header back with
   credentials allowed, send the real request next, against B's own data only.
6. **Cookie check.** Read the session cookie's `SameSite`. With `None`, a cross-site PoC can work.
   With Lax or no attribute, test from a same-site origin you control, or stop.
7. **Browser PoC.** On your page, `fetch` the endpoint with `credentials: "include"` and write the
   body into the page. For `null`, run the same `fetch` inside an iframe with
   `sandbox="allow-scripts"` and hand the result to the parent with `postMessage`. Don't send the
   body anywhere else; if you need an out-of-band signal, send only the marker.
8. **Wildcard.** A credentialed `fetch` from your page never gets to read a response that says
   `*`. So `*` is a finding only where the data needs no session to be private, such as an internal
   API that answers anyone on the victim's network. The request itself still reaches the server, so
   side effects of simple requests are a question for `csrf.md`.

## The check that separates a real bug from a 200 OK

curl and proxies don't enforce CORS, so headers seen there are half the story. The finding is real
only when all of these hold:

1. **The browser let the page read it.** B, signed in, opened your page, and the page shows B's
   marker taken from the target's response. A `TypeError` or an opaque response means the browser
   refused, whatever the proxy showed.
2. **The cookie travelled.** The same PoC with B signed out does not show the marker. If both runs
   look alike, you are reading the anonymous version.
3. **The data is worth something.** PII, private content, tokens, keys. Not `/health`, not public
   profile fields.
4. **The origin is one an attacker can hold.** A domain anyone can register, `null` from a sandbox,
   or a subdomain you showed you control. A trusted plain-`http` origin needs a network position; say
   so.

Then stop. One read of B's data, shown on your own page, is the proof. No other users, no bulk
reads, nothing kept outside your notes.

## What triagers reject

- **`*` on public or anonymous data.**
- **Reflection without `Access-Control-Allow-Credentials: true`,** or credentials allowed only for
  origins you can't hold.
- **curl or scanner output** with no browser read behind it.
- **Bearer-token APIs.** The browser won't attach the `Authorization` header to the attacker's
  request.
- **A PoC that reads the signed-out version** because the cookie is Lax.
- **Trusted subdomains reflected** with no subdomain under your control.
- **Responses with nothing in them:** version, health, feature flags, public profile.
- **Origins no browser sends,** such as encoded or control characters written by hand.

## Chains that make it pay

- **Read the CSRF token → forge the protected action** (see `csrf.md`).
- **Read API keys, session tokens or reset links → takeover** (see `ato.md`).
- **Subdomain takeover on a trusted origin → host the PoC there** (see `subdomain-takeover.md`).
- **XSS on a trusted origin → credentialed reads of the API** (see `xss.md`).
- **Preflight that allows any method and header → cross-origin writes** on JSON APIs a form cannot
  reach (see `csrf.md`).
- **Reflected origin cached without `Vary: Origin` → wrong headers served to other users.** Test
  only with a cache-buster on your own key (see `cache-poison.md`).
- **Loose origin checks in `postMessage` handlers** are the DOM sibling of this bug (see `xss.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| `*` on public data, reflection without credentials | Informational |
| Credentialed read of non-sensitive data | Low |
| Credentialed read of PII or private content, shown in a browser | Medium to High |
| Credentialed read of tokens, keys or CSRF tokens that lead to takeover | High |
| A read that needs a subdomain takeover or an XSS you proved | High (rated on the chain) |

The victim has to open a page (`UI:R`). Raise attack complexity when the origin needs a network
position or a subdomain the attacker must take first.

## Public reports

None in the reference library's verified set for this class. The patterns come from its
methodology notes, not from cited disclosures.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-cors.md` and `skills/hunt-cors/SKILL.md`. Rewritten in our own words,
cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. Two claims in the source are corrected
here: a pattern with an escaped dot and an end anchor does not match
`target.example.attacker.example`, and a `text/plain` POST that skips the preflight is a CSRF
write, not a CORS read. See `docs/credits.md`.
