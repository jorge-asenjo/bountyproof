# CSRF

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **The session rides on a cookie.** State changes authenticated only by a cookie the browser
  attaches by itself. Read the real `Set-Cookie`: `SameSite=None` goes on every cross-site request;
  no attribute means Lax in Chromium-based browsers but no restriction by default in Firefox and
  Safari; `Domain=.target.example` shares the cookie with every subdomain.
- **No token, or one that may not be checked.** Form fields `csrf_token`, `authenticity_token`,
  `_token`, `csrfmiddlewaretoken`; headers `X-CSRF-Token` or `X-XSRF-TOKEN` mirrored from an
  `XSRF-TOKEN` cookie (double submit); a token that stays the same across sessions or users.
- **Endpoints that take what a form can send.** JSON APIs that also parse `text/plain` or
  form-encoded bodies; mutations reachable with GET (GraphQL `?query=mutation…` included); method
  overrides (`_method`, `X-HTTP-Method-Override`).
- **Defences keyed on headers.** Behaviour that changes when `Origin` or `Referer` is missing,
  `null` or a lookalike of the target.
- **Actions worth forging.** Email, phone or password change without the current password; MFA off;
  a new SSH key, API token, OAuth app or webhook URL; payout details; invitations and roles; account
  linking callbacks (`/connect/<provider>/callback`); the login form itself; WebSocket handshakes on
  cookies; mobile deep links that act on their own.
- **White-box smells (with reachability, not alone).** Protection switched off for `/api/*` or one
  route (`@csrf_exempt`, `skip_before_action :verify_authenticity_token`,
  `protect_from_forgery except:`); a token checked only when present; a check that runs for POST but
  not for the overridden method; a router that protects the raw path and dispatches the normalised
  one.

## Tests

**Setup.** Two accounts you own: A (attacker) and B (victim). B is signed in on a current Chromium
browser with default settings; keep Firefox or Safari for a second run. A hosts the PoC page on a
site of its own (`attacker.example`), cross-site to the target. Pick one sensitive action and the
field where its effect will show in B's account. Capture B's legitimate request once.

1. **Baseline.** Replay B's legitimate request in a proxy: it works. Replay it with the token
   replaced by garbage: it should fail. That failure is your control.
2. **Token checks.** Remove the token field, send it empty, put A's token in B's request, use a token
   from a logged-out page, and an old token after a new one was issued. A proxy replay that passes
   is a lead, not yet CSRF.
3. **Body type.** For JSON endpoints, try form-encoded and `multipart/form-data`, then `text/plain`
   with a body that still parses as JSON: a form input whose name holds the JSON and whose value
   closes it, so the `=` the browser inserts lands inside a dummy string. If only
   `application/json` is accepted, a form cannot reach the endpoint and the question moves to
   `cors.md`.
4. **Method.** The same action as a GET, and through `_method` or an override header.
5. **Header checks.** In the proxy, drop `Referer`, drop `Origin`, send `Origin: null`, and send a
   host of yours whose name contains the target's. That maps what the check accepts, nothing more:
   the victim's browser writes those headers itself. Reproduce every accepted case from a real page:
   `<meta name="referrer" content="no-referrer">` for a missing `Referer`, a sandboxed iframe for
   `Origin: null`, a host you own for the lookalike.
6. **SameSite.** Under Lax, only top-level navigations carry the cookie (a link, `window.location`,
   a GET form); `<img>`, `fetch` and iframes don't. Chromium also sends a cookie that has no
   attribute on a top-level cross-site POST during the first two minutes after it was set; if the PoC
   works only that way, say so. Under Strict, only a same-site origin helps: a subdomain you
   legitimately control, never one that belongs to someone else.
7. **Double submit.** If the token is compared with a cookie, check whether a sibling subdomain or a
   header injection lets you set that cookie to the value you also put in the form.
8. **Login and linking.** Sign B's browser into A's account with a forged login form, and finish a
   connect callback carrying A's code in B's browser (see `oauth.md`).
9. **PoC.** One auto-submitting form, top-level, on A's site, with only the fields the action needs.
   B opens it. Nothing else.

## The check that separates a real bug from a 200 OK

A proxy replay carries your cookie because you put it there; it says nothing about what a browser
will send. The finding is real only when all of these hold:

1. **A browser did it.** B, signed in, opened A's page on another site, and B's account changed.
   Check the result from B's side (the new email, the added key), not the response the PoC received.
2. **The cookie was the only credential.** The request carried no bearer token, custom header or
   secret from B's page that A could not produce. If the action needs `Authorization`, it is not
   CSRF.
3. **The action matters and asked for nothing more.** No current password, no one-time code, no
   confirmation step, and it is not logout, search or a preference.
4. **The browser is named.** Give the browser and version and quote the cookie's `SameSite`. If it
   works in one browser only, say which.

Then stop. One action on B's account is the proof. Undo it (email back, key removed, app unlinked)
and never send the PoC link to anyone but B.

## What triagers reject

- **Low-value actions:** logout, language, theme, newsletter, add to cart, follow.
- **"No CSRF token"** with no working PoC page, or a proxy replay offered as proof.
- **Bearer-token APIs.** The browser does not attach the header.
- **PoCs that SameSite stops:** a cross-site POST against a Lax cookie, an `<img>` GET against Lax.
- **Login CSRF with nothing to show:** B lands in A's empty account and nothing B does there matters.
- **Actions that need a secret** the attacker can't have: the current password, a one-time code, an
  unguessable ID in the URL.
- **Spoofed headers** sent from curl instead of a page.

## Chains that make it pay

- **Email change → password reset → takeover** (see `ato.md`).
- **OAuth app or social login connected to B's account → lasting access** (see `oauth.md`).
- **Login CSRF + self-XSS in A's account → script running in B's browser** (see `xss.md`).
- **XSS anywhere same-site → every CSRF defence gone** (see `xss.md`).
- **Subdomain takeover → same-site requests, and cookies set for double submit** (see
  `subdomain-takeover.md`).
- **CORS read of the token → the protected action forged** (see `cors.md`).
- **Cookie-authenticated WebSocket with no origin check → actions and reads over the socket** (see
  `websocket.md`).
- **Webhook or callback URL changed → the victim's events sent to A** (see `ssrf.md` when the server
  fetches it).
- **Mobile deep link that acts on its own** (see `apk.md`).
- **GraphQL mutation over GET** (see `graphql.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Logout, preferences, follow, cart | Low or informative |
| Login CSRF with a real effect | Low to Medium |
| A sensitive setting, content or integration changed in the victim's account | Medium |
| Email, password or MFA change, or account linking, ending in takeover | High |
| An admin's browser made to change roles or org settings, or money moved | High |

The victim has to open a page (`UI:R`). The rating follows the action's value, not the missing
token.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/1497169 (a path traversal took requests past the token check of an
  enterprise server's management console, $10,000)
- https://hackerone.com/reports/450796 (cross-site script inclusion exposed email addresses and
  allowed posting as the victim, $3,500)
- https://hackerone.com/reports/170552 (an integration setup flow with no CSRF protection, $2,500)
- https://hackerone.com/reports/583987 (a mobile deep link that made the app perform a follow,
  $1,540)

More in the same class:
https://hackerone.com/reports/805073,
https://hackerone.com/reports/1493437,
https://hackerone.com/reports/1543234,
https://hackerone.com/reports/103787,
https://hackerone.com/reports/1923672,
https://hackerone.com/reports/47472,
https://hackerone.com/reports/994504,
https://hackerone.com/reports/1087436,
https://hackerone.com/reports/624645,
https://hackerone.com/reports/15412,
https://hackerone.com/reports/1727221,
https://hackerone.com/reports/807924,
https://hackerone.com/reports/463330,
https://hackerone.com/reports/442901.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-csrf.md` and `skills/hunt-csrf/SKILL.md`. Rewritten in our own words,
cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. Three claims in the sources are
corrected here: an `<img>` request does not carry a Lax cookie (only top-level navigations do),
Firefox and Safari do not default to Lax, and an `Origin` value typed into a raw HTTP client proves
nothing, because the victim's browser writes that header itself. The report URLs are theirs,
unchanged. See `docs/credits.md`.
