# Open redirect

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **A destination in a parameter.** `next`, `url`, `redirect`, `redirect_url`, `return`,
  `returnTo`, `return_to`, `continue`, `dest`, `destination`, `go`, `goto`, `forward`, `target`,
  `redir`, `back`, `callback`, `success_url`, `cancel_url`, `checkout_url`, `RelayState`, `service`.
- **Routes built to send you elsewhere.** `/login`, `/logout`, `/sso`, `/out`, `/away`, `/link`,
  `/r/`, `/click`, email and notification trackers, payment return pages, language switchers that
  send you back where you were.
- **Response markers.** A 30x whose `Location` holds your input; a `Refresh` header;
  `<meta http-equiv="refresh">`; a JSON field (`redirect_url`, `next`) that the front end navigates
  to.
- **Client-side sinks.** `location.hash`, `location.search`, `URLSearchParams`, `document.referrer`
  or a `postMessage` payload flowing into `location.href`, `location.assign`, `location.replace` or
  `window.open`.
- **A reason it would pay.** OAuth or SAML on the same host, a server-side fetcher with a domain
  allowlist, a `jku` allowlist, tokens carried in URLs. Without one of these, the bug is usually
  worth nothing.
- **White-box smells (with reachability, not alone).** Validation with `startsWith("/")` (it passes
  `//host` and `/\host`), `includes` or `endsWith` on the raw string, a regex on the host, or a
  server-side URL parser whose idea of the host differs from the browser's.

## Tests

**Setup.** A receiver you control (`attacker.example`) that logs the full request URL and, through
a small script on its page, the fragment. A real browser for every check: server responses alone
mislead here. Your own accounts only, with B for any chain. Values below are protocol-relative; add
a scheme when the check insists on one.

1. **Baseline.** Send the legitimate value (usually a relative path), then an absolute URL to your
   receiver. Note what a rejection looks like: a fallback to the home page, an error, the value
   dropped.
2. **Bypass shapes, one at a time.** `//attacker.example`; `/\attacker.example` and
   `\/attacker.example` (browsers read a backslash as a slash in web URLs, on every OS);
   `//target.example@attacker.example`; `//target.example.attacker.example`;
   `//attacker.example#target.example` and `//attacker.example?target.example` for checks that only
   look at the end or for a substring; single and double encoding of the slashes; a leading tab,
   newline or space, which browsers strip and a server check may not. Stop at the first one that
   lands.
3. **Follow it.** Open each accepted value in the browser and read the final URL in your receiver. A
   `Location` the browser refuses or rewrites is not a redirect.
4. **Client-side redirects.** For DOM sinks, put the value in the query and in the fragment. Try
   `javascript:` only here: a `Location` header never runs it, and current browsers block top-level
   navigation to `data:` URLs.
5. **OAuth chain.** If the redirector sits on a host or path that the provider's `redirect_uri` check
   accepts, build an authorization URL whose `redirect_uri` is the redirector aimed at your receiver,
   sign in as B, and see whether the code or token reaches your log (see `oauth.md`).
6. **SAML chain.** Put your receiver in `RelayState` or the return URL of an SSO login as B and see
   what travels with the browser (see `saml.md`).
7. **Server-side fetchers.** Where a webhook, URL preview, import or PDF renderer only accepts the
   target's domain, give it the redirector aimed at your OOB host. Aim it at nothing else: internal
   addresses are an SSRF test with its own rules (see `ssrf.md`).
8. **Tokens in URLs.** If a page that receives a token in its URL (reset, magic link, invitation)
   also honours `next`, check whether the token reaches your receiver in the URL or the `Referer`
   (see `forgot-password.md`).

## The check that separates a real bug from a 200 OK

A reflected value in a header or a body is not a redirect, and a redirect with nothing behind it is
rarely a finding. It is real only when these hold:

1. **The browser ends at your receiver** after opening a URL on the target, and your log shows the
   visit.
2. **A link is all it takes.** The value travels in a URL the victim can be sent. A redirect driven
   by a POST body, a cookie or a header such as `X-Forwarded-Host` is another bug (see
   `host-header.md`).
3. **For a chain, the credential arrives and works.** Your receiver logs B's code, token or
   assertion, and you redeem it into B's account. Fragments are not lost on the way: when a
   `Location` has no fragment of its own, the browser keeps the original one, so an implicit-flow
   token follows the redirect. A `Location` with its own fragment replaces it.

Then stop. One redirect to your receiver, or one redeemed credential of B's, is the proof. Revoke
the tokens and sign B out afterwards.

## What triagers reject

- **A redirect with nothing behind it.** Most programs list open redirect as out of scope unless
  chained.
- **Redirects after login or logout** offered as phishing on their own.
- **Values the attacker can't put in a link:** POST bodies, headers, cookies.
- **A warning page** ("you are leaving this site") or a signed redirect link the feature is meant to
  produce.
- **Click trackers and link services** whose job is to redirect anywhere.
- **`javascript:` in a `Location` header** sold as XSS.
- **Accepted by the server, refused by the browser.**
- **Redirects to a host on the target** that you don't control.

## Chains that make it pay

- **Redirector on an allowed host → OAuth code or token to you → takeover** (see `oauth.md`,
  `ato.md`).
- **`RelayState` or SSO return URL → assertion or session off-site** (see `saml.md`).
- **Domain allowlist on a server-side fetch → your host, then internal reach** (see `ssrf.md`).
- **DOM redirect that takes `javascript:` → script on the target origin** (see `xss.md`).
- **`jku` allowlist + redirect → your signing key trusted** (see `jwt-crypto.md`).
- **Token in the URL + redirect → the token in your log** (see `forgot-password.md`, `session.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Redirect alone, including after login or logout | Low or informative (often excluded) |
| Redirect that makes a server-side fetcher reach your host | Low; more only with internal reach proven under `ssrf.md` |
| DOM redirect that runs `javascript:` | Medium to High, rated as XSS |
| Redirect that hands you a token from a URL | Medium to High |
| Redirect inside an OAuth or SAML flow, credential redeemed | High to Critical |

The rating belongs to the chain. With no credential or fetch at the end, expect Low or a close as
informative, and check the program's exclusions before writing.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/1923672 (weak URL validation in an SSO flow let an access token leak,
  $2,450)
- https://hackerone.com/reports/2101076 (`RelayState` or return URL validation that sent the signed-in
  flow to an outside endpoint)

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-open-redirect.md` and `skills/hunt-open-redirect/SKILL.md`; the class
file cites no reports, so the two URLs come from `docs/disclosed-reports/hunt-saml.md`, which files
them under SSO return-URL redirects. Rewritten in our own words, cut to what the discoverer and the
validator need, and reorganised around bountyproof's two accounts, negative control first and stop
at the primitive. Two claims in the source are corrected here: the backslash trick is not specific
to Windows, since browsers treat a backslash as a slash in web URLs, and `data:` URLs no longer work
as top-level redirect targets. The report URLs are theirs, unchanged. See `docs/credits.md`.
