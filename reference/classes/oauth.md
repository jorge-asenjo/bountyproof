# OAuth / OIDC

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **The flow is visible.** Paths like `/oauth/authorize`, `/oauth/token`, `/connect/authorize`,
  `/auth/callback`, `/oauth/callback`, `/login/oauth`, `/sso/…`; parameters `client_id`,
  `redirect_uri`, `response_type`, `scope`, `state`, `nonce`, `code`, `code_challenge`; a `Location`
  header that points at an identity provider; `Set-Cookie: oauth_state=…`.
- **Discovery documents.** `/.well-known/openid-configuration` or
  `/.well-known/oauth-authorization-server` answers. Read it: `registration_endpoint` (dynamic client
  registration), `response_types_supported` (does it still offer `token`?),
  `code_challenge_methods_supported` (is `plain` there?), `request_uri_parameter_supported`.
- **"Sign in with…" buttons, or "connect your account" features.** Social login and account linking
  are two different flows with two different bugs; note which one you see.
- **Implicit or hybrid flow.** `response_type=token` or `id_token` puts credentials in the URL
  fragment, where page scripts, `postMessage` handlers and redirects can carry them away.
- **The target is the identity provider.** Then the client registration, the consent screen, scope
  handling and the token endpoint are in play, not just one app's callback.
- **Mobile and desktop clients.** Custom URL schemes, `intent://` links, app links, deep links that
  open a webview, and client secrets shipped inside the app (see `apk.md`).
- **White-box smells.** `redirect_uri` checked with `startsWith`, `includes`, a regex or a host-only
  comparison; `state` generated but never compared on the callback; the ID token decoded without
  checking signature, `iss`, `aud` or `nonce`; accounts keyed on `sub` alone across several
  providers; a callback that logs in by email from the provider without checking that it is verified.

## Tests

**Setup.** Two accounts you own: A (attacker) and B (victim), each with its own login at the
provider. A callback receiver you control (your own HTTPS host or an OOB collector) that logs the
full URL, including the fragment if a page script forwards it. A real browser for every navigation
step: the server accepting a URL is only half of the story.

1. **Write the flow down.** Each request of a full login, with its parameters. Note the registered
   `redirect_uri` exactly, whether `state` and PKCE are present, and the response type.
2. **Negative control.** Send the registered `redirect_uri` unchanged, then one obviously foreign
   host. Record both answers: that tells you what "rejected" looks like here.
3. **`redirect_uri` relaxations,** one at a time against the registered value: extra path,
   `../` segments, a subdomain you could own, a suffix that turns the host into yours
   (`app.target.example.attacker.example`), userinfo (`app.target.example@attacker.example`),
   encoded slashes and backslashes, a second `redirect_uri` parameter, a different scheme or port,
   and an open redirect on an allowed host. For every one the server accepts, follow it in the
   browser and see which host the code actually reaches.
4. **`state`.** Drop it, change it, replay one from another session. Only a forged or missing value
   being accepted proves the binding is absent.
5. **Login CSRF and account linking.** Start a link or login flow as A, stop before the callback,
   and hand the callback URL to B's browser. Then check whose provider identity ended up bound to
   whose account.
6. **Token endpoint.** Redeem the same code twice; leave out `code_verifier` or downgrade to
   `plain`; ask for a wider `scope` on refresh; replay a refresh token after rotation; present a
   token issued to one client to another client's API (audience check).
7. **ID token.** Change `alg` to `none`, alter `sub` or `email` with a broken signature, swap `aud`
   for another client, drop `nonce`. Any acceptance is the finding.
8. **Leaks on the callback page.** With a real code or token in the URL, list every request the
   callback page makes (analytics, images, CDN, share widgets) and check the `Referer`. Read the page
   scripts for `location.hash` passed on, and `postMessage` sent with `*` as target.
9. **Pre-account takeover.** As A, sign up through the provider with an email that belongs to B and
   isn't verified there, or by password with B's email. Then let B sign in the normal way and see
   whether the accounts merge.
10. **Dynamic registration.** If `registration_endpoint` is open, register a client with your own
   `redirect_uri` and check what the consent screen tells the user. Never send that link to anyone
   but B.

## The check that separates a real bug from a 200 OK

OAuth bugs look real long before they are. The server accepting a strange `redirect_uri`, a 302 to
your host, or a missing `state` are each only one gate. The finding is real when the whole flow
completes against your own two accounts:

1. **The credential lands with you.** Your receiver logs a valid `code` or token that belongs to B's
   session, after a navigation in a real browser. A server that accepts the URL while the browser
   stays on the legitimate host is not a leak. Userinfo and fragments are where this goes wrong
   most often: `@` after the first `/` is part of the path, and a `#…` suffix is not sent to the
   network.
2. **You redeem it.** You exchange the code (or use the token) and get into B's account or B's data
   from A's side. A code that can't be exchanged, because PKCE, client authentication or a short
   expiry stops you, is not takeover.
3. **For CSRF and linking, the binding sticks.** After the forced callback, logging in with A's
   provider identity lands in B's account (or the reverse), and a forged `state` was accepted while
   the legitimate one was not required.

Then stop: one takeover of your own test account is the proof. Unlink the identities and revoke the
tokens afterwards.

## What triagers reject

- **"redirect_uri accepts my path"** with no token or code shown arriving at your host.
- **An open redirect on the provider or the app** with no credential in the flow to carry.
- **Missing `state`** on a flow where forcing a login has no sensitive effect (logging B into A's
  empty account, with nothing B would then save there).
- **Flows already guarded by PKCE and client authentication** where the bypass needs an
  intercepted code you cannot get.
- **Fragment tricks that never leave the browser,** and redirects that drop the credential on the
  way out.
- **"ATO" with no completed takeover** of a test account. Reachability of the flow, written up as
  takeover, is a classic downgrade.
- **Scenarios needing B to do more than click a link:** approve a strange consent screen for an
  unknown app, install something, or be on your network. Say what B must do; the rating follows.
- **Long-lived or non-rotating refresh tokens** on their own, with nothing that exposes them.
- **Client IDs and public client configuration** in JS or apps. They are public by design; only a
  real confidential secret with demonstrated use counts.

## Chains that make it pay

- **Open redirect on an allowed host → code or token to you → takeover.** The exact-match check
  passes because the redirect lives on the registered host. In the implicit flow the fragment
  travels with the redirect, so the token follows (see `open-redirect.md`).
- **Wildcard subdomain in `redirect_uri` + a dangling subdomain → takeover at scale.** Claim the
  subdomain, receive codes there (see `subdomain-takeover.md`).
- **XSS on the callback origin → read `state` or the fragment → forged callback.** Any script on that
  origin owns the flow (see `xss.md`).
- **Account linking without `state` → A's provider identity bound to B's account → permanent login
  as B.**
- **OAuth path that skips a control → verified or privileged state the normal signup forbids**
  (email verification, team permission, plan restriction; see `auth-bypass.md`).
- **Server-side fetches in the flow (discovery, JWKS, `request_uri`, logo) → SSRF before login**
  (see `ssrf.md`).
- **SAML behind the provider → signature wrapping → token for another identity** (see `saml.md`).
- **ID token not verified → `sub` or `email` of your choice** (see `jwt-crypto.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Missing `state` or PKCE, refresh token not rotated, with no credential shown leaving | Low or informative |
| Login CSRF that logs the victim into the attacker's account, with a real effect | Low to Medium |
| `state` leaked, or a code leaked that you cannot redeem | Low to Medium |
| Code or token theft redeemed into the victim's account after one click | High to Critical |
| Account linking or pre-account takeover that gives lasting access | High to Critical |
| A flaw at the identity provider that affects every client app | Critical |

User interaction is almost always required (`UI:R`); say exactly what the victim does. The rating
follows what the attacker holds at the end, not the clever URL.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/1861974 (path traversal in `redirect_uri` sending the code to the
  attacker, $2,000)
- https://hackerone.com/reports/1567186 (codes and access tokens stolen through `postMessage` in the
  redirect flow)
- https://hackerone.com/reports/398799 (blind SSRF in an authorization controller's token endpoint,
  $4,000)
- https://hackerone.com/reports/922456 (email verification bypassed through the OAuth flow, $3,000)
- https://hackerone.com/reports/740989 (staff with no access to an app getting into it through a
  misconfigured OAuth setup)

More in the same class:
https://hackerone.com/reports/294911,
https://hackerone.com/reports/65825,
https://hackerone.com/reports/392106,
https://hackerone.com/reports/202781,
https://hackerone.com/reports/434763,
https://hackerone.com/reports/905607,
https://hackerone.com/reports/397497,
https://hackerone.com/reports/3489490,
https://hackerone.com/reports/821896,
https://hackerone.com/reports/110293,
https://hackerone.com/reports/861940,
https://hackerone.com/reports/168116,
https://hackerone.com/reports/168538,
https://hackerone.com/reports/3734676,
https://hackerone.com/reports/488269,
https://hackerone.com/reports/3423013,
https://hackerone.com/reports/46485.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-oauth.md` and `skills/hunt-oauth/SKILL.md`. Rewritten in our own words,
cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. One claim in the source (that browsers
drop the fragment on a cross-origin redirect) is corrected here. The report URLs are theirs,
unchanged. See `docs/credits.md`.
