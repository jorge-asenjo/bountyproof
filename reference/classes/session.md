# Session management

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Session carriers.** Cookies such as `session`, `sid`, `JSESSIONID`, `PHPSESSID`, `connect.sid`,
  `ASP.NET_SessionId`, `.AspNetCore.Cookies`, `laravel_session`; bearer tokens; refresh tokens on
  `/auth/refresh` or `/oauth/token` with `grant_type=refresh_token`.
- **An ID set before login and kept after it,** or a server that adopts any value the client
  invents. Session IDs in URLs (`;jsessionid=`, `?sid=`) leak through `Referer`, logs and history.
- **Wide cookie scope.** `Domain=.target.example` on the session cookie, no `__Host-` prefix, and
  many subdomains, some serving user content or pointing at services nobody runs any more.
- **Lifecycle endpoints.** `/logout`, "log out of all devices", session lists, password change,
  email change, MFA on or off, removal from an organisation, account deletion.
- **Tokens that cannot be revoked.** A JWT used as the session with no `exp`, a far-off `exp` or no
  `jti`; signed client-side cookie sessions with no server store; logout that only clears the
  browser.
- **IDs with visible structure.** Hex that counts up, base64 that decodes to `user:time`, short
  values, the same prefix for every user.
- **SSO in front.** An app session that may outlive the identity provider's session.
- **White-box smells (with reachability, not alone).** A login handler with no ID regeneration
  (`session_regenerate_id(true)`, `req.session.regenerate`, `changeSessionId()` in custom auth
  code); sessions keyed by user ID; no session version bumped on password change; session or
  refresh tokens written to logs.

## Tests

**Setup.** Two accounts you own: A and B, each with a marker (`bp-sess-<random>`) in a private
field. Two browser profiles, so one session can play "the stolen copy" while the other plays "the
owner". An authenticated endpoint that returns the marker (`/api/me`, settings). Every token you
replay is one you obtained for your own accounts; never guess or use anyone else's.

1. **Baseline and control.** Request the endpoint with a valid session (record the body and the
   marker), with no cookie, and with a garbage value of the same format. If the garbage value gets
   the same body, the endpoint is not session-gated: pick another before testing anything else.
2. **Fixation.** Note the cookie before login, log in, compare. Then, where the server accepts
   unknown IDs, set a value you chose, log in in that browser, and use the value from a second
   clean client. It is fixation only if a value known before login becomes an authenticated session.
   Then find how it reaches the victim's browser: a parent-domain cookie written from a subdomain you
   control or can script, a session parameter the app reads from the URL, a header injection.
3. **Logout.** Copy the session, log out, replay the copy from a clean client and diff the body
   against the baseline.
4. **Credential and identity changes.** Log B in twice. In the owner profile change the password,
   then the email, then turn MFA on, then use "log out of all devices". After each step, replay
   the other profile's session. Apps often end the session that made the change and keep the rest.
   Remove B from an org you own and check that B's session and API tokens lose access to it.
5. **Refresh tokens.** Refresh once and compare the old and new tokens. Replay the old one. Then
   check whether the new one died after that replay, as it should when reuse is detected. Repeat
   after a password change and after logout.
6. **JWT sessions.** Decode and note `exp` and `jti`. Replay after logout and after a password
   change. Signature tampering belongs to `jwt-crypto.md`.
7. **Predictability.** Collect a few dozen fresh IDs from your own logins and anonymous visits, at
   a slow rate. Decode them and look for counters, timestamps, user IDs or duplicates. The proof is
   computing the ID of your own second session before you see it, never guessing someone else's.
8. **Cookie scope.** Read every `Set-Cookie`: `Domain`, `Path`, `Secure`, `HttpOnly`, `SameSite`
   and prefixes. Map which hosts receive the cookie. These are notes, not findings; they become
   findings through test 2 or a chain below.
9. **Leaks of session material.** Tokens in URLs, in `Referer`, in a response body, on error pages,
   or in authenticated responses a shared cache may keep (`Cache-Control`). Cache and desync tests
   can reach other users: follow `cache-poison.md` and `http-smuggling.md`.
10. **SSO logout.** Log out at the identity provider and replay the app session.

## The check that separates a real bug from a 200 OK

A 200 is the least informative answer in this class. Single-page apps, edge caches and public
routes return it to everyone. The finding is real when all of these hold:

1. **The marker, from a session that should be dead.** The replayed session (or the value you
   chose) returns the account's marker from a clean client, matching the authenticated baseline,
   while the garbage value is refused.
2. **Not a stale copy.** Repeat after a short wait, from a fresh client, with a cache-buster on
   your own request. A session can be cut on its next use rather than at
   logout, or tied to the address it came from.
3. **For fixation, the full path.** The value known before login authenticates after the victim's
   login, and you have shown how it gets into the victim's browser.
4. **For predictability, a computed hit.** From your own sessions you compute another of your own
   IDs before the server shows it to you.

Then stop: one replay is the proof. Log every test session out afterwards and revoke refresh tokens.

## What triagers reject

- **Sessions alive after logout,** and concurrent sessions. Usually excluded unless the program
  lists them.
- **Missing cookie flags on their own.** `HttpOnly` matters only next to a real XSS.
- **An ID unchanged across login** with no way to plant it in a victim's browser.
- **A long JWT lifetime** with nothing that exposes the token.
- **Entropy claims** from a handful of samples, or from a token's length alone.
- **A 200 with the app shell** instead of the account's data.
- **Single-logout gaps** between the app and the identity provider, without a theft vector.

## Chains that make it pay

- **XSS + a cookie readable by script → session theft.** With `HttpOnly`, the script can still act
  inside the page (see `xss.md`).
- **Dangling subdomain + parent-domain cookie → fixation or theft** (see `subdomain-takeover.md`).
  `SameSite` treats sibling subdomains as the same site, so it does not help here.
- **Session survives a password change + any theft → takeover the owner cannot undo** (see
  `ato.md`).
- **Authenticated responses kept by a shared cache → one user's token served to another** (see
  `cache-poison.md`).
- **Refresh tokens in logs, bundles or source → minting access tokens** (see `source-leak.md`).
- **Login CSRF or OAuth linking → the victim working inside the attacker's session** (see
  `csrf.md` and `oauth.md`).
- **Device trust or MFA state that outlives a factor change** (see `mfa-bypass.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Cookie flags, concurrent sessions, session alive after logout | Informative or Low |
| Session survives password or email change; refresh-token reuse not detected | Low to Medium (High with a theft vector shown) |
| Fixation with a working planting vector, needing the victim to log in | Medium to High |
| Session tokens exposed to other users, or IDs that can be computed | High to Critical |

Most session bugs extend what a thief can do rather than create the theft. Rate the vector you
showed, not the worst one you can imagine.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/745324 (a valid session cookie exposed to the wrong party and
  replayed into the account, $20,000)

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-session.md`, `skills/hunt-session/SKILL.md` and
`skills/triage-validation/SKILL.md`, plus one entry from `docs/disclosed-reports/hunt-ato.md`.
Rewritten in our own words, cut to what the discoverer and the validator need, and reorganised
around bountyproof's two accounts, negative control first and stop at the primitive. Two claims in
the source are corrected here: a `PHPSESSID` in a login link fixes a session only where the app
reads session IDs from the URL, which PHP refuses by default, and `SameSite=Lax` gives no protection
against sibling subdomains at all because they are the same site. The report URLs are theirs,
unchanged. See `docs/credits.md`.
