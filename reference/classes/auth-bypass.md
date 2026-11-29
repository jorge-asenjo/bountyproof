# Authentication bypass

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **More than one door into the same identity.** The branded login enforces SSO or MFA, but the
  product also answers on an API login, a mobile login, an older API version, an admin or partner
  subdomain, or a legacy protocol that takes the local password: `/xmlrpc.php` on WordPress, SOAP
  services (`*.asmx`, `*.svc`), basic-auth session endpoints on wikis and trackers, CMS JSON login
  routes. Each door has its own handler, and each handler decides on its own what to ask for.
- **Federation in front of the app.** `SAMLResponse`, `RelayState`, `/saml/acs`, `/sso/…`,
  `id_token`, an SSO plugin on a CMS, SSH certificate authorities on a code host, tokens signed by
  a shared issuer for several audiences. The integration layer trusts an assertion, token or
  certificate; the question is whether it checks issuer, audience, signature and who it was issued
  to (internals in `saml.md` and `jwt-crypto.md`).
- **Guards that decide by path.** An edge proxy or middleware blocks `/admin/*` while the app
  behind it parses the path differently: Tomcat-backed apps and `;` path parameters, routers that
  ignore case or trailing slashes, auth done only in Next.js middleware (`nextjs.md`), Spring
  security rules with wildcards (`springboot.md`). Some stacks honour `X-Original-URL` or
  `X-Rewrite-URL`, and some "internal only" checks read `X-Forwarded-For`.
- **Privileged route families.** `/api/admin/users` is guarded; `/api/admin/export`,
  `/api/admin/impersonate` or a GraphQL admin mutation added later may not be. Roles or flags
  stated by the client (`role`, `isAdmin`, `user_type` in a cookie, body, local storage or token)
  are the same smell.
- **Trust shared across contexts.** A token from staging, a sandbox, a partner portal or a
  lower-trust app accepted by the production API; a session cookie scoped to the parent domain and
  shared with subdomains of lower trust.
- **White-box smells (with reachability, not alone).** A route registered without the auth
  decorator its siblings carry; a role check only in frontend code; allow-lists of public paths
  matched with `startsWith` or a loose regex; auth applied to `GET` and not to `POST` on the same
  path; loose comparisons on password hashes, or `strcmp` on a value that can arrive as an array
  (`password[]=`) on PHP 7 and older.

## Tests

**Setup.** Accounts you own: A at the lowest role, and a privileged account (an admin of an org you
created, or the higher role the program hands out) to learn what the privileged answer looks like.
An unauthenticated client. Turn on MFA for A, and SSO enforcement where your own org allows it. Put
a unique marker (`bp-priv-<random>`) in an object only the privileged account can read. Keep the
request rate low: no credential lists, no guessing passwords of accounts you do not own.

1. **List every door.** Each endpoint that issues a session or token or returns authenticated
   data: web, API, mobile, SSO callback, legacy protocol, reset auto-login, magic link, invitation
   acceptance, impersonation. Note what each one demands (password, MFA, SSO).
2. **Baselines first.** For each privileged request, record the answer with no session, with A,
   with a garbage token of the right format, and with the privileged account. The first three are
   your negative controls; the last is the target body.
3. **Rule out the parser.** If an unauthenticated request returns a validation error, send the
   simplest well-formed body (`{}` or the minimal fields) before concluding anything. A body parser,
   sanitiser or WAF in front of the auth layer can answer first, and its 400 says nothing about
   auth.
4. **Sibling functions.** Replay each privileged action (export, delete, invite, impersonate,
   settings, reports) with no session and as A. Compare against the denial its siblings give.
5. **Alternate doors with your own account.** With A's local password, call the legacy or mobile
   login that the UI hides. A handful of requests, A only. The question is whether it returns a
   session or A's data without the MFA or SSO step that A's main login requires.
6. **Path and verb confusion against the edge block.** One variant at a time: case changes,
   trailing slash or dot, doubled slashes, encoded `%2e` and `%2f`, a `;x` path parameter
   (`/public/..;/admin`), `HEAD` or another verb, and the override headers above. Diff each body
   against the privileged baseline, not against the error.
7. **Identity stated by the client.** Change role flags in cookies and bodies, add `X-User-Id` or a
   loopback `X-Forwarded-For` to internal endpoints, alter claims in a token (signature handling in
   `jwt-crypto.md`). The server must ignore all of these.
8. **Odd types in the credential check.** On A's username only: empty password, `null`, `true`,
   an array, an object where a string is expected. A login that succeeds without A's real password
   is the finding.
9. **Tokens from elsewhere.** Present a token issued by staging, a sandbox, a partner portal or
   another client of the same issuer to the production or admin API; an assertion meant for another
   service provider (see `saml.md` and `oauth.md`). For SSH certificate trust, check whether the
   principal is bound to the identity that asked for the certificate.
10. **Recovery and device trust** are alternate doors too; test them with `forgot-password.md` and
   `mfa-bypass.md`.

## The check that separates a real bug from a 200 OK

Auth bypass reports fail on the response, not on the theory. A login page served with 200, a
single-page-app shell, a redirect body or a cached copy all look like success. The finding is real
when all of these hold:

1. **Privileged content, unprivileged caller.** The response carries the marker or the action that
   only the privileged identity can reach, and it matches the privileged baseline body, while the
   same request with no session or a garbage token still gets the denial.
2. **Only your variant changed.** Strip the bypass element (the path trick, the header, the
   alternate door) and the request is refused again. If both are accepted, the endpoint is open by
   design or your control was wrong.
3. **The state is real.** For a write, look at the object again from the privileged account. For a
   login bypass, use the issued session on an authenticated endpoint and see the right identity in
   `/me`.
4. **Not intended.** The endpoint is not documented as public, the legacy door is not a feature the
   program lists, and the role is not meant to do this in the UI or the docs.

Then stop: one privileged read or one harmless write on an object you created is the proof. Do
not browse an admin panel, do not touch real users' data, do not run credentials against any
account but your own.

## What triagers reject

- **A validation error read as "auth passed".** Layer order cannot be inferred from one response.
- **A 200 with a generic body:** the login page, the app shell, a public landing page.
- **Endpoints public by design:** health checks, API docs, public configuration with no secrets.
- **A reachable legacy endpoint with no credential behind it.** Missing rate limits on a login
  form are usually excluded and are not, by themselves, a bypass.
- **"The check is in the JavaScript"** with no request that the server wrongly accepts.
- **Username enumeration and 401-versus-403 differences** on their own.
- **Admins doing admin things,** or a feature the role's documentation already grants.
- **Default credentials tried on third-party or out-of-scope hosts.** The scope guard decides; a
  managed SaaS login is usually not the program's.

## Chains that make it pay

- **Bypass + missing object check → every tenant's data without an account** (see `idor.md`).
- **A door that skips MFA + a password the attacker already holds → login past MFA.** Prove the
  skip on A; describe where passwords come from, never test it (see `mfa-bypass.md` and `ato.md`).
- **Dangling subdomain + cookie scoped to the parent domain or trusted by the app → planted or
  stolen session** (see `subdomain-takeover.md` and `session.md`).
- **SSO plugin that does not bind the assertion → log in as any user of the site** (see
  `saml.md`).
- **Token for another audience accepted → API access with that issuer's other identities** (see
  `jwt-crypto.md` and `oauth.md`).
- **Trusted internal header → admin or internal APIs from outside** (see `host-header.md`).
- **Unauthenticated import, upload or template function → code execution** (see `file-upload.md`
  and `rce.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Authenticated page or metadata with nothing sensitive, reached without a session | Low |
| Low-privilege user reaching a privileged function or data inside their own tenant | Medium to High |
| Alternate door that skips MFA or SSO for an account whose password is known | Medium to High |
| Unauthenticated access to admin functions or to other users' data | High to Critical |
| Logging in as any user through a forged assertion, certificate or token | Critical |

Name exactly what crossed the boundary. "Full admin" from one privileged read is an overclaim; a
precondition such as a known password belongs in the vector, not in a footnote.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/136169 (an SSO plugin that let anyone authenticate to the CMS it
  protected, $10,000)
- https://hackerone.com/reports/2443228 (a weak check in account recovery that ended in takeover,
  $12,000)
- https://hackerone.com/reports/1901040 (login skipped through the way a self-hosted server
  checked SSH certificates, $10,000)
- https://hackerone.com/reports/265943 (several issues chained to extract SSO login tokens,
  $7,500)
- https://hackerone.com/reports/231460 (a production CI server that accepted any account from a
  public identity provider, leading to job execution, $15,000)
- https://hackerone.com/reports/335330 (a subdomain takeover turned into an authentication
  bypass)

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-auth-bypass.md`, `skills/hunt-auth-bypass/SKILL.md` and
`skills/triage-validation/SKILL.md`, plus one entry from `docs/disclosed-reports/hunt-cloud-misconfig.md`.
Rewritten in our own words, cut to what the discoverer and the validator need, and reorganised
around bountyproof's two accounts, negative control first and stop at the primitive. One claim in
the source (that an anonymous, unthrottled legacy login endpoint is Critical on its own) is
corrected here: it becomes a bypass only when it accepts a credential while skipping MFA or SSO.
The report URLs are theirs, unchanged. See `docs/credits.md`.
