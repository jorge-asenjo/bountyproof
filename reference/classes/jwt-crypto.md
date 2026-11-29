# JWT / token crypto

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **A token that starts with `eyJ`.** In `Authorization: Bearer`, in a cookie (`token`, `jwt`,
  `access_token`, `id_token`, `session`), in a query string (`?jwt=`, `?token=`), in `localStorage`,
  in a WebSocket handshake or a login response. Three dot-separated parts is a signed token (JWS);
  five is an encrypted one (JWE), a different problem.
- **Header fields beyond `alg` and `typ`.** `kid` (a key looked up somewhere), `jku` or `x5u` (a key
  fetched from a URL), `jwk` or `x5c` (a key carried in the token itself). Each one lets the token
  have a say in which key checks it.
- **Key material in the open.** `/.well-known/jwks.json`, `/jwks`, the `jwks_uri` of
  `/.well-known/openid-configuration`, a PEM in a JS bundle or an app. A public key is not a finding;
  it is the ingredient for the confusion test.
- **Tokens that cross a boundary.** A gateway that verifies while internal services only decode; a
  token minted by one app and honoured by another (a helpdesk, chat or docs portal behind SSO);
  magic links, invitations, resets or unsubscribe links carried as JWTs; an old API version beside
  the current one.
- **HMAC with a secret someone typed.** `HS256` in a product built from a template or tutorial, or
  self-hosted software that ships a default signing key.
- **White-box smells (with reachability, not alone).** `decode` where `verify` was meant
  (`jwt.decode(t, verify=False)`, `options={"verify_signature": False}`, `jsonwebtoken.decode`); no
  `algorithms` allowlist passed to the verifier; one key object serving both RSA and HMAC; `kid`
  joined into a file path, SQL or a command; `jku` fetched with no host allowlist; a signing secret
  with a default in config; `role` or `org_id` read from the token with no server-side lookup.

## Tests

**Setup.** Two accounts you own: A (attacker) and B (victim), in two orgs if the token carries a
tenant. Capture a fresh token for each, decode both and note the claim names and B's values
(`sub`, `email`, `user_id`, `org_id`). Pick an identity oracle: one read-only endpoint whose answer
shows whose session it is (`/me`, the profile), and write a marker (`bp-victim-<random>`) into B's
profile. Send the token as the only credential, with cookies and other auth headers stripped, so
nothing else can log the request in. Build and sign tokens with a JWT library or tool, never by
hand, and keep claim names and types exactly as the real token has them; a parse error hides the
result.

1. **Controls.** A's real token on the oracle returns A. The same token with one character of the
   signature changed must be refused, and so must an expired token of A's. Note what "refused" looks
   like here (status, body).
2. **Is the signature read at all?** Change the identity claim to B's and keep the old signature.
   Acceptance is the finding in its simplest form.
3. **`alg` set to `none`.** Empty signature, trailing dot kept; then `None`, `NONE`, `nOnE`; then the
   old signature left in place.
4. **Algorithm confusion.** For `RS256` or `ES256` tokens, get the public key (the JWKS converted to
   PEM, or recovered from two tokens signed with the same key) and sign an edited token with
   `HS256`, using the PEM bytes as the HMAC secret. Try it with and without the final newline: the
   verifier uses whatever bytes it stores. On an older Java service with `ES256`, also try a
   signature of all zero bytes.
5. **Keys chosen by the token.** Embed your own public key in `jwk` or `x5c` and sign with its private
   half. Point `jku` or `x5u` at a JWKS on your host: a fetch in your log shows the header is read,
   acceptance shows it is trusted. If only target hosts are fetched, look for an open redirect or an
   upload on them (see `open-redirect.md`).
6. **`kid`.** Traverse to a file whose content you know, such as `/dev/null`, and sign with an empty
   secret (HMAC pads short keys with zeros, so an empty key and a single zero byte give the same
   tag). Then a quote or a backslash, to see whether the lookup fails differently. Stop at a changed
   error: injection into a key query belongs to `sqli.md` and its rules.
7. **Weak secret.** Crack one of your own `HS256` tokens offline against a wordlist and the
   framework's published default keys. Offline means no traffic to the target. A secret you find is
   a live credential: sign one token as B with it, keep it out of notes and logs, and report it.
8. **Claims without forgery.** Use A's token on paths for B's org, to see whether the token's tenant
   is the only check. Present a token issued for one service or `aud` to another. Drop `exp` only
   from a token you can already sign.
9. **Every verifier.** Repeat the controls and your best variant on each host that accepts the token:
   internal and mobile APIs, the WebSocket upgrade, older versions, the third-party app behind SSO.

## The check that separates a real bug from a 200 OK

A 200 is cheap here: plenty of endpoints answer without looking at identity, and single-page apps
decode the token in the browser and draw the UI from its claims. The finding is real only when all
of these hold:

1. **The server answers as B.** The oracle, called with the forged token as the only credential,
   returns B's marker, while A's real token returns A. A page that shows B's name taken from the
   token's own payload proves nothing.
2. **The control was refused.** The broken-signature control failed while your variant passed, which
   tells you which check is missing. If the broken signature passed too, the bug is "no
   verification", simpler to explain and to fix.
3. **You never held B's credentials.** The token came from your edit and your key (or no key), not
   from anything B's session handed you.

Then stop. One read as B is the proof. If the claim you changed is a role, show one admin-only read
that exposes no other user's data, and do nothing with it. Never perform an admin action, never sign
tokens for real users, and delete any cracked secret from your environment once the report is in.

## What triagers reject

- **Readable claims.** Base64 is not encryption; your own data in a decoded payload is no leak.
- **Long expiry, no revocation on logout, `none` or `HS256` merely listed** in a header or a
  discovery document.
- **"Signature not verified" based on a browser decode.** Only the server's answer counts.
- **A forged token on an endpoint that ignores identity.** No oracle, no finding.
- **A `jku` fetch to your host with the token still refused.** At most an SSRF lead, rated under
  `ssrf.md`.
- **Secrets from docs, sample apps or an out-of-scope staging host,** or a "weak secret" with no
  forged token accepted in scope.
- **Your own token exposed to yourself:** in your storage, your URL bar, your logs.

## Chains that make it pay

- **Forge any `sub` or `email` → takeover of any account** (see `ato.md`).
- **Role or scope claim trusted → admin functions** (see `auth-bypass.md`).
- **Tenant claim trusted → reads across orgs** (see `idor.md`).
- **SSO token for a third-party app forgeable → login as anyone there,** often a helpdesk full of
  customer data.
- **`jku` or `x5u` allowlist + open redirect on an allowed host → your key trusted** (see
  `open-redirect.md`); the fetch itself may be SSRF (see `ssrf.md`).
- **`kid` reaching a path or a query** (see `lfi.md`, `sqli.md`).
- **Signing key in source, a bundle or an app → forge at will** (see `source-leak.md`, `apk.md`).
- **OIDC ID token not verified by the client** (see `oauth.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Readable claims, long expiry, no revocation | Informational or excluded |
| Expired or wrong-audience token accepted for your own identity | Low |
| `jku` or `x5u` fetch to your host, token not accepted | Low (rated as SSRF) |
| Token forged for another user (no verification, `none`, confusion, cracked secret) | High to Critical |
| Forged role or tenant, or a forgeable token at an SSO issuer many apps trust | Critical |

Forgery usually needs no victim interaction; choose `PR:N` only if you showed it without an account.
Score what the forged identity can do, as shown by the one read you made.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/3800870 (algorithm confusion on a `v1` API that never fixed which
  algorithm it expected, $1,337)
- https://hackerone.com/reports/1040786 (a crafted token got past the request-signing check of an
  upload API, $10,000)
- https://hackerone.com/reports/1103582 (an integration plugin exposed a JWT to a party that should
  not see it, $3,000)
- https://hackerone.com/reports/638635 (an SSO token for a helpdesk forgeable through a weak or shared
  secret)
- https://hackerone.com/reports/1760403 (backend services that honoured edited expiry and other
  claims)

More in the same class:
https://hackerone.com/reports/1328546.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-jwt-crypto.md` and `skills/hunt-jwt-crypto/SKILL.md`. Rewritten in our
own words, cut to what the discoverer and the validator need, and reorganised around bountyproof's
two accounts, negative control first and stop at the primitive. One claim in the source is corrected
here: an RSA public key cannot be recovered from a single token (it takes two signed with the same
key), and the TLS certificate is not where the signing key lives. The report URLs are theirs,
unchanged. See `docs/credits.md`.
