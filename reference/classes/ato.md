# Account takeover

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

Account takeover is a destination, not one bug. This card covers the factor-change, identity
binding and session-material paths; reset, MFA, OAuth and session lifecycle have their own cards
(`forgot-password.md`, `mfa-bypass.md`, `oauth.md`, `session.md`).

- **Endpoints that change an authentication factor.** Email, phone, password, username, recovery
  address, MFA, linked social identities: `PUT /api/user/email`, `/settings/phone`,
  `/account/password`, `/connect/<provider>`, `/link`. Fields such as `new_email`,
  `current_password` or `otp` that the client sends but the server may treat as optional.
- **Identity written without proof from its owner.** Passwordless signup or login by phone or email
  (`/passwordless`, `/magic`, `/otp-login`), "claim your account", invitation acceptance, accounts
  created by an admin or an import with no confirmed email, pending signups that never verified.
- **An account identifier next to a session.** `user_id`, `account_id`, `customer_id` or `email`
  inside billing, subscription, profile or recovery requests. When the object is the account itself,
  an IDOR becomes a takeover.
- **A managed identity layer.** A user pool reachable straight from the client (for AWS Cognito,
  `cognito-idp` calls with `X-Amz-Target: AWSCognitoIdentityProviderService.*` and a client ID in
  the JS bundle), social login that merges accounts by email, an `email_verified` claim the app
  never reads.
- **Session material where it should not be.** Session tokens in URLs, in another user's response,
  in support exports, logs, error pages or `Referer` headers.
- **White-box smells (with reachability, not alone).** `findOrCreate` by email after a provider
  login; an email-change handler that writes the new address before it is confirmed; a recovery
  handler that takes the account from the request body after checking a token; login by provider
  email with no check that the provider verified it.

## Tests

**Setup.** Two accounts you own: A (attacker) and B (victim), in separate browser profiles, each
with its own mailbox and phone number that you read. Put a marker (`bp-victim-<random>`) in B's
profile. Write down every way B can log in (password, provider, magic link). Repeat the key tests
once with MFA on for B. Every email, SMS or link goes only to addresses and numbers you control.

1. **Map the factor changes.** For each endpoint that changes a factor, note what it requires:
   current password, an OTP, a confirmation sent to the old address, a confirmation to the new one.
   Look for the endpoint where one of the four is skipped.
2. **Baseline.** As A, change A's email the normal way. Note which messages go out, to which
   address, and when the change takes effect: at the request or after the confirmation.
3. **Change without proof, on A.** Drop `current_password` or `otp` from the request. Set an email
   and do not confirm it. Then check whether login, reset or notifications already use the
   unconfirmed address. On its own this is hardening; it becomes takeover with a stolen session, a
   CSRF, an XSS, or when test 4 works.
4. **Whose account.** In factor-change, billing, subscription and recovery requests sent as A, swap
   or add B's identifier. Check from B's own session whether B's email or phone changed.
5. **Pre-account takeover.** As A, register with B's address and leave it unverified, or attach
   B's address to A as an unconfirmed email. Then let B sign up or log in normally (provider login,
   verification link). See whether A's password or session still opens the account B now uses.
   Try the reverse too: an account created through a provider with no password, then a password
   signup or reset with the same email.
6. **Passwordless by identifier.** Send only B's phone or email to the passwordless, magic-link or
   OTP-login endpoint. A session, a code in the response, or a password set without B's mailbox or
   phone taking part is the finding.
7. **Identity-provider attributes.** With A's own provider token, call the self-service attribute
   update to set `email` to B's address. Then log in to the app and check whether it treats A as B,
   or links A to B's record, because it keys on email. Never set an address you do not own.
8. **Social login merge.** Where the provider lets you hold an unverified email, give A's provider
   account B's address and sign in to the target. Does it merge with B's account (see `oauth.md`)?
9. **Leaked session material.** Search captured traffic, exports and error pages for the session
   cookie name. Replay B's token from a fresh client with another user agent and IP to see whether
   it is bound to anything (see `session.md`).
10. **Password change without step-up.** From B's session, change the password without the current
   one. It matters as the step that turns a short-lived stolen session into lasting control.

## The check that separates a real bug from a 200 OK

A request that returns "email updated" is not a takeover. Many apps accept the change into a
pending state and keep using the confirmed address, and a takeover reported from that response is
the classic downgrade. The finding is real when all of these hold:

1. **A ends up inside B.** From A's browser, `/me` returns B's marker, or a credential A controls
   (password, provider identity, phone, mailbox) now opens B's account in a fresh session.
2. **B did only what you state.** Count it exactly: nothing, one click on a link, signing up later.
   That count sets the rating.
3. **Seen from B's side.** Log in as B the normal way afterwards. Note whether B is locked out,
   whether both of you keep access, and whether B was warned by email (part of the report, not a
   defence).
4. **The control behaves differently.** The same chain against an account where the protective
   step was done properly (address confirmed, current password supplied) fails.

Then stop: one takeover of B is the proof. Restore B (email, password, unlinked identities) and
revoke every session and token you created. Change nothing else in B.

## What triagers reject

- **Self-only effects:** changing your own email without your password, with no way to make B do
  it.
- **Preconditions that already are the takeover:** needing B's password and an open session, or a
  device B already trusts.
- **Pre-account takeover under unlikely conditions.** If B must ignore a verification email or
  sign up through one rare path, say so; vague conditions get it closed.
- **"Could lead to ATO"** with no completed takeover of a test account.
- **A missing alert to the old address** or sessions not ended after a change, on their own.
- **A token leaked only in your own browser history** or to your own mailbox.

## Chains that make it pay

- **Write-IDOR on email or phone → reset → takeover with no interaction** (see `idor.md` and
  `forgot-password.md`).
- **XSS on the app origin + email change without re-authentication → lasting takeover.** An
  `HttpOnly` cookie does not stop it: the script calls the endpoint from inside the page (see
  `xss.md`).
- **CSRF on the email-change endpoint** with a cookie that the browser still sends (see `csrf.md`).
- **Host-header poisoning of the reset link** (see `host-header.md`).
- **OAuth code theft or a linking flow without `state`** (see `oauth.md`).
- **Session tokens served from a shared cache or captured by a desync.** Those tests can touch other
  users; follow `cache-poison.md` and `http-smuggling.md`.
- **A race on email verification** that confirms an address you do not own (see
  `race-condition.md`).
- **Password reuse past MFA** (see `mfa-bypass.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Takeover that needs B's password or an open session already | Low or informative |
| Pre-account takeover that needs B to sign up or log in later | Medium (High when the path is the normal one) |
| Takeover after one action by B: a click, a visited page, a poisoned reset link | High |
| Takeover of any account from an identifier alone, with no interaction | Critical |

User interaction and what the attacker must already know move the rating most. State both, and
how many accounts the same request would reach.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/745324 (a valid session cookie exposed to the wrong party and
  replayed into the account, $20,000)
- https://hackerone.com/reports/300305 (email verification bypassed by a race on a partner
  dashboard, leading to takeover, $15,250)
- https://hackerone.com/reports/2443228 (account recovery that authenticated the caller too
  weakly, $12,000)
- https://hackerone.com/reports/394329 (subscription parameters that acted on another user's
  account, $8,000)
- https://hackerone.com/reports/143717 (a passwordless signup that changed any user's password from
  a phone number)
- https://hackerone.com/reports/1342088 (a user-pool API misconfiguration that allowed takeover)

More in the same class:
https://hackerone.com/reports/136885,
https://hackerone.com/reports/1114347,
https://hackerone.com/reports/1679734.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-ato.md`, `skills/hunt-ato/SKILL.md` and
`skills/triage-validation/SKILL.md`, plus one entry each from
`docs/disclosed-reports/hunt-race-condition.md` and `docs/disclosed-reports/hunt-auth-bypass.md`.
Rewritten in our own words, cut to what the discoverer and the validator need, and reorganised
around bountyproof's two accounts, negative control first and stop at the primitive. One claim in
the source (that host-header reset poisoning needs no victim interaction) is corrected here: the
victim still has to open the poisoned link. The report URLs are theirs, unchanged. See
`docs/credits.md`.
