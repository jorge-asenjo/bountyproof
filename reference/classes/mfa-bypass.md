# MFA / 2FA bypass

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

The second factor is rarely broken in its cryptography. What fails is the bookkeeping around it:
which step the server thinks you have passed, and when it decides to hand over a full session.

- **A two-step login.** `POST /login` followed by `/mfa`, `/2fa`, `/otp`, `/verify` or
  `/challenge`; an intermediate cookie or token (`pre_auth`, `mfa_token`, `challenge_id`); a
  response such as `{"mfa_required":true}` that the client acts on.
- **Several factors on one account.** TOTP, SMS, email code, push, WebAuthn, backup codes, and a
  "remember this device" cookie (`trusted_device`, `remember_device`, `device_token`). The account
  is as strong as the weakest option the flow will accept.
- **Session claims about the factor.** JWT claims like `amr`, `acr`, `aal`, `mfa` or
  `mfa_verified`; a session flag the server sets after the code.
- **Other places that issue sessions.** SSO callbacks, mobile and API logins, personal access
  tokens, OAuth device flow, password reset that logs you in, magic links, email-change
  confirmation, invitation acceptance.
- **Organisation-wide enforcement.** A "require 2FA for all members" setting in a team product: the
  enforcement is a second check, separate from the login.
- **Factor management.** Disable 2FA, regenerate the secret, show backup codes, change the phone,
  enroll a factor during signup.
- **White-box smells (with reachability, not alone).** The challenge checked in the login
  controller but not in the session middleware; `user_id` stored in the session before the code;
  a code compared without being marked used; an attempt counter kept per pre-MFA session, so a new
  session resets it; backup codes serialised with the user object.

## Tests

**Setup.** Account A with MFA on, a TOTP secret you hold, and SMS or email codes to a number and
address you read; you know A's password. Account B, also yours, for binding and organisation
tests. Capture one full login. Gentle rates throughout: you never need to run the keyspace, and
push prompts go only to your own device.

1. **Baseline and control.** Log in fully and note every request, the cookies before and after the
   code, and which response issues the final session. Then, with only the pre-MFA state, call an
   authenticated endpoint (`/api/me`, settings): that denial is your negative control. Record a wrong
   code's answer too.
2. **Skip the step.** With the pre-MFA cookie or token, call authenticated API routes, the
   post-login redirect target and settings pages directly. Call the final verify endpoint with the
   code missing, empty, `null`, `[]` or `true`.
3. **Every door.** For A, log in through each other path from the list above. Any one that hands
   out a full session without a code is the finding.
4. **Code handling.** Replay a code you already used (log out, log in, same code inside its
   window). Present B's valid code to A's challenge, and a code from an older challenge. Try a code
   after its window. Change the client's view of a wrong-code answer only to discover hidden
   follow-up calls; the server must still accept those calls for it to count.
5. **Attempt limit, safely.** On A's own challenge, send a bounded run of wrong codes (30 to 100 at
   a slow rate), then the correct one. If it is still accepted with no lockout, no back-off and no
   forced new code, the limit is missing. Check whether a new pre-MFA session or a resend resets the
   counter, and whether only the mobile client enforces it. Write the rate math; do not brute force.
6. **Weakest factor.** Switch method mid-flow (`method=sms` or `email` on a TOTP challenge) and
   repeat tests 4 and 5 there. An email code sent to an address you could change before MFA counts.
7. **Device trust.** Complete MFA once with "remember" on, then reuse that cookie in a fresh
   browser, after a password change, after MFA is turned off and on, and on B's login. It should
   be bound to A and die with those events.
8. **Factor changes without step-up.** From a full session, disable MFA, regenerate the secret,
   read the backup codes or change the phone without a code or password. On a fresh account,
   try to attach a factor while the email is still unconfirmed, or confirm a phone number with a
   code that was sent to another number.
9. **Recovery codes in the wrong place.** Read `/api/me` and profile responses for fields like
   `backup_codes` or `recovery_codes`, with the pre-MFA session and with a full one.
10. **Factor claims in tokens.** A pre-MFA token accepted on post-MFA endpoints is the finding;
   forging the claim is in `jwt-crypto.md`.
11. **Race.** Only after sequential replay fails: send one valid code in a small single-packet
   burst (10 to 20 requests) and count full sessions issued. See `race-condition.md`.
12. **Push and organisation enforcement.** Trigger at most a few pushes to your own phone and
   record whether the prompt shows a number to match and some context, and whether pushes are
   limited. In an org you own that requires 2FA, act through the API as B with no factor.

## The check that separates a real bug from a 200 OK

MFA findings collapse when the session used in the test was already a full one. The finding is
real when all of these hold:

1. **No valid code, post-MFA access.** Data or an action that only a completed login can reach,
   returned to a session that never presented a valid code, while the baseline pre-MFA request was
   refused.
2. **The server, not the client.** A clean request with no proxy edits to an authenticated endpoint
   works after the bypass. Rewriting a response only changes what the client draws.
3. **The token really was pre-MFA.** Confirm when the token you used was issued. A token minted
   after your own completed challenge, accepted by the API, is a valid session, not a bypass.
4. **For limits, the correct code after the run.** The correct code accepted after N wrong ones,
   plus the arithmetic: keyspace over attempts per hour per session, times the sessions you can
   open in parallel.
5. **For a race, a real double spend.** Sequential replay fails and the burst gives two sessions.
   If sequential replay already works, it is replay, not a race.

Then stop: one session on A without a code is the proof. Turn the factors back on, revoke trusted
devices and end the sessions you opened.

## What triagers reject

- **The victim's password and their already-trusted device both needed,** or physical access to the
  factor.
- **"No rate limit" after five or six attempts.** Many systems allow a few free tries before they
  lock.
- **Response manipulation with no server-side effect.**
- **A post-MFA token reported as a bypass** because the API accepted it.
- **Recovery codes shown to the logged-in user in settings.** That is the feature; codes reachable
  before the challenge are the bug.
- **Push fatigue as a behavioural claim.** Report the server-side gap (no number matching, no
  limit), not a user reaction you did not and should not test.
- **OTPs that "look patterned"** from a handful of samples.

## Chains that make it pay

- **A door that skips MFA + a known password → full takeover** (see `ato.md` and
  `auth-bypass.md`).
- **Reset that logs you in without the challenge** (see `forgot-password.md`).
- **XSS or a read-IDOR on `/api/me` exposing backup codes → MFA satisfied with one of them** (see
  `xss.md` and `idor.md`).
- **SSO or SAML login that never asks for the second factor** (see `oauth.md` and `saml.md`).
- **MFA state in a forgeable token** (see `jwt-crypto.md`).
- **Factor binding without verification → a factor the attacker holds on someone else's account**
  (see `ato.md`).
- **Sessions or device trust that survive turning MFA on** (see `session.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Factor changes without step-up from a full session; push with no number matching | Low to Medium |
| Missing attempt limit with realistic math, or a reused code accepted | Medium to High |
| Organisation-wide 2FA requirement bypassed by a member | Medium to High |
| Pre-MFA session reaching post-MFA data, or any door that skips the challenge | High |
| Bypass chained to a path that needs no password | Critical |

Most MFA bypasses assume the attacker already has the password. Say so and score it as a
precondition (usually higher attack complexity) instead of presenting it as free.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/418767 (a bypass of a required 2FA setting that let users skip
  several program restrictions, $10,000)
- https://hackerone.com/reports/665722 (an email-based MFA mode that defeated MFA from the
  victim's side, $2,500)
- https://hackerone.com/reports/1247108 (2FA skipped through the handling of the login redirect,
  $1,564)
- https://hackerone.com/reports/1050244 (2FA enforcement skipped by going straight to the
  post-login redirect)
- https://hackerone.com/reports/649533 (2FA added to an account before its email was verified)

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-mfa-bypass.md`, `skills/hunt-mfa-bypass/SKILL.md`,
`docs/disclosed-reports/hunt-brute-force.md` and `skills/triage-validation/SKILL.md`. Rewritten in
our own words, cut to what the discoverer and the validator need, and reorganised around
bountyproof's two accounts, negative control first and stop at the primitive. One claim in the
source (that response manipulation on its own is a Critical client-side MFA check) is corrected
here: it counts only when the server then accepts the session. The report URLs are theirs, unchanged. See `docs/credits.md`.
