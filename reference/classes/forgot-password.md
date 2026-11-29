# Password reset / account recovery

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

For the moment it is valid, the reset token is the whole authentication. Every place it is made,
sent, shown, checked or kept alive is a candidate.

- **The recovery surface.** Paths like `/forgot-password`, `/password/reset`, `/reset?token=`,
  `/account/recover`, `/api/auth/reset/verify`, security-question pages, OTP checks for recovery.
  Parameters `email`, `username`, `phone`, `token`, `code`, `user_id`, `new_password`, `redirect`.
- **A token in the URL of a page that loads other origins.** Analytics, fonts, CDN images, chat
  widgets, links to third parties, and no `Referrer-Policy` header on the reset page.
- **A request step that says too much.** The response echoes a token, a link, a code, a full phone
  number or an internal user ID.
- **A link built from the request.** The domain in the email follows `Host`, `X-Forwarded-Host` or
  `Forwarded`, or changes between environments.
- **Short secrets.** Four- to six-digit codes by SMS or email, security questions, recovery codes.
- **Multi-step flows.** Identity, then code, then new password, each a separate request carrying
  its own identifier. The last step may trust whatever the client sends.
- **What happens after.** A reset that logs you in, skips MFA, or leaves other sessions alive.
- **White-box smells (with reachability, not alone).** Tokens derived from time, user ID or a hash
  of the email, or from a non-cryptographic random; a token lookup not scoped to the user; the
  account taken from the request body in the final step; tokens never deleted after use, never
  checked for expiry, or not revoked when a new one is issued.

## Tests

**Setup.** Two accounts you own: A (attacker) and B (victim), each with a mailbox (and phone, for
SMS codes) that you read. An out-of-band collector or HTTPS host you control for link tests. Every
reset email and code goes only to your own addresses, at a low rate.

1. **Baseline.** Reset A's password once, end to end. Record each request, the token's format and
   length, the link's domain, the lifetime the product states, and what happens to the token after
   use. Request a few more tokens for A and look for structure: a sample that small can show a
   pattern, never prove randomness.
2. **The request step.** Read the response for the token, a link, a code, a full phone number or
   user IDs. A token you can read here is takeover without the mailbox.
3. **Link poisoning.** Ask for B's reset with `Host` pointed at your collector, then with
   `X-Forwarded-Host`, `X-Host` and `Forwarded: host=` one at a time. Open B's real email and read
   the link's domain; then open it and check whether the token reaches your collector (see
   `host-header.md`).
4. **Whose token.** In the final step, use A's valid token and swap the account field for B's
   (`email`, `user_id`, `username`). Check B's password from B's side. In the request step, try to
   make B's token go to A's mailbox: a second `email` parameter, a JSON array of two addresses, a
   comma-joined list, an encoded line break followed by another address.
5. **Lifecycle.** Use a token twice. Use the first token after a second one was requested. Use one
   after the password was changed another way, after the email changed, and after the stated
   lifetime.
6. **Referer and redirects.** Open A's reset link with the browser's network panel open. List
   every cross-origin request the page makes and check whether its `Referer` carries the token.
   Check `redirect` or `next` parameters on the reset page for an open redirect that takes the
   token along (see `open-redirect.md`).
7. **Code attempts.** For short codes, on A's own reset, send a bounded run of wrong codes (30 to
   100, slowly), then the right one. Note whether a fresh request or a resend resets the counter,
   and whether only the mobile client enforces a limit. Write the rate math; never run the keyspace.
8. **Step skipping.** Call the final step directly, with an empty or missing token, or after
   changing the code step's answer in the client. A "verified" flag kept on the client is the smell.
9. **Predictable tokens.** If tokens decode to time or an ID, compute the value you expect for A's
   next request and compare it with the email before using it. On A only.
10. **Other recovery paths.** Security answers checked in the browser or returned in the page,
   answers with no attempt limit, support or chat flows that reset on a little public data.
11. **After the reset.** Does it log in without the second factor (see `mfa-bypass.md`)? Are other
   sessions ended (see `session.md`)?

## The check that separates a real bug from a 200 OK

"Password updated" in a response proves nothing until you log in with it. The finding is real when
all of these hold:

1. **B's password really changed.** You log in as B with the new password in a fresh browser, or
   A holds a valid token for B that never passed through B's mailbox.
2. **The token came through the attack path.** For poisoning, your collector logged it after the
   link was opened; reading it in B's inbox, which you own, is not the proof. For a Referer leak,
   name who receives it: a third party you cannot read is a privacy issue, while a resource you
   control on that page (or an open redirect) puts the token in your hands.
3. **It differs from a random token.** The normal flow works, a random token fails, and your
   variant is the only change.
4. **For reuse, a second real change.** The reused token set a new password again, checked by
   logging in.

Then stop: one reset of B is the proof. Put B's password back and end the sessions you opened.

## What triagers reject

- **User enumeration through different reset messages.** Usually excluded, Low at best.
- **No rate limit on sending reset emails,** or inbox flooding.
- **A link that works from another browser or IP.** Reset links are meant to open anywhere.
- **A token in the URL sent to the victim's own mailbox.**
- **A reflected `Host` in the page** while the link in the email stays pinned to the real domain.
- **Long-lived tokens, or an old token still valid after a new one,** with nothing that exposes them.
- **Password-policy complaints.**

## Chains that make it pay

- **Host-header poisoning → token at your collector → takeover** (see `host-header.md` and
  `ato.md`).
- **Write-IDOR on the account email → reset to your mailbox** (see `idor.md`).
- **Open redirect on the reset page → token carried to your host** (see `open-redirect.md`).
- **Reset page or token cached and served to someone else.** Use a cache-buster on your own key,
  never on shared paths (see `cache-poison.md`).
- **Reset that logs in without MFA → the second factor is moot** (see `mfa-bypass.md`).
- **Two requests racing for one token or one email change** (see `race-condition.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Enumeration, email flooding, long expiry on its own | Low or informative |
| Token sent to a third party you cannot read, or old tokens kept alive | Low to Medium |
| Token reuse, or a short code with no attempt limit and realistic math | Medium to High |
| Poisoned link or token leak that needs one click by the victim | High |
| Reset of any account from its identifier alone (swap, token in the response, predictable token) | Critical |

User interaction decides most ratings here: say whether the victim must open an email, and what
the attacker must already know about them.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/2443228 (account recovery that authenticated the caller too
  weakly, ending in takeover, $12,000)
- https://hackerone.com/reports/173551 (a reset token that leaked, was not bound or did not
  expire)
- https://hackerone.com/reports/1114347 (recovery steps whose logic could be bent into taking over
  the account)
- https://hackerone.com/reports/743545 (an SMS recovery code open to brute force with no attempt
  limit)
- https://hackerone.com/reports/723974 (a recovery endpoint with no throttling)

More in the same class:
https://hackerone.com/reports/685007,
https://hackerone.com/reports/1987062,
https://hackerone.com/reports/2501984,
https://hackerone.com/reports/2256548.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-forgot-password.md`, `skills/hunt-forgot-password/SKILL.md`,
`skills/hunt-ato/SKILL.md` and `skills/triage-validation/SKILL.md`, plus one entry each from
`docs/disclosed-reports/hunt-brute-force.md`, `docs/disclosed-reports/hunt-auth-bypass.md` and
`docs/disclosed-reports/hunt-ato.md`. Rewritten in our own words, cut to what the discoverer and the
validator need, and reorganised around bountyproof's two accounts, negative control first and stop
at the primitive. One claim in the source (that a reset link usable from another browser or IP is a
binding flaw) is corrected here: reset links are meant to work anywhere. The report URLs are theirs,
unchanged. See `docs/credits.md`.
