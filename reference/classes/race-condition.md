# Race conditions

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **A limit that is read, then written.** Once per user, N per day, balance covers the amount, code
  not yet used, invitation still open, vote not yet cast, seat still free. Paths such as `/redeem`,
  `/apply-coupon`, `/claim`, `/withdraw`, `/transfer`, `/vote`, `/like`, `/invite/accept`,
  `/activate`, `/confirm`, `/trial`, `/api-keys`, and any creation endpoint under a quota.
- **Verification in two steps.** Register then confirm, change email then confirm, reset token
  issued then used, a one-time code checked against an attempt counter (see `mfa-bypass.md`). Each
  step reads a state that the previous one is still writing.
- **The check exists, so timing is the question.** A sequential second try returns "already
  redeemed", "limit reached" or a unique-constraint error. That message tells you a check runs; it
  says nothing about whether it holds under concurrent requests.
- **UI tells.** Buttons that disable themselves after one click, optimistic updates that mark
  something used before the server answers, a spinner that hides a slow write.
- **Response markers.** `X-RateLimit-*` counters that lag behind the requests; `202 Accepted` with a
  `job_id` on an action that carries value (eligibility checked now, applied later by a worker).
- **Stack hints.** HTTP/2 offered by the edge (ALPN `h2`) makes single-packet sending possible.
  ORMs that load a row and save it later, counters kept in a cache with separate get and set,
  one service that checks eligibility while another applies it, queues without idempotency keys.
- **White-box smells (with reachability, not alone).** `if (!coupon.used) { …; coupon.used = true;
  save() }`; a `find` followed by an `update` with no `SELECT … FOR UPDATE`, `with_lock`,
  `select_for_update`, conditional `UPDATE … WHERE used = false` or unique constraint; a counter
  incremented in application code; an idempotency key the client may leave out.

## Tests

**Setup.** Two accounts you own, A and B. The single-use object is yours: a code issued to you, a
promotion created in a merchant account you control, the lowest-value gift card. A client that
sends requests in sync: the single-packet technique over HTTP/2 (one packet carries roughly twenty
to thirty small requests) or last-byte synchronisation over HTTP/1.1. Keep every burst small, from
2 to about 20 requests, for a few rounds, never sustained. Write down the state before each round:
balance, use count, number of objects.

1. **Sequential baseline.** Do the action twice, one request after the other. The second should be
   refused. If it succeeds, the bug is not a race: take it to `business-logic.md`. A refused second
   request is your negative control.
2. **Look at the window.** Time one request alone, then two sent together. If the second one always
   takes about twice as long, something serialises them. A lock on the session is a common cause
   (PHP's default session handler holds one per session for the whole request), so try two separate
   sessions of A instead of one.
3. **Identical copies.** Send N copies of the same redeem, withdraw, accept or vote in one
   synchronised batch. Then read the state with a separate request.
4. **Different requests in one window.** For two-step flows, send the requests that should never
   overlap together: change A's email to two of your addresses at once and see which address the
   confirmation for the other one validates; register and confirm with an empty or null token;
   accept an invitation while B revokes it; downgrade the plan while using the paid feature.
5. **Check and effect on different endpoints.** Apply the gift card and place the order together;
   add to the cart and pay together; transfer from A while A's balance is being spent elsewhere.
6. **Repeat from a clean state.** Three to five rounds, each starting from the state you wrote down.
   Note N and how many rounds won.
7. **Undo.** Refund, revoke extra credit, delete the extra objects, or tell the program exactly which
   test objects remain.

## The check that separates a real bug from a 200 OK

Several success responses in one batch prove nothing. Applications often answer success to every
request and roll back the losers, or queue all of them and deduplicate later. The finding is real
when:

1. **A broken invariant persists.** Read the state afterwards, as the owner, with a separate
   request: the balance was credited twice, the use count is 2 against a limit of 1, the account
   holds more objects than its quota, one invitation produced two memberships. Read it again a
   minute later, because asynchronous jobs reconcile.
2. **Sequential requests are refused.** The baseline in test 1 failed where the batch won. That is
   what makes it a race and not a missing check.
3. **Method and rate are written down.** Single-packet or last-byte sync, N per batch, rounds won
   out of rounds tried, reproduced more than once.
4. **For two-step races, the token crossed over.** The confirmation issued for one of your addresses
   validated the other one, or the empty token confirmed an account that never received one.

Then stop. One doubled effect, seen twice, is the proof. Don't scale the bursts, don't race objects
that other users share, and never race a real account's login or code.

## What triagers reject

- **N successes with nothing persisted.** Screenshots of responses without the state read back.
- **Sequential bugs filed as races,** or races filed as logic bugs without the parallel proof.
- **Counters with no value.** Likes, views or follows inflated by one account, unless the program
  says that counter drives money, ranking or trust.
- **One win in hundreds of tries.** Not reproduced, or reproduced only under load you generated.
  Expect a downgrade, or a close.
- **Bursts that look like DoS.** Floods to "prove" a rate-limit bypass, or any test that slows the
  service for others.
- **Theory from code alone.** A read-then-write in source with no reachable window shown live.
- **Effects only on yourself.** Racing your own deletion or your own settings, with nothing gained.

## Chains that make it pay

- **Coupon, gift card, credit or withdrawal raced → money created** (see `business-logic.md`).
- **Attempt counter raced on a short code → second factor bypassed on your test account**
  (see `mfa-bypass.md`).
- **Email change raced → confirmation for one address validates another → takeover path**
  (see `ato.md`).
- **Reset token issued twice at once → one token valid for two accounts** (see `forgot-password.md`).
- **Invitation or role change raced → membership beyond the seat limit, or a role kept after
  revocation** (see `auth-bypass.md`).
- **Batched GraphQL operations sent in parallel** (see `graphql.md`), and ledgers behind GraphQL in
  payment apps (see `fintech-graphql.md`).
- **Front end speaks HTTP/2, back end HTTP/1.1 → request-level tricks** (see `http-smuggling.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Counter inflated, with no money, privilege or trust behind it | Informative or Low |
| Quota exceeded (resources, invitations, trials) | Low to Medium |
| Single-use value spent twice (coupon, gift card, credit, withdrawal) | Medium to High |
| Verification or second factor bypassed, or a token valid for another account | High to Critical |

A race usually takes `AC:H`, because the attacker needs the window; say how many rounds won. The
rating follows the broken invariant, not the number of requests sent.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/300305 (email verification bypassed in a partner dashboard by
  concurrent requests, leading to takeover, $15,250)
- https://hackerone.com/reports/2110030 (limits on verification checks bypassed on an identity
  platform, $3,000)
- https://hackerone.com/reports/759247 (one gift card redeemed several times)
- https://hackerone.com/reports/429026 (a retest action duplicated by parallel requests)
- https://hackerone.com/reports/493176 (a timing leak read from the order of concurrent HTTP/2
  streams, $2,500)

More in the same class:
https://hackerone.com/reports/1438052,
https://hackerone.com/reports/1520931,
https://hackerone.com/reports/2078571,
https://hackerone.com/reports/119657,
https://hackerone.com/reports/604534.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-race-condition.md` and `skills/hunt-race-condition/SKILL.md`. Rewritten
in our own words, cut to what the discoverer and the validator need, and reorganised around
bountyproof's two accounts, negative control first and stop at the primitive. One claim in the
source (that Burp Repeater's parallel group send only pipelines over HTTP/1.1) is corrected here: it
uses the single-packet technique on HTTP/2 and holds back the last byte of each request on HTTP/1.1. The report URLs are
theirs, unchanged. See `docs/credits.md`.
