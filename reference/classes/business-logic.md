# Business logic

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Money and quantities pass through the client.** Paths such as `/cart`, `/checkout`, `/order`,
  `/payment`, `/refund`, `/redeem`, `/coupon`, `/wallet`, `/transfer`, `/withdraw`, `/subscription`,
  `/seats`, `/plan`; body fields `price`, `unit_price`, `amount`, `total`, `qty`, `quantity`,
  `currency`, `discount`, `price_id`, `plan_id`, `seats`. Every value the server could look up for
  itself but reads from the request instead is a lead.
- **State flags the client can name.** `status`, `paid`, `approved`, `verified`, `step`, `stage`,
  `effective_date`, `approved_by`, `run_as`. A flag in the request body means someone trusted the
  caller to say where the flow stands.
- **Flows split over several endpoints.** Cart, payment, a redirect to a payment provider, a callback,
  fulfilment. Signup, verify, activate. Request, approve, apply. Callback paths (`/webhook`,
  `/notify`, `/ipn`, `/payment/callback`, `/return?success=`) and provider names in redirects tell
  you where the hops are.
- **One-time benefits.** Coupons, gift cards, referral credit, free trials, fee waivers, welcome
  bonuses, invitation tokens. Each carries a rule ("once", "one per order", "new customers only")
  that someone had to enforce on the server.
- **Gates that live in the UI.** Email, phone, identity or age checks that the frontend shows as a
  wall while the API behind it may answer anyway.
- **White-box smells (with reachability, not alone).** A total computed from request fields
  (`body.price * body.qty`); no lower bound on quantity; money held in floats; a webhook handler that
  skips the signature or never records which events it has processed; a status change guarded by
  role but not by the allowed transition; a price fetched by ID without checking that it belongs to
  the current plan or link.

## Tests

**Setup.** Two accounts you own, A and B. Use the program's test mode or sandbox payment provider if
it offers one, and the cheapest item. Before touching anything, write the business rule you expect
to break in one sentence ("one coupon per order", "the seat costs X", "a manager must approve"), and
record the ledger as it stands: balance, orders, invoices, coupon status, plan. The finding is a
broken rule, so the rule comes first.

1. **Honest run first.** Go through the flow once as intended and capture every request. Note the
   final effect: amount charged, order state, credit, plan. That is your negative control.
2. **Values the server should own.** One at a time, change price, total, unit price, currency, plan
   or price ID wherever they travel. Also add fields the client never sends (`price`, `discount`,
   `plan`; see `api-misconfig.md`). Compare what was charged and what was delivered with the honest
   run.
3. **Number edges.** Negative, zero, fractional, huge and exponent values for quantity and amount; a
   negative line next to a positive one; many lines of a tiny amount, to see whether rounding per line
   drops the total to zero. Read the amount the provider actually charged, not the cart.
4. **Step order.** Call a later step (fulfil, confirm, activate, download) without the earlier one.
   Change the cart after the total was fixed and before capture. Cancel or refund after delivery.
   Reuse the success redirect of an earlier order for a new one.
5. **Callbacks.** Send a callback for your own order with no signature or a wrong one. Replay a
   genuine callback you received, unchanged, to see whether it is processed twice. Never forge a
   callback for an order that isn't yours.
6. **One-time benefits.** Apply a coupon twice in a row; apply two coupons that should exclude each
   other, separately and in one array; reuse a spent gift card or invitation; let A refer B. If
   sequential reuse is refused, the parallel version belongs to `race-condition.md`.
7. **Workflows and actors.** Approve your own request with the lower role; set the approver, actor or
   effective date yourself; skip the review stage by calling the stage after it.
8. **Verification gates.** As an unverified A, call the API that the UI hides behind verification.
   Bind a phone number or email you own without finishing its code, or finish it with the code sent
   to a different number of yours.

## The check that separates a real bug from a 200 OK

The server answering 200 to a strange value tells you nothing: most backends accept odd input and
then ignore or recompute it. The finding is real when all of these hold:

1. **The ledger moved.** Read it back with a separate request, or from the merchant side you own:
   the provider charged less than the list price, the balance grew, the subscription runs at a tier
   you didn't pay for, the coupon's use count passed its limit, the order is fulfilled without a
   capture. A response that echoes your value is not this.
2. **It settled.** Negative carts, discounts above 100% and odd totals have to survive the payment
   step. If capture rejects them, what you have is a display bug.
3. **It reproduces in sequence.** A logic bug works every time, one request after another. If it
   works only under parallel requests it is a race, and it needs that card's proof.
4. **It breaks a stated rule.** Quote the program's terms, the UI text or the documentation. If the
   shop allows stacking, stacking is a feature.

Then stop. One order, one reuse, one credit, at the smallest amount. Cancel or refund through the
normal channel, don't keep goods, and don't withdraw anything to a real account. Describe how far it
repeats; don't repeat it to show scale.

## What triagers reject

- **The cart says so.** A negative or tiny total that never reaches a charge.
- **Ignored input.** The tampered field came back in the response but the order used the server's
  own value.
- **Capped discounts.** Five coupons show an over-discount, yet capture is zero and no refund appears.
  Report free goods if that is what happened, not money out.
- **Rate-limit bypass on its own.** Rotating headers to send more requests is a control gap; the
  finding is the abuse it enables, shown on your own accounts.
- **What the rules allow.** Stackable coupons the program permits, a new trial on a new email, plus
  addressing treated as distinct when the terms say nothing.
- **Harm to yourself.** Paying more, breaking your own cart, losing your own credit.
- **Insider preconditions.** An admin who can approve their own change by design. The bypass has to
  work for a role that should be stopped.
- **A race filed as logic,** or the reverse, without the matching proof.

## Chains that make it pay

- **One-time benefit + race → redeemed N times** (see `race-condition.md`).
- **Step skip + an order or beneficiary ID from B → acting on B's money** (see `idor.md`).
- **Verification skipped + `verified` or `role` accepted in the body → trusted account without the
  check** (see `api-misconfig.md`).
- **Email change without re-authentication or confirmation → reset to your inbox → takeover**
  (see `ato.md` and `forgot-password.md`).
- **Approval stage skipped → a role or permission granted** (see `auth-bypass.md`).
- **Job or pipeline run under another user's identity → their secrets and permissions** (see
  `cicd.md`).
- **The same mutation aliased several times in one request** (see `graphql.md`), and ledgers behind
  GraphQL in payment apps (see `fintech-graphql.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Odd value accepted, nothing settles | Informative |
| Trial reset, self-referral, a small discount beyond policy | Low to Medium |
| Coupon or gift card reuse, price or currency tampering that settles | Medium to High |
| Payment skipped or callback forged: goods or balance without paying | High to Critical |
| Workflow bypass that grants privilege or acts as another user | High to Critical |

Integrity carries the score. State the amount per execution and whether nothing stops it repeating,
without repeating it.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/307239 (a payout paid twice because provider transaction states were
  mishandled, $10,000)
- https://hackerone.com/reports/1295844 (wallet balance created by altering data on its way to the
  payment provider, $7,500)
- https://hackerone.com/reports/1849626 (a fee discount that could be redeemed again and again,
  $5,000)
- https://hackerone.com/reports/1543159 (an admin approval granted to oneself, with the effective date
  changed, $5,000)
- https://hackerone.com/reports/894569 (pipeline jobs run as an arbitrary user, $12,000)
- https://hackerone.com/reports/2588329 (a one-time code flaw that let any phone number be bound)

More in the same class:
https://hackerone.com/reports/3183520,
https://hackerone.com/reports/407971,
https://hackerone.com/reports/334205,
https://hackerone.com/reports/1408782,
https://hackerone.com/reports/938021,
https://hackerone.com/reports/2295958,
https://hackerone.com/reports/1770797,
https://hackerone.com/reports/423467,
https://hackerone.com/reports/1133118,
https://hackerone.com/reports/999789,
https://hackerone.com/reports/300748,
https://hackerone.com/reports/771694,
https://hackerone.com/reports/511044,
https://hackerone.com/reports/328526,
https://hackerone.com/reports/2885636,
https://hackerone.com/reports/364843,
https://hackerone.com/reports/321699,
https://hackerone.com/reports/783258,
https://hackerone.com/reports/672664.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-business-logic.md` and `skills/hunt-business-logic/SKILL.md`. Rewritten
in our own words, cut to what the discoverer and the validator need, and reorganised around
bountyproof's two accounts, negative control first and stop at the primitive. The report URLs are
theirs, unchanged. See `docs/credits.md`.
