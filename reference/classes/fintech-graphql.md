# Fintech GraphQL

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **A GraphQL layer in front of money.** `/graphql`, `/api/graphql`, `/graphql/payments`,
  `/wallet/graphql`, or a federated gateway (Apollo Federation) with a `ledger` or `payments`
  subgraph. The product is a wallet, bank, card, brokerage, lending or rewards app. Generic GraphQL
  method lives in `graphql.md`; this card adds what changes when a resolver writes to a ledger.
- **Schema words.** Fields and types like `balance`, `availableBalance`, `ledgerEntry`,
  `transferFunds`, `withdraw`, `topUp`, `redeem`, `refund`, `reverseTransaction`,
  `adjustBalance`, `quote`, `exchangeRate`, `rewardsPoints`, `portfolioValue`. KYC fields such as
  `kycStatus`, `accountNumber`, `routingNumber`, `ssnLast4`, `governmentIdUrl`. Replay guards
  such as `idempotencyKey` and `clientMutationId`.
- **A custom money scalar.** `scalar Money`, `Decimal`, `BigDecimal`, or amounts typed as `String`
  or `Float`. How that value is parsed and rounded is attack surface of its own.
- **Mutations that move money as a side effect.** Not only transfers: `applyCoupon`,
  `redeemReward`, `closeAccount` (pays out a balance), `disputeTransaction` (provisional credit),
  `upgradeTier`, `linkBankAccount`, `cancelOrder`.
- **Providers behind the gateway.** Bank-linking or card-issuing services wrapped in mutations
  (`linkToken`, `bankLink`), and a subgraph that answers directly without the gateway's checks.
- **White-box smells (with reachability, not alone).** Ownership checked on the destination account
  and not on the source; the ledger entries for one transfer stored one at a time outside a
  transaction or lock; an idempotency key stored for the logs while nothing checks it before
  writing; amounts parsed with `parseFloat`; sensitive fields guarded in the `me` resolver but not
  on the type itself; admin and customer mutations sharing one input type.

## Tests

**Setup.** Two funded accounts you own, A (attacker) and B (victim), in the program's sandbox or
test mode whenever one exists. On a live product, use the smallest amount the product allows and
move it only between A and B. Before every test, write down both balances and the latest ledger
entries. Get the schema, or the operations the client sends, with the method in `graphql.md`
first.

1. **Map the money paths.** For each mutation that changes a balance directly or on the side, note
   its input, the entries it creates (one, or debit plus credit plus fee) and the query that shows
   the result afterwards.
2. **Baseline.** One normal transfer of the smallest unit from A to B. Keep the response, both
   balances and the new entries. This is what a correct write looks like and the control for every
   test below.
3. **Whose money leaves.** As A, the same transfer with `sourceAccountId` set to B's account and the
   destination set to A's. Do the same with the source-like argument of refunds, withdrawals,
   payouts and reversals.
4. **Idempotency.** Replay a mutation with its `idempotencyKey` unchanged, right away and again a
   minute later. Then the same key with a different amount.
5. **Amount parsing,** one request per value: below the smallest unit (`0.001`), scientific notation
   (`1e-2`), negative, zero, many decimal places, a string where a number is expected. Compare what
   left A, what reached B and what the UI shows. Try oversized values only where the product
   checks them before any write (a quote or a validation call), never as a real transfer.
6. **Rounding.** If sub-unit amounts round in A's favour, compute the gain per operation from two or
   three transfers and stop. Do not repeat it to grow a balance.
7. **Currency pairs.** Quote and execute with a pair the UI never builds: a self-transfer with
   conversion, a source currency that differs from the account's. Check that the rate charged is the
   rate quoted, and that the quote cannot be reused after it expires.
8. **Single-use value.** Redeem one of A's single-use coupons or rewards twice: first with two
   aliases in one mutation, then with two to five parallel requests following `race-condition.md`.
9. **Fields on shared types.** Ask for B's KYC and account-number fields through every type that
   embeds B: a transaction's `counterparty`, a payee list, a shared-account member, a notification.
10. **Admin-shaped input.** Add `status`, `amount`, `fee`, `override` or `approvedBy` to A's own
   update or dispute mutation, then read the object back and see what persisted.

## The check that separates a real bug from a 200 OK

Money mutations often answer `success: true` for requests that changed nothing, and errors on odd
amounts look alarming without moving a cent. The finding is real only when these hold:

1. **The ledger moved.** Balances or entries changed in a way the product's rules forbid, checked
   afterwards from the owner's side (B's view for a debit from B), not from the mutation's response.
2. **Against the baseline.** The broken write sits next to the correct one from test 2: two entries
   for one idempotency key, a debit from an account A does not own, a credit larger than the debit,
   a rate different from the quote.
3. **Repeatable from a clean state.** For races and rounding, reproduce twice from fresh balances
   and say how many attempts out of how many won.
4. **For data, B's fields and no relationship.** The KYC or account values returned are B's, and
   nothing in the product (a shared account, a payee A added) entitles A to them.

Then stop. One unit moved wrongly, once, between your own accounts, is the proof. Reverse it where
the product allows, list your test transactions in the report, and never touch an account or a
balance you do not own.

## What triagers reject

- **`success: true` with no change** in either balance or ledger.
- **Errors and stack traces on strange amounts.** That is error handling (see `source-leak.md`),
  not a money bug.
- **Rounding that favours the house,** or a drift smaller than the smallest unit with no repeatable
  gain.
- **Two aliases "succeeding" in the response** while the ledger shows one redemption.
- **Introspection or field suggestions** on their own (see `graphql.md`).
- **Crediting any account from your own balance.** Sending your money to someone is what a transfer
  is; only the debit side needs proof.
- **Tests on real customers' accounts,** amounts beyond the minimum, or bursts that set off fraud
  controls for other users.

## Chains that make it pay

- **Source account not checked → debit from any account** (see `idor.md`).
- **Idempotency replay or a race on the ledger write → double spend** (see `race-condition.md`).
- **Single-use coupon or reward redeemed twice → value from nothing** (see `business-logic.md`).
- **Client-set `status` or `amount` kept → a completed transaction nobody paid for** (see
  `api-misconfig.md`).
- **Nested `counterparty` fields → KYC and bank details of other customers** (see `graphql.md` and
  `idor.md`).
- **Account or role claims in the token → another customer's wallet** (see `jwt-crypto.md`).
- **Bank-linking flow without proper `state` → A's bank bound to B's wallet** (see `oauth.md`).
- **Payout step reachable without the second factor** (see `mfa-bypass.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Errors on odd amounts, schema exposure | Informative |
| Rounding drift below the smallest unit, no repeatable gain | Low or informative |
| KYC or account-number fields of other customers through a nested type | High |
| Idempotency replay, double redemption or a race that duplicates value | High |
| Debit from an account you do not own, or a client-set status or amount that completes a transaction | Critical |

Integrity of the ledger drives the rating. Say exactly which entries changed, by how much, and
whether the same request works against any account or only one you could reach.

## Public reports

None in the reference library's verified set for this class. The patterns come from its
methodology notes, not from cited disclosures.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`skills/hunt-fintech-graphql/SKILL.md` and `skills/triage-validation/SKILL.md`. Rewritten in our
own words, cut to what the discoverer and the validator need, and reorganised around bountyproof's
two accounts, negative control first and stop at the primitive. One claim in the source (that two
aliases succeeding in one mutation show a race) is corrected here: the GraphQL spec runs top-level
mutation fields one after another, so that result is a missing single-use check, and a race needs
parallel requests. The library has no disclosed-reports file for this class, so no report URLs are
cited. See `docs/credits.md`.
