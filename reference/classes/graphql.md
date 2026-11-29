# GraphQL

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **The endpoint shows itself.** Paths `/graphql`, `/api/graphql`, `/v1/graphql`, `/gql`, `/query`,
  `/graphiql`, `/playground`, `/altair`; POST bodies shaped `{"query":…,"variables":…,
  "operationName":…}`; responses with `data`, `errors` and `extensions`; `__typename` anywhere; error
  text such as `Cannot query field` or `Did you mean`.
- **Client code.** Bundles that load Apollo, Relay or urql, tagged `gql` templates, stored operation
  names, and persisted query hashes (`persistedQuery`, `sha256Hash`).
- **Global IDs.** Base64 strings that decode to `Type:123`, or IDs like `gid://app/Type/123`;
  `node(id:)` and `nodes(ids:)` in the schema.
- **Two doors to the same objects.** A GraphQL API next to an older REST API for the same resources,
  or a gateway that stitches several services together. Access rules written twice drift apart.
- **Arguments that reach other systems.** URL arguments, sort expressions, filter strings, search
  syntax, template names.
- **Transport leniency.** The server answers GET with `query=` or accepts form and plain-text bodies.
- **White-box smells (with reachability, not alone).** Authorisation in REST controllers while
  resolvers call the data layer directly; child-field resolvers that never check the parent's owner;
  a directive on the type but not on a sensitive field; side-effecting fields registered under
  `Query`; no cost, depth or batch limits; persisted queries that fall back to ad-hoc text.

## Tests

**Setup.** Two accounts you own, A and B, in separate orgs when the product has tenants. Write a
unique marker (`bp-victim-<random>`) into a field of B's object. Note A's own IDs so you can tell
A's data from B's at a glance.

1. **Confirm and map.** Send `{__typename}`. Run introspection once. If it is off, a few misspelled
   field names may come back with suggestions, and the JS bundles list the operations the client
   uses. This is recon; it is never the finding.
2. **Baselines.** As A, run each operation on A's own object, then on an ID that does not exist.
   Record both answers.
3. **IDs across accounts.** Put B's ID in every argument that takes one, in queries and mutations, at
   the top level and inside nested inputs. Ask `node` or `nodes` for B's global ID (decode, change the
   number, encode). Mutate only objects you created in B for the test.
4. **Fields and relations.** From an object A may legitimately see (a shared project, a public
   profile), select every field the type offers and follow its relations (`author { email }`,
   `members`, `org { billing }`), not only what the UI asks for.
5. **The other door.** Try through GraphQL what REST refuses to A, and the reverse. Have B remove A
   from a team through the UI or REST, then try that team's queries and mutations as A.
6. **Role ladder.** Anonymous first, then A as viewer, then A as editor. Some mutations forget the
   session check entirely.
7. **Operation type and transport.** Call action-like fields that sit under `Query`. Send a mutation
   on your own account via GET, or via POST as `application/x-www-form-urlencoded` or `text/plain`,
   from another origin (see `csrf.md`).
8. **Persisted query fallback.** On an endpoint that refuses ad-hoc queries, send an unknown hash
   together with a plain `query`. If it runs, the allow-list does not hold.
9. **Aliases and arrays.** Two to five aliases, or an array of two or three operations, of a limited
   operation on your own account (a login or code check for A). See whether the limit counts
   operations or HTTP requests. Aliased top-level mutations run one after another under the
   specification, so they rarely race; arrays may run in parallel on some servers
   (see `race-condition.md`).
10. **Arguments that leave the API.** URL arguments to your OOB collector (see `ssrf.md`); sort and
    filter strings to a harmless engine-specific probe (see `sqli.md`, `nosqli.md`, `rce.md`).

No depth bombs, alias floods or cost tests on production: denial of service is excluded everywhere.
To show a missing limit, describe it from the schema and one small query.

## The check that separates a real bug from a 200 OK

GraphQL answers 200 to almost everything, errors included. Read `data` and `errors` field by field.
The finding is real when:

1. **B's data, B's change.** A's response holds B's marker, or B's object changed when you look at it
   *as B*. Your own record returned for B's ID, `null` with an error, or partial data with an error on
   the sensitive field are not leaks.
2. **It differs from nothing.** The answer for B's ID is not the answer for an ID that does not exist.
3. **A had no legitimate way in.** The field isn't public, no share or membership grants it, and the
   UI path for A doesn't already show it.
4. **For limits:** each alias returned its own result while the limit counter moved once, on your
   own account.
5. **For persisted queries:** an ad-hoc query returned data on an endpoint that otherwise refuses
   ad-hoc text.

Then stop. One object read or changed is the proof. Don't walk the global ID range, and revert any
mutation you made.

## What triagers reject

- **Introspection on its own,** field suggestions, or GraphiQL left enabled.
- **Missing depth, alias or batch limits** with no impact shown, and any demonstration that loads
  the service.
- **Your own object** returned whatever ID you sent, or `null` with an error.
- **Fields that are public anyway:** username, avatar, public bio.
- **CSRF on a read.** A cross-site GET carries cookies, but the attacking page cannot read the
  answer without a separate CORS flaw.
- **Alias "races"** with nothing persisted in the state.
- **"Cross-tenant" tested inside one tenant.**

## Chains that make it pay

- **`node` or nested resolver without an owner check → B's data** (see `idor.md`).
- **Mutation inputs that accept `role`, `verified` or owner fields** (see `api-misconfig.md`).
- **Aliases counted as one request → more code guesses than the limit allows,** shown with a handful
  on your account (see `mfa-bypass.md`).
- **URL argument fetched server-side → internal reach** (see `ssrf.md`).
- **Sort or filter string passed to a search engine or database → injection** (see `sqli.md`,
  `nosqli.md`, `rce.md`).
- **Mutation via GET or a simple content type → state change from another site** (see `csrf.md`).
- **Membership revoked in REST, still honoured in GraphQL → lasting access** (see `auth-bypass.md`).
- **Subscriptions to B's channel over WebSocket** (see `websocket.md`), and ledgers in payment apps
  (see `fintech-graphql.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Introspection, suggestions, missing limits with no impact | Informative |
| Limit counted per request, shown on your own account | Low to Medium |
| Cross-account read of PII or private fields | Medium to High |
| Cross-account or cross-tenant mutation, or access kept after revocation | High to Critical |
| Argument that leads to SSRF or code execution | High to Critical |

The mechanism is GraphQL; the rating is the class underneath it. Score it as the IDOR, the
authorisation gap or the injection it really is.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/1618347 (a query that disclosed private program data, $25,000)
- https://hackerone.com/reports/3287208 (one recovery mutation repeated through aliases, $12,500)
- https://hackerone.com/reports/3694007 (a sort argument passed to a search cluster that ran its
  scripting language, $7,000)
- https://hackerone.com/reports/2207248 (billing documents of other accounts downloadable by invoice
  ID, $5,000)
- https://hackerone.com/reports/807448 (other customers' email addresses and private records readable
  through queries)
- https://hackerone.com/reports/489146 (confidential data of other users through a GraphQL type)

More in the same class:
https://hackerone.com/reports/1864188,
https://hackerone.com/reports/1122408,
https://hackerone.com/reports/978143,
https://hackerone.com/reports/770209,
https://hackerone.com/reports/715192,
https://hackerone.com/reports/877642,
https://hackerone.com/reports/342978,
https://hackerone.com/reports/343464,
https://hackerone.com/reports/981472,
https://hackerone.com/reports/792927,
https://hackerone.com/reports/3000510,
https://hackerone.com/reports/2122671,
https://hackerone.com/reports/885539,
https://hackerone.com/reports/1969141,
https://hackerone.com/reports/2218334,
https://hackerone.com/reports/1711938,
https://hackerone.com/reports/871749,
https://hackerone.com/reports/707433,
https://hackerone.com/reports/435066,
https://hackerone.com/reports/898528.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-graphql.md` and `skills/hunt-graphql/SKILL.md`. Rewritten in our own
words, cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. Three claims in the sources are
corrected here: aliased top-level mutations run serially under the specification even on async
servers, recursive fragment spreads are rejected by validation rather than slipping past depth
limits, and a cross-site read query is not a finding because the attacker cannot read the answer.
The report URLs are theirs, unchanged. See `docs/credits.md`.
