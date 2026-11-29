# IDOR / BOLA

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **An object identifier comes from the client.** Path segments (`/orders/1043`,
  `/v2/users/{id}/invoices`), query or body fields (`id`, anything ending in `_id` or `Id`, `uuid`,
  `account`, `org`, `tenant`, `file`), GraphQL arguments (`id:`, `node(id:)`), and headers some APIs
  read (`X-User-Id`, `X-Account-Id`, `X-Tenant-Id`). The server already knows who you are from the
  session, yet it accepts a second statement of whose object to act on. That redundancy is the
  opening.
- **Identifiers you can predict or collect.** Sequential integers, short codes, file names with a
  counter (`invoice_2024_0193.pdf`), UUIDs whose version digit is `1` (time-based), base64 that
  decodes to `Type:123`, and any ID that also shows up in another response, an email, a webhook
  payload, a share link or a JS bundle.
- **Several tenants in one product.** Org, team, workspace, project, merchant, business. A check on
  `user_id` with no check on `org_id` is the usual gap, and it is the one that pays most.
- **Features added after the core.** Exports, imports, migrations, attachments, invitations,
  webhooks, audit logs, team-owner admin pages, an older API version still answering (`/v1/` next to
  `/v2/`), endpoints used only by the mobile app.
- **White-box smells (with reachability, not alone).** A lookup by primary key with no owner or
  tenant in the query (`findById(req.params.id)`, `Model.find(params[:id])`,
  `get_object_or_404(pk=…)`); authentication middleware on the router but no ownership check in the
  handler; resolvers generated from the schema; a check on the parent object and none on the child
  (`/projects/{p}/files/{f}` where only `p` is checked).

## Tests

**Setup.** Two accounts you own: A (attacker) and B (victim), same role. For cross-tenant claims, B
lives in a second org you also own. Write a unique marker (`bp-victim-<random>`) into a field of
B's object that only B can write. That marker is how you will recognise B's data beyond doubt.

1. **Map.** As B, use each feature once and note every identifier that names one of B's objects,
   and where it travels (path, query, body, header).
2. **Baselines first.** As A, request A's own object. Then, as A, request an ID that does not exist.
   Record status, length and body shape for both. Those are your two negative controls.
3. **Swap.** As A, send B's identifier. Same request, same headers; only the ID changes.
4. **Every verb on the same path.** GET, then PUT, PATCH, POST and DELETE, plus a method override
   (`X-HTTP-Method-Override`, `_method=`) where the framework honours it. Reads and writes often pass
   through different middleware. Write and delete only on objects you created in B for the test.
5. **Where the ID sits.** Move it between path, query, body and header. Nest it
   (`{"data":{"id":…}}`), wrap it in an array (`{"id":[A_id,B_id]}`), repeat the parameter
   (`id=A_id&id=B_id`), and try name variants (`userId`, `user_id`, `uid`). The check may read one
   copy while the query uses another.
6. **Owner fields the client never sends.** Add `owner_id`, `user_id`, `account_id` or `org_id`
   with B's value to create and update bodies that normally leave them out.
7. **Siblings of the same object.** Other API versions, the mobile host, the export or download path,
   the `/me` alias against `/users/{id}`, the invitation or share endpoint.
8. **GraphQL.** Decode a global ID, change the number, re-encode, and ask `node` or `nodes` for it.
   Also read the nested relations of an object you may legitimately see; nested resolvers often skip
   the owner check that the top-level one has. Aliases can carry two or three IDs in one request to
   show the pattern is not a one-off. They are not a licence to enumerate real users.
9. **IDs that look random.** Before calling the bug unexploitable, look for where B's ID leaks to A:
   a shared document, a notification, a public page, an error message, a `Location` header. Write
   that source down; it decides the severity.

## The check that separates a real bug from a 200 OK

A 200 proves nothing. Many APIs answer an unauthorised request with 200 and `{}`, an empty list, a
redacted record, a "not found" message in the body, or your own data resolved from the session
whatever ID you sent. The finding is real only when all three of these hold:

1. **B's data, B's change.** For a read, the response under A's session contains B's marker. For a
   write or a delete, B's object has changed when you look at it again *as B*. Check the state from
   B's side, not from the response A received.
2. **It differs from nothing.** The same request with an ID that does not exist gives a different
   answer from the one with B's ID. Otherwise you are looking at a default response.
3. **A had no legitimate way in.** The data is not on B's public profile, A is not a member of B's
   org, no share link or invitation is in play, and the UI path for A does not already show it.
   Test that legitimate path before you claim a leak.

Reproduce once from a fresh session with caches cleared: a stale response from an earlier session
can look exactly like a cross-account read. Then stop. One object read or changed is the proof. Do
not walk the ID range and never touch objects that belong to real users.

## What triagers reject

- **A 200 with nothing in it,** or with A's own data under B's ID.
- **Fields that are public anyway:** username, display name, avatar, public bio. Write it up only
  when something private crossed: email, phone, address, billing, private content, internal flags.
- **Unreachable identifiers.** A long random UUID with no source where A could learn it is often
  closed as informative or rated with high attack complexity. Name the leak, or expect a downgrade.
- **"Cross-tenant" tested inside one tenant.** If B was not in a second org, the claim is horizontal,
  not cross-tenant.
- **Self-IDOR:** changing fields on your own record that you were allowed to change.
- **Insider preconditions:** A must already be a member or admin of B's org with a role that permits
  the action, or the endpoint is admin-only by design and needs admin.
- **Existence oracles alone.** A size or timing difference that only says an object exists is low or
  informative unless it feeds something else.
- **Mass reads or real users' data.** Pulling many records "to show impact" breaks most programs'
  rules and turns a good report into a problem.

## Chains that make it pay

A read-IDOR across accounts pays modestly. Ask at once which state change accepts the same
identifier, because that is where the money is.

- **Write-IDOR on the account's email or phone → password reset → takeover.** Change B's email to
  one you control, request a reset, log in as B. Prove it on B only (see `ato.md`).
- **Membership or invitation IDOR + an extra `role` field → owner of B's team.** The add-member call
  takes B's team ID and also accepts `role` or `permissions` it should have dropped (mass
  assignment, see `api-misconfig.md`).
- **One IDOR feeds the next.** A read that leaks B's order or member IDs, then a write that accepts
  them: refund, transfer, cancel, delete, export (see `business-logic.md`).
- **Download IDOR + content served inline.** An uploaded file of B's served from the target origin
  with an active content type becomes stored XSS (see `file-upload.md` and `xss.md`).
- **Removed member, live token.** The member is removed but their session or API token keeps
  working: a time-based IDOR on the whole org.
- **GraphQL `node` + nested relations.** One resolver without an owner check, then customer,
  payment or message data through the relations (see `graphql.md`).
- **A cache that leaves the user out of its key.** One user's private response served to another
  (see `cache-poison.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Existence oracle, or non-sensitive fields of another account | Low or informative |
| Read of PII, private content or financial records across accounts | Medium to High (sequential IDs justify low attack complexity; unguessable ones raise it) |
| Write or delete on another account's objects | High |
| Cross-tenant at org level, or chained to role change or takeover | High to Critical |

Confidentiality and integrity move the rating, not the mechanism. Say exactly which fields crossed
the boundary and for how many users the same request would work.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/1819832 (any user's posts removable through a media endpoint, $15,000)
- https://hackerone.com/reports/1213237 (a missing permission check let one user delete everyone's
  private messages, $5,000)
- https://hackerone.com/reports/743953 (moving another project's issues and merge requests through an
  import ID, $20,000)
- https://hackerone.com/reports/3124517 (reading another user's private repository, $10,000)
- https://hackerone.com/reports/415081 (adding privileged users to someone else's business account,
  $10,500)
- https://hackerone.com/reports/2032716 (any user's email through a crafted invitation, $12,500)

More in the same class:
https://hackerone.com/reports/767770,
https://hackerone.com/reports/1658418,
https://hackerone.com/reports/1145428,
https://hackerone.com/reports/1966006,
https://hackerone.com/reports/698579,
https://hackerone.com/reports/762510,
https://hackerone.com/reports/1250037,
https://hackerone.com/reports/2483666,
https://hackerone.com/reports/2442008,
https://hackerone.com/reports/1392630,
https://hackerone.com/reports/1501611,
https://hackerone.com/reports/2487889,
https://hackerone.com/reports/876300,
https://hackerone.com/reports/1581240,
https://hackerone.com/reports/3154983,
https://hackerone.com/reports/703058,
https://hackerone.com/reports/2528293,
https://hackerone.com/reports/980511,
https://hackerone.com/reports/1475520,
https://hackerone.com/reports/391092,
https://hackerone.com/reports/1661113,
https://hackerone.com/reports/915114,
https://hackerone.com/reports/1751258,
https://hackerone.com/reports/514897,
https://hackerone.com/reports/974222,
https://hackerone.com/reports/2633771,
https://hackerone.com/reports/837400,
https://hackerone.com/reports/1410498,
https://hackerone.com/reports/2868084,
https://hackerone.com/reports/536853,
https://hackerone.com/reports/1892200,
https://hackerone.com/reports/283014,
https://hackerone.com/reports/56511.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-idor.md` and `skills/hunt-idor/SKILL.md`. Rewritten in our own words,
cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. The report URLs are theirs, unchanged.
See `docs/credits.md`.
