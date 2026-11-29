# API misconfiguration

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Whole objects in, whole objects out.** JSON create and update endpoints that take the full model
  (`PATCH /users/me`, `PUT /account`, `POST /signup`, profile, settings, org, membership), and
  responses that return more than the UI shows: `role`, `is_admin`, `verified`, `plan`, `credits`,
  `tenant_id`, `owner_id`, hashes, tokens. A field you can read is a field to try writing.
- **API documentation left on.** `/swagger`, `/swagger-ui/`, `/swagger.json`, `/v2/api-docs`,
  `/v3/api-docs`, `/openapi.json`, `/api-docs`, `/docs`, `/redoc`, `/q/openapi`. Write models in the
  schema (`UserUpdateDto` and similar) that list privileged fields; routes under `/internal/`,
  `/debug/`, `/admin/`, `/v0/` or `/legacy/` with no screen behind them.
- **Method handling.** An `Allow` header with more verbs than the UI uses; frameworks that honour
  `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override` or `_method`; access rules written
  per verb, so GET is guarded while HEAD, POST or PATCH on the same path are not.
- **Your input inside a server-side call.** A form whose value the server forwards to an internal
  API: reset by username, account lookup, stock check. Errors that mention routes or API definitions
  (`Invalid route`, `unsupported field`) after you add `#`, `?`, `&`, `/` or `../`.
- **Deep merges on Node backends.** Request bodies merged recursively into defaults or settings;
  `__proto__` or `constructor` keys that come back in echoed objects; lodash `merge` or
  `defaultsDeep`, or a hand-written recursive assign.
- **OData.** An `OData-Version` header, `$metadata`, `/odata/`, `/_api/`, and query options such as
  `$filter`, `$select`, `$expand`, `$orderby`, `$batch`.
- **White-box smells (with reachability, not alone).** `User.update(req.body)`, `permit!`,
  `[FromBody]` bound straight to the entity class, empty `$guarded`, serializers with
  `fields = '__all__'`, a `toJSON` that returns the whole row, access middleware that matches on the
  method string, recursive merges that never filter keys.

## Tests

**Setup.** Two accounts you own: A with the lowest role, and B with a higher role or in a second org.
Note which fields B has that A should never set, and use unique marker values (`bp-<random>`) so you
recognise your own writes.

1. **Baseline.** As A, make a normal update and read the object back. Then repeat it with an unknown
   field (`bp_junk`). Learn whether unknown fields are refused, dropped silently or echoed. That is
   your negative control.
2. **Mass assignment.** Add one privileged field at a time to create and update bodies: `role`,
   `is_admin`, `verified`, `email_verified`, `plan`, `credits`, `price`, `owner_id`, `org_id`,
   `tenant_id`, `permissions`. Use the exact names and shapes the responses or the schema show
   (camel or snake case, `user[role]`, nested objects). Read the object back with a separate GET, then
   use whatever the field controls.
3. **Signup, invitation and provisioning.** Try the same fields where objects are born: signup,
   accepting an invitation, single sign-on provisioning. New objects often bind more than updates.
4. **Excessive exposure.** Compare every response with what the screen shows, including list
   endpoints, nested objects and options like `include=`, `expand=` or `fields=`. Look for tokens,
   secrets, other users' data and internal flags.
5. **Verbs and overrides.** Where A is refused, send the same path with each method and with the
   override headers. A different status code is a lead; only an effect is a result.
6. **Documentation and hidden routes.** Fetch the spec once. List its write models and the routes no
   screen uses, and call each as A with harmless input. Note the Swagger UI version: old builds load
   a remote spec from `?url=` or `?configUrl=` and can run script on the docs origin (see `xss.md`).
7. **Server-side parameter pollution.** In a value the server forwards, add `%23`, `%26x=y`, `%3f` or
   `/../` and compare the errors. If the value ends up inside a backend route or query string, ask for fields of
   your own accounts that the normal route never returns. Prove it on A and B only.
8. **Server-side prototype pollution.** Send an inert marker property through `__proto__` or
   `constructor.prototype`, with a name no code reads (`bp_pp_<random>`), then look for it in a later,
   unrelated response of yours. Pollution lives in the shared process until it restarts, so on a
   production host never set properties that libraries read (`status`, `json spaces`, `shell`,
   `execArgv` and the like). Those gadgets belong in the local lab.
9. **OData.** On an entity set A can read, compare `$select` of a column A may not see with
   `$orderby` or `$filter` on that column. If ordering or filtering by it changes the results, the
   column check covers only the projection. Then try `$expand` relations and the same calls inside
   `$batch`. One bit about your own data is enough; nothing is extracted.

## The check that separates a real bug from a 200 OK

1. **It persisted and it works.** The privileged field still holds on a fresh GET and changes
   behaviour: a paid feature opens, an admin route answers, a price is charged differently, B's org
   becomes reachable. Many frameworks echo the request body and then drop the field, so the echo
   proves nothing.
2. **It differs from the baseline.** The junk field was dropped while the privileged one was kept; the
   refused verb was refused while the override produced the effect.
3. **The data is sensitive and A had no legitimate path to it.** Exposed tokens are checked as valid
   with one read-only call, no more (see `source-leak.md`).
4. **Pollution showed up elsewhere.** The marker appears as an inherited property in a separate later
   request, not as an echo of the body you sent.
5. **Pollution of a server-side call returned what the normal route hides,** on your own accounts.

Then stop. One field, one route, one property. Set the field back, and tell the program when a
polluted property may survive until the process restarts.

## What triagers reject

- **Echo only.** The response repeats your field; the stored object doesn't have it.
- **Fields you may set anyway.** Display name, avatar, your own email with confirmation.
- **Exposed docs on their own.** A spec, a Swagger UI or documented routes with nothing behind them.
- **"More fields than needed"** when none of them is sensitive.
- **Verb trivia.** A 405 that turns into a 404, or `TRACE` answering, with no effect shown.
- **Prototype pollution without a consequence,** or client-side pollution with no sink (that is
  `xss.md`).
- **Admin routes that need admin,** reached with an admin account.
- **Token or cross-origin problems filed here.** Those go to `jwt-crypto.md` and `cors.md`.

## Chains that make it pay

- **`role` or `is_admin` accepted → privilege escalation** (see `auth-bypass.md`).
- **`verified` or `email_verified` accepted → an identity trusted without proof → takeover**
  (see `ato.md`).
- **`owner_id` or `org_id` accepted → object moved into another account or tenant**
  (see `idor.md`).
- **`price`, `plan`, `seats` or `credits` accepted → money** (see `business-logic.md`).
- **Spec shows a hidden admin route with no access check** (see `shadow-api.md` and `spa-api.md`).
- **Serialised secrets or tokens → access to other systems** (see `source-leak.md`, `cicd.md`).
- **Pollution of a server-side call → another account's reset token → takeover**
  (see `forgot-password.md`).
- **Server-side prototype pollution → code execution gadget, proven only in a lab copy**
  (see `nodejs.md` and `rce.md`).
- **GraphQL input objects with extra fields** (see `graphql.md`); framework defaults left on in
  production (see `springboot.md`, `laravel.md`, `aspnet.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Spec or debug route exposed, nothing sensitive behind it | Informative or Low |
| Non-public fields of other users exposed | Medium |
| Mass assignment of a flag that unlocks a paid feature or skips verification | Medium to High |
| Mass assignment to admin or into another tenant, or live tokens exposed | High to Critical |
| Server-side prototype pollution with a proven gadget | High to Critical |

The rating follows what the field or route lets A do, not the misconfiguration itself. Name the
exact field and the behaviour it changed.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/509924 (an endpoint that serialised a whole project model handed a
  runner token to a caller with no access to the project, $12,000)
- https://hackerone.com/reports/2844797 (a test endpoint left reachable that returned application
  logs and live bearer tokens)
- https://hackerone.com/reports/1342088 (account takeover through a misconfigured managed identity
  API)

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`skills/hunt-api-misconfig/SKILL.md`; the reference library has no pattern file for this class, so
the three report URLs come from `docs/disclosed-reports/hunt-source-leak.md` and
`docs/disclosed-reports/hunt-ato.md`, where their own descriptions match it. Rewritten in our own
words, cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. The source's JWT and CORS sections are
left to their own cards. The report URLs are theirs, unchanged. See `docs/credits.md`.
