# NoSQL injection

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **JSON bodies that go straight into a query.** Login (`username`, `email`, `password`), password
  reset (`email`, `token`), search and filter (`q`, `filter`, `where`, `query`, `sort`,
  `projection`), lookups by `id` or `slug`. Typical stacks: Express or Koa with Mongoose, the
  `mongodb` driver or `monk`; Meteor methods; PHP with MongoDB.
- **Query strings parsed into objects.** `field[key]=value` becomes a nested object in PHP and in
  Express with the extended (`qs`) parser or `urlencoded({ extended: true })`. Express 5 defaults to
  the simple query parser, so check which one is live before you build on it.
- **A whole filter supplied by the client.** `filter={"status":"open"}`, `?where=…`, a `query`
  object in a GraphQL argument, an aggregation stage (`$match`, `$lookup`) assembled from request
  fields.
- **Response markers.** `MongoServerError`, `CastError`, `unknown operator`, BSON type errors,
  Mongoose validation messages; 24-hex `_id` values (ObjectIds); CouchDB's
  `{"error":…,"reason":…}` shape.
- **JavaScript evaluated by the database.** `$where`, `$function`, `$accumulator` or `mapReduce` in
  code paths, and above all `$where` strings built by concatenation
  (`"this.name == '" + input + "'"`).
- **White-box smells (with reachability, not alone).**
  `findOne({ email: req.body.email, password: req.body.password })`; `find(req.query)` or
  `find(req.body.filter)`; `populate({ match: … })` fed from the request; `updateOne(filter,
  req.body)`; no `typeof value === 'string'` check or schema validation (Joi, zod,
  express-validator) before the query; Mongoose's `sanitizeFilter` left off.

## Tests

**Setup.** Two accounts you own, A and B, each with a username or email that starts with a random
prefix nobody else has (`bp7k2q-a`, `bp7k2q-b`) and a known password. Every operator you send must
match only your own records. Never send an open selector (`{"$gt":""}`, `{"$ne":null}`, `.*`) on a
username or email: the first document it matches is someone else's account, often an admin's.

1. **Baseline.** A normal request with A's values; then a wrong password; then a value of the wrong
   type that is not an operator (`["x"]`, `123`, `{}`). Record what success, failure and a type
   error look like here.
2. **Does an object reach the query?** Replace a scalar with an operator that should act exactly
   like it: `{"$eq":"<A's value>"}`. The same answer as the plain value means the object passed
   through as an operator; a cast or validation error means something checked the type. Repeat in
   the query-string form (`field[$eq]=…`) and the urlencoded body form.
3. **Login bypass, on A only.** `{"username":"bp7k2q-a","password":{"$ne":"wrong-<random>"}}`. A
   session for A without A's password is the proof. If the app hashes the password and compares it
   in code, this fails while the username field may still take operators; go on to step 4.
4. **Operator oracle on your own data.** `$regex` with a prefix only your record matches
   (`^bp7k2q-a`) against one that matches nothing (`^bp7k2q-zz`); a stable difference means the
   regex ran. On a reset form, send `{"email":{"$regex":"^bp7k2q-a@"}}` and watch A's mailbox: a
   mail for a value you never typed in full proves it. Never send a wide pattern to a reset, invite
   or notification endpoint, because every match emails a real person.
5. **Filters the client controls.** From A's session, add one condition that should be refused:
   `{"owner":"<B's id>"}`, or an `$in` that widens to a state A should not see. One of B's objects
   coming back, with B's marker, is enough (this is where it meets `idor.md`).
6. **String-built JavaScript.** If input lands inside a `$where` string, break and repair it:
   `' && 'a'=='a` against `' && 'a'=='b`, and compare the two answers. Where the parameter is the
   whole filter, `{"$where":"return true"}` against `{"$where":"return false"}`. No loops and no
   `sleep`: `$where` runs once per scanned document, so a delay multiplies across the collection
   and can stall the database for everyone.
7. **Where the filter sits.** If `$` keys are refused, find out by whom. A WAF reading raw bytes may
   miss a key written as `$ne` in JSON, while a server-side check on parsed keys will catch it.
   Also try nested positions, arrays (`$in`, `$all`) and the other input forms from step 2.
8. **Other engines.** CouchDB `_find` selectors take the same operator shapes. A search box handed
   to Elasticsearch `query_string` accepts field names and boolean syntax: `status:private` must not
   widen your own results.

## The check that separates a real bug from a 200 OK

An object accepted by the endpoint proves nothing on its own; many apps cast it or ignore it. The
finding is real only when all three of these hold:

1. **The operator was evaluated, not the literal.** The `$eq` copy behaves like the plain value, and
   `$ne` or `$regex` produce a result the literal string never could: a login for A without A's
   password, a match on a prefix you never sent in full.
2. **It beats the controls.** The wrong-type value and the wrong password fail differently from the
   operator payload, and the regex hit and miss stay apart over five interleaved repeats.
3. **Something crossed a boundary or a check.** Authentication passed, B's object reached A, or a
   reset was issued without the exact identifier. An operator that is evaluated but changes nothing
   you can do is a code smell, not a finding.

Then stop. One login as A, one of B's objects, or one stable regex pair is the proof. Do not
enumerate users or pull field values out one character at a time; say how far the same oracle
would reach and leave it there.

## What triagers reject

- **A 500 or a `CastError` on an object.** That is the app refusing the type.
- **A bypass shown on an account you do not own.** It is the textbook demo and a textbook rules
  breach; the same request pinned to A proves the same thing.
- **Operators on a field with no security role,** such as a public search where `$regex` only finds
  what a normal search would show.
- **Slow regexes or heavy `$where` as impact.** That is denial of service, excluded almost
  everywhere.
- **"Mass password reset" by regex.** It emails real users; as impact it is a liability, not proof.
- **An exposed CouchDB, Elasticsearch or Redis with no auth** filed as injection. That is a
  misconfiguration with its own proof (see `cloud-misconfig.md`).
- **One slow response** from a `$where` probe, taken as a time-based oracle.

## Chains that make it pay

- **Operator injection in login → takeover of any account.** Prove it on A and state that the
  username field takes the same operators; the rating follows "any account" (see `auth-bypass.md`
  and `ato.md`).
- **Regex oracle on reset tokens → reset of any account.** Show it on A's own fresh token: the real
  prefix answers true, a wrong prefix false (see `forgot-password.md`).
- **A client-controlled filter → other users' or tenants' documents,** shown with B (see
  `idor.md`).
- **Update bodies passed whole → update operators.** `updateOne(filter, req.body)` takes `$set` or
  `$inc` from the client: mass assignment through the operator syntax. Show it on a harmless field
  of A's record (see `api-misconfig.md`).
- **`$where` or `$function` → JavaScript inside the database.** It runs in the database's script
  engine, without file or network access, so on its own it is data access, not RCE (see `rce.md`).
- **SSRF to an internal Redis, CouchDB or Elasticsearch without auth** (see `ssrf.md`).
- **GraphQL arguments handed to the driver as filters** (see `graphql.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Operator evaluated, no security effect | Informative or Low |
| Regex or boolean oracle over data A should not see | Medium |
| Other users' or tenants' documents through a filter | Medium to High |
| Login or reset bypass that works for any account | High to Critical |

`PR:N` fits a pre-login bypass; say whether the attacker must know the victim's username or email,
because that decides attack complexity.

## Public reports

None in the reference library's verified set for this class. The patterns come from its
methodology notes, not from cited disclosures.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-nosqli.md` and `skills/hunt-nosqli/SKILL.md`. Rewritten in our own
words, cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. Two claims in the source are corrected
here: MongoDB accepts `$where` only at the top level of a filter, not under a field name as its
payloads place it, and a delay inside `$where` runs once per scanned document, so the time-based
probe is replaced by a boolean pair. See `docs/credits.md`.
