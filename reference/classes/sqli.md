# SQL injection

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Parameters that shape a query.** `id`, `q`, `search`, `filter`, `category`, `sort`, `order`,
  `dir`, `limit`, `offset`, `from`, `to`, `report`, `export`, `fields`, `columns`; nested JSON
  fields; XML values in report generators; numeric path segments (`/items/42`).
- **Values stored now and queried later.** Headers and cookies written to log or analytics tables
  (`User-Agent`, `X-Forwarded-For`, `Referer`, tracking IDs), and profile fields that later feed an
  admin search, an export or a scheduled report. That is second-order injection.
- **Parts of a query that cannot be bound.** `ORDER BY` and `GROUP BY` columns, table and column
  names, `IN (…)` lists joined by hand, `LIMIT` in some drivers.
- **Response markers.** Database errors in the body (`SQLSTATE`, `syntax error at or near`, `ORA-`,
  `Unclosed quotation mark`, `SQLITE_ERROR`), a 500 that only an odd quote causes, result counts
  that move when you add a condition.
- **The periphery.** Legacy `.php?id=` pages, tracking and analytics hosts, regional or acquired
  sites, CMS plugins, internal tools exposed behind a login, export and report endpoints, partner
  APIs. Flagship APIs have been tested for years; these have not.
- **Filter languages translated to SQL.** `where=`, `filter=name eq 'x'`, GraphQL arguments handed to
  resolvers that build SQL strings.
- **White-box smells (with reachability, not alone).** SQL built with `+`, f-strings, `%` or
  template literals inside `query(` or `execute(`; ORM escape hatches (`raw(`, `extra(`, `RawSQL`,
  `knex.raw`, `whereRaw`, `orderByRaw`, `$queryRawUnsafe`, `find_by_sql` with interpolation,
  `createNativeQuery` with concatenation); MyBatis `${…}` where `#{…}` binds; a hand-written escape
  function.

## Tests

**Setup.** One low-privilege account you own (A), and a second (B) when results are scoped per user
or per org. Create a record of your own with a unique value (`bp-sqli-<random>`) in the feature
under test, so every probe can be anchored to a row you own. Baseline: status, length, a body hash
with dynamic parts stripped (timestamps, CSRF tokens, request IDs), and response time over ten
requests. Keep every probe `AND`-shaped and anchored to your row: an `OR` that is always true, sent
into an `UPDATE` or `DELETE`, acts on every row in the table. No stacked writes, no `DROP`, no file
or OS functions, no automated dumping.

1. **Two controls first.** The normal value, then an invalid value with no SQL in it (letters where a
   number goes, an emoji, a very long string). The second tells you what a generic error looks like
   on this endpoint.
2. **Break, then repair.** One `'` (or `"`, a backtick, `)`), then the same position with the syntax
   balanced again: `''`, a concatenation such as `'||'`, or a trailing comment `-- -`. A real
   injection fails on the odd quote and recovers when balanced. For numbers, `id=43-1` returning row
   42 shows the database did the arithmetic.
3. **Boolean pair.** `' AND '1'='1` against `' AND '1'='2` (bare `AND 1=1` / `AND 1=2` for numbers).
   True must match the baseline and false must differ in content, not in a timestamp. Interleave
   five of each. Then make the decision depend on a computed value (`AND LENGTH('abcd')=4` against
   `=5`); if the answer ignores the arithmetic, a filter is eating characters and
   no query is evaluating them.
4. **Fingerprint the engine.** Syntax only one engine accepts: concatenation (`'a'||'b'`,
   `CONCAT('a','b')`, `'a'+'b'`), `#` comments (MySQL), version functions (`version()`,
   `@@version`, `sqlite_version()`). The engine picks the next step.
5. **Rows rendered → UNION.** Find the column count (`ORDER BY n` until it errors, or add one `NULL`
   at a time to `UNION SELECT`), find which columns are displayed, then place one harmless value in
   a displayed column: `version()`, `current_user`, or your own `bp-sqli-` row. Nothing from tables
   that hold other people's data.
6. **Error text → one value.** When database errors come back, force a type error that carries a
   scalar, for example casting `version()` to an integer on PostgreSQL. One value is enough.
7. **Time, when nothing else differs.** A condition plus a short delay (`pg_sleep`, `SLEEP`,
   `WAITFOR DELAY`) of 3 to 5 seconds, tied to your own row so it runs once and not once per row
   scanned. Ten baseline against ten delayed, interleaved; the delay must follow the condition
   (true waits, false does not) and the requested length (3 s against 6 s).
8. **Out of band,** when timing is noisy and the program allows it: a DNS lookup of your collector
   from an engine function, with a label per parameter. It proves the query ran, nothing more.
9. **Second order.** Store the probe through one feature, trigger the path that reads it (an export
   or report on your own account, an admin search in a tenant you own), and compare with the same
   flow carrying a clean value.
10. **`ORDER BY` and identifiers.** `sort=(CASE WHEN 1=1 THEN name ELSE created_at END)` against
   `1=2`: the order of your own rows must flip with the condition. Or put a subquery that returns
   two rows in the `ELSE` branch; the error then appears when the condition is false.

## The check that separates a real bug from a 200 OK

A quote that breaks the page proves only that the page breaks. The finding is real when all three
of these hold:

1. **The database computed something you chose.** A value only it could produce (version string,
   current user, `43-1` resolving to row 42, your marker coming back through `UNION`), or a boolean or
   time differential that follows conditions you vary, not just the presence of a payload.
2. **It beats the controls.** The invalid-value control and the repaired-quote control do not
   produce the same effect. For timing, the gap exceeds the jitter in ten against ten and scales
   with the requested delay.
3. **It is the backend talking.** An identical "SQL syntax" message for every payload, a block page
   or a 403 from a WAF or CDN is the edge. A positive engine-specific result settles it. For a login
   bypass, an authenticated request afterwards (`/api/me`) must show a logged-in state.

Then stop. One computed value or one repeated differential is the proof; a count of tables at most.
Do not walk the schema, do not read user tables, do not dump. If a secret or personal data appears
by accident, stop, keep a redacted excerpt and report it.

## What triagers reject

- **A 500 on a quote,** or a database error string, with no controlled injection behind it.
- **WAF pages and decoy errors.** Some edges answer with a fake MySQL message whatever the backend.
- **One slow response.** A single delay on a cloud-fronted host is noise.
- **A login that answers 200 without a session.** Many login endpoints always say 200.
- **Booleans that are input stripping.** Quoted and unquoted forms disagree, or the result does not
  follow the computed condition.
- **Scanner output** without a manual reproduction a triager can paste.
- **SQL consoles and query builders that are admin features by design.**
- **"Full database compromise"** claimed from a read, or proven by a dump that broke the rules.
- **Out-of-scope hosts and third-party services,** however vulnerable.

## Chains that make it pay

- **Read of reset or session tokens → takeover.** Prove it on A: read your own fresh reset token
  through the injection and say whose else would come back (see `forgot-password.md`, `ato.md`).
- **Login query injection → signed in as A without the password** (see `auth-bypass.md`).
- **Privileged database user → operating system.** `xp_cmdshell`, `COPY … TO PROGRAM`,
  `INTO OUTFILE` into the web root. Show the privilege (`current_user`, role membership) and stop;
  never enable or run them (see `rce.md`).
- **Database file functions → local files** (`LOAD_FILE`, `pg_read_file`) and the secrets inside
  them (see `lfi.md`).
- **One shared multi-tenant database → rows of org B** read from A's session, with B an org you own
  (see `idor.md`).
- **The parameter resists SQL but feeds another interpreter:** operator objects, expression
  languages, templates (see `nosqli.md` and `ssti.md`).
- **GraphQL resolvers that build SQL** from arguments (see `graphql.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Database error text with no controlled injection | Informative |
| Blind injection proven, low-privilege database user, no sensitive table shown | Medium to High |
| Injection that reads application data, especially without login | High to Critical |
| Login bypass, write access, or a database user able to reach the OS | Critical |

`PR:N` only when you reached it without a session. Base `C:H` on the privileges you showed, not on
rows you read to prove it.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/383127 (a report-screen parameter passed to the database
  unchecked, $25,000)
- https://hackerone.com/reports/273946 (injection in a CMS plugin, $4,500)
- https://hackerone.com/reports/297478 (injection in a public dashboard endpoint)
- https://hackerone.com/reports/531051 (a web service in front of Microsoft SQL Server)

More in the same class:
https://hackerone.com/reports/403616,
https://hackerone.com/reports/2646493,
https://hackerone.com/reports/2051931,
https://hackerone.com/reports/150156,
https://hackerone.com/reports/125932,
https://hackerone.com/reports/206872,
https://hackerone.com/reports/476150,
https://hackerone.com/reports/1895277,
https://hackerone.com/reports/1044716,
https://hackerone.com/reports/952501,
https://hackerone.com/reports/838855,
https://hackerone.com/reports/836079,
https://hackerone.com/reports/298176,
https://hackerone.com/reports/361623,
https://hackerone.com/reports/300176,
https://hackerone.com/reports/358669,
https://hackerone.com/reports/258582,
https://hackerone.com/reports/297534,
https://hackerone.com/reports/301257,
https://hackerone.com/reports/761304,
https://hackerone.com/reports/962889,
https://hackerone.com/reports/592400,
https://hackerone.com/reports/549355,
https://hackerone.com/reports/1039315,
https://hackerone.com/reports/1224660.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-sqli.md` and `skills/hunt-sqli/SKILL.md`. Rewritten in our own words,
cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. One claim in the source (that the
`ORDER BY` subquery trick errors when the condition is true) is corrected here: the error comes from
the `ELSE` branch, so it appears when the condition is false. The report URLs are theirs, unchanged.
See `docs/credits.md`.
