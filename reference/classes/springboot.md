# Spring Boot

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Fingerprints.** The `Whitelabel Error Page` ("no explicit mapping for /error"); the JSON error
  shape `{"timestamp":…,"status":404,"error":"Not Found","path":"/x"}`; `X-Application-Context`
  (Boot 1.x only); `JSESSIONID`; Spring Security's default header set (`Cache-Control: no-cache,
  no-store, max-age=0, must-revalidate` with `Pragma: no-cache` and `Expires: 0`); an
  `XSRF-TOKEN` cookie.
- **The management surface.** `/actuator` returning a `_links` index, `/actuator/health` with
  `{"status":"UP"}`, Boot 1.x endpoints at the root (`/env`, `/mappings`, `/trace`), alternative base
  paths (`/manage`, `/management`) or a separate management port.
- **Generated APIs and docs.** `/v3/api-docs`, `/swagger-ui/index.html`, Spring Data REST answers
  with HAL `_links` and a `/profile` route listing every exposed repository.
- **Extra consoles.** `/h2-console`, `/jolokia`, `/actuator/jolokia`, `/actuator/gateway/routes`,
  `/functionRouter`.
- **A proxy that filters paths.** An edge rule blocking `/actuator` or `/admin` while Tomcat and
  Spring parse the path differently (`;` path parameters, trailing slashes, suffixes).
- **Serialized Java.** Base64 starting `rO0AB` in cookies or parameters,
  `application/x-java-serialized-object`, polymorphic JSON with `@class` or `@type` fields.
- **White-box smells (with reachability, not alone).**
  `management.endpoints.web.exposure.include=*`, `show-values=ALWAYS`, `spring.h2.console.enabled`
  with `web-allow-others`; `SpelExpressionParser` or `parseExpression` fed by request data,
  especially with `StandardEvaluationContext`; a controller that returns user input as the view
  name; entities bound straight from the request (`@ModelAttribute` on a JPA entity);
  security matchers written for different patterns than the `@RequestMapping` they guard;
  `enableDefaultTyping` or `@JsonTypeInfo(use = Id.CLASS)`; `ObjectInputStream.readObject`.

## Tests

**Setup.** Two low-privileged accounts you own, A and B, and anonymous first. An OOB collector with
a fresh subdomain per test and a marker (`bp-<random>`). The actuator is read-only for you: **never**
POST to `shutdown`, `restart`, `refresh`, `env`, `loggers` or `gateway/routes`, and do not trigger
`heapdump` without the program's permission. Generating a dump pauses the JVM, and the file holds
other users' sessions and the app's secrets.

1. **Find the surface.** GET `/actuator`, the Boot 1.x paths, the alternative base paths and the
   management port if it is in scope. Baseline: `/actuator/bp-<random>` (a 404 in actuator style)
   and a path outside the app (the plain 404). "Exposed" means actuator-shaped JSON; a login page,
   the SPA's index or a Whitelabel page with 200 is not.
2. **Read the harmless endpoints.** `health` (component details may name databases and hosts),
   `info`, `mappings` (every route, including ones the UI never calls), `configprops`, `beans`, `env`.
   In `env`, check the masking: Boot 3 shows `******` for every value by default, Boot 2 masks keys
   whose names look sensitive and leaves the rest, so secrets under odd names still show.
3. **Sensitive endpoints, existence only.** For `httptrace` or `httpexchanges`, `logfile` and
   `sessions`, first send a request that carries your marker, then find that entry and nothing else.
   It proves other users' traffic would be there without reading any of it. For `heapdump`, the
   link in the index is the evidence; if the program allows a download, search it only for a marker
   you planted and delete the file. For `jolokia`, read `version` and `list`; no `exec` or `write`.
4. **Edge rules that Tomcat reads differently.** Where the proxy blocks a path, compare the blocked
   path with `/bp/..;/actuator/env`, `/actuator;bp=1/env` and an encoded dot segment. Where Spring
   Security guards `/admin` for admins, try `/admin/` and `/admin.json` as A (trailing slashes and
   suffixes matched by default on older versions). Baseline each trick against a path that does
   not exist.
5. **Expression injection.** In fields that end up in messages, templates, validation errors or
   dynamic queries, send `#{7*7}` and `${7*7}` next to your marker. If `49` comes back, send a second,
   different expression to rule out a calculator feature, then one benign value only the JVM knows,
   such as `T(java.lang.System).getProperty('java.version')`. No OS command. Where a parameter picks
   the Thymeleaf view or fragment, test the preprocessing form `__${7*7}__::x` (see `ssti.md`).
6. **Function routing.** On `/functionRouter`, set `spring.cloud.function.routing-expression` to a
   delay (`T(java.lang.Thread).sleep(5000)`) and then to none, twice each. A delay that follows the
   header proves evaluation.
7. **Data binding.** On Spring Framework 5.3.0–5.3.17 or 5.2.0–5.2.19 with JDK 9+ and a WAR on
   Tomcat, bind a harmless property under `class.module.classLoader` with a value of the wrong type.
   A 400 where an unknown parameter gives 200 shows the binder walks into the class loader. Never
   touch the access-log valve: it writes a file and changes logging for the whole server. Then add
   `role`, `admin` or `owner.id` to create and update forms and see what persists (`api-misconfig.md`).
8. **H2 console.** If the page loads and does not say remote connections are disabled, and the
   program allows it, connect to a fresh in-memory database you name (`jdbc:h2:mem:bp<random>`),
   never the app's, and run `SELECT H2VERSION()`. Describe function aliases as the code-execution
   step; do not create one.
9. **Java deserialization.** For an `rO0AB` blob, a DNS-only gadget (URLDNS) with your marker is the
   benign probe (see `deserialization.md`).

## The check that separates a real bug from a 200 OK

Spring returns 200 for a lot of things that are not the actuator: a login form, an SPA fallback, a
Whitelabel page behind a custom handler. The finding is real when:

1. **The body is the endpoint.** Actuator JSON or HAL links, with the content you claim: an unmasked
   value, your marker inside a trace or log, a `heapdump` link. `******` is masking working.
2. **A secret is live.** Confirm it with one read-only call that shows what it opens, per
   `source-leak.md`. A value that only looks secret is not a finding.
3. **Evaluation, twice.** Two different expressions, two right answers, computed server-side; or a
   delay that tracks the header.
4. **The trick is the only difference.** The blocked path stays blocked without it, and the same
   trick on a path that does not exist does not return the content.
5. **A response, not a version.** For the advisories, the discriminating answer above, not a banner.

Then stop. One endpoint read, one benign expression, one binding error is the proof.

## What triagers reject

- **`health` and `info`** with status and build data. Many apps expose them on purpose.
- **Whitelabel pages, stack traces, `X-Application-Context`,** version banners.
- **`env` with masked values only,** or `mappings` and `beans` with no reachable unprotected route
  behind them.
- **Swagger or OpenAPI documents on their own.**
- **"I downloaded the heap dump"** with no permission, or with real users' data pasted in.
- **Calling `shutdown` to show it works.** That is DoS.
- **An H2 console that refuses remote connections.**
- **`49` from Angular or Vue in the browser,** or from a feature that does maths by design.

## Chains that make it pay

- **`mappings` → internal route without auth → data or action across accounts** (see
  `shadow-api.md`, `auth-bypass.md`, `idor.md`).
- **`env`, `configprops` or a dump → database, broker or cloud credentials** (see `source-leak.md`,
  `cloud-misconfig.md`).
- **Traces or `sessions` with other users' session IDs → hijack** (see `session.md`, `ato.md`;
  describe it, do not use one).
- **Writable `env` plus `refresh` (Spring Cloud) → a property that loads remote configuration →
  code execution.** Show the write is accepted only if the program agrees, with a property no code
  reads, and reset it (see `rce.md`).
- **Gateway actuator → route definitions with expressions → code execution or an internal proxy**
  (see `rce.md`, `ssrf.md`).
- **SpEL or Thymeleaf preprocessing → code execution** (see `ssti.md`, `rce.md`).
- **Polymorphic JSON or Java serialization → gadget chain** (see `deserialization.md`).
- **An SSRF elsewhere reaching the management port** (see `ssrf.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| `health`, `info`, Whitelabel page, version | Informative |
| `mappings`, `beans`, `configprops` with nothing secret | Low |
| Proxy rule skipped to reach the actuator | Rated by what the endpoint reached gives |
| `env` with a live secret, traces or sessions of other users | High |
| `heapdump` exposed | High to Critical, by what the dump holds |
| SpEL, function routing, Spring4Shell or H2 console code execution | Critical |

A management endpoint is only as severe as its content. Name the secret or the data that crossed
the boundary, and say whether it is anonymous or needs a login.

## Public reports

None in the reference library's verified set for this class. The patterns come from its
methodology notes, not from cited disclosures.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`skills/hunt-springboot/SKILL.md` and `skills/triage-validation/SKILL.md`. Rewritten in our own
words, cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. One claim in the source is corrected
here: `/actuator/env` does not list every secret in clear, since Boot masks sensitive keys and
Boot 3 masks every value by default. The source's exploit steps that write files or change routes
and configuration are replaced with read-only checks. See `docs/credits.md`.
