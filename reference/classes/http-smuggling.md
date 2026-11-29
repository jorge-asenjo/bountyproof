# HTTP request smuggling

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Two HTTP parsers in a row.** A CDN, load balancer, WAF or reverse proxy in front of an app
  server: a `Via`, `X-Cache` or `X-Served-By` header, error pages in one style and normal pages
  served by another `Server`, a front-end that adds headers the app then trusts.
- **A protocol change between hops.** The edge offers HTTP/2 (or HTTP/3) to clients while the
  origin speaks HTTP/1.1. The edge rewrites each request into HTTP/1.1, and that rewrite is where
  length disagreements come back.
- **Odd answers that come and go.** A request that usually works occasionally returns 400, 405 or a
  404 for a path you never asked for, or a response that looks like someone else's.
- **Older or home-made proxies.** Older HAProxy or Apache Traffic Server releases, Apache with
  `mod_proxy_ajp` in front of Tomcat, in-house gateways written in Python or Go. Fingerprint the
  stack and check its known advisories before probing.
- **Edges that rewrite headers.** Transform rules that change case, concatenate or decode header
  values, and `Connection:` lists that make a hop drop named headers.
- **White-box smells (with reachability, not alone).** A proxy that reads `Content-Length` and
  forwards `Transfer-Encoding` untouched; `Transfer-Encoding` compared loosely (contains `chunked`)
  on one side and strictly on the other; both length headers accepted together; tolerance for
  spaces before the colon, folded lines or bare `\n`; an HTTP/2 to HTTP/1.1 conversion that copies
  `content-length` or lets CR or LF through inside header values.

## Tests

**Setup.** A client that sends exact bytes: you choose `Content-Length`, `Transfer-Encoding`, line
endings and connection reuse, with automatic length fixing turned off. A client that can send
HTTP/2 headers the normal libraries refuse. A unique marker (`bp-desync-<random>`). Accounts A and
B only if the program asks for an impact demonstration. **Safety first:** a front-end usually pools
its connections to the origin, so a poisoned connection can hand your smuggled prefix to the next
user's request. Timing probes only touch your own request; differential probes can touch others.
So: timing first, a low-traffic endpoint without authentication, one request at a time, off peak
hours, and stop at the first clean confirmation.

1. **Fingerprint and baseline.** Median response time of a normal POST over several tries; which
   protocols the edge offers; who answers a malformed request (edge or origin). An edge that
   rejects any request carrying both `Content-Length` and `Transfer-Encoding` with a 400 is likely
   strict on HTTP/1.1; move on to the HTTP/2 tests.
2. **CL.TE timing probe, first.** Both headers, with `Content-Length` covering only part of a
   chunked body (for example `Content-Length: 4` and the body `1\r\nA\r\nX`). A front-end that uses
   the length forwards a chunk with no end; a back-end that uses chunking waits for the rest, so
   this request hangs until the back-end gives up. The same request with consistent lengths is
   your control.
3. **TE.CL timing probe, second.** A chunked body that ends at once (`0\r\n\r\n`) with a
   `Content-Length` larger than that. A front-end that uses chunking forwards five bytes; a back-end
   that uses the length waits for more. Run this only after step 2 came back clean: on a CL.TE
   system it leaves a stray byte on a shared connection.
4. **`Transfer-Encoding` variants, one at a time, through the same timing probes.** A space before
   the colon, a tab, `xchunked`, `chunked, identity`, a duplicate header, a folded line. Each one
   tests whether one hop hides the header from the other.
5. **HTTP/2 downgrade.** Over HTTP/2, a `content-length` that disagrees with the real body (H2.CL),
   a `transfer-encoding: chunked` header that HTTP/2 forbids (H2.TE), and CR or LF inside a header
   value. Use the timing form first: a declared length longer than the body, or a chunked body with
   no final chunk.
6. **Endpoints that ignore the body length.** Some back-end routes (static files, redirects) never
   read the body, so whatever you send becomes the start of the next request on that connection.
   Probe with your own follow-up on the same connection.
7. **Confirm with one differential.** Only after a repeatable timing result: an attack request whose
   smuggled prefix asks for a path that does not exist and carries your marker
   (`GET /bp-desync-<random> HTTP/1.1` plus a dummy header line to absorb what follows), then at once
   your own normal request on a new connection. If your normal request comes back as the 404 for the
   marker path, the two hops disagree and the queue is yours. Two successes at most.
8. **Front-end rules.** If the edge blocks a path, smuggle a read-only request for it and compare
   with the edge's denial of the same path sent directly. No state-changing requests.

## The check that separates a real bug from a 200 OK

Desync evidence is easy to imagine and easy to misread. The finding is real when these hold:

1. **The hang is the back-end's, and it repeats.** The ambiguous probe hangs for the same fixed
   time in most of several tries, interleaved with controls that return at baseline every time. That
   time is the server's own read timeout, not something your payload sets; a one-off slow answer
   or delays that wander are noise.
2. **A second request changes.** Your follow-up, on its own connection, receives the response meant
   for your smuggled prefix (the marker path's 404, or an error naming your prefix). Your attack
   request coming back strange is not enough.
3. **You can name the pair.** Which hop honours which length (`CL.TE`, `TE.CL`, `H2.CL`, `H2.TE`, or
   the back-end ignoring the length) and which header form did it. Triage reproduces from that.

Then stop. Describe what the shared queue would allow (capturing requests, poisoning the cache,
skipping front-end rules) instead of doing it. If the program wants an impact demonstration, agree
it with them first and use B's own request only; discard anything that is not B's.

## What triagers reject

- **A 400 to a request with both length headers.** The parser refused the ambiguity; that is the
  fix working.
- **Latency that does not repeat,** or delays that vary from try to try.
- **A single 502 or 400** after a probe. Parsers disagreeing on garbage is not a desync.
- **Your own attack response looking odd** with no second request affected.
- **Scanner output** marked "possible smuggling" with no manual timing and differential.
- **Impact shown on real users:** captured headers of other people or a poisoned live cache. That
  breaks the rules and can cost the report and the account.
- **Bugs in the edge vendor's own parser,** which the target may close and send to the vendor.
  Check both scopes before writing.
- **HTTP/2 from end to end** with no downgrade: there is no second parser to disagree with.

## Chains that make it pay

- **Desync → any URL stored with your response → stored XSS for every visitor** (see
  `cache-poison.md` and `xss.md`).
- **Desync → the next request's headers attached to your prefix → session tokens captured →
  takeover at scale.** Described, never run on real traffic (see `session.md` and `ato.md`).
- **Desync → front-end path rules skipped → internal or admin routes** (see `auth-bypass.md`).
- **Smuggled `Host` → an internal virtual host on the same pool** (see `host-header.md`).
- **Smuggled request carrying the headers the edge normally adds** (client IP, client certificate,
  identity) → trust the back-end gives only to the edge (see `auth-bypass.md`).
- **Reflected XSS delivered inside someone else's response,** with no link to click (see `xss.md`).
- **Desync + an on-site redirect → the next user's script import sent to your host** (see
  `open-redirect.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Timing evidence only, no differential | Informative (needs validation) |
| Confirmed desync, no route to impact named | Medium |
| Confirmed desync with front-end rules skipped or a cacheable path reached | High |
| Request capture or site-wide cache poisoning, shown with the program's agreement | Critical |

A confirmed desync matters on its own because the connection pool is shared, but rate only what you
proved. Use `AC:H` when the result depends on timing luck or on traffic you cannot control.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/488147 (a desync on a caching front-end turned a sign-in page into
  cached stored XSS, $18,900)
- https://hackerone.com/reports/510152 (a bypass of the fix for that same issue, $20,000)
- https://hackerone.com/reports/1211724 (HTTP/2 request smuggling, $7,500)
- https://hackerone.com/reports/1478633 (an edge header-transform rule with hex encoding opening a
  desync, $6,000)
- https://hackerone.com/reports/737140 (a CL.TE desync hijacking neighbouring customers' requests,
  leading to mass takeover)
- https://hackerone.com/reports/771666 (a desync behind a CDN capturing other users'
  `X-Access-Token` headers in bulk)

More in the same class:
https://hackerone.com/reports/2280391,
https://hackerone.com/reports/2327341,
https://hackerone.com/reports/726773,
https://hackerone.com/reports/740037,
https://hackerone.com/reports/1667974,
https://hackerone.com/reports/867952.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-http-smuggling.md`, `skills/hunt-http-smuggling/SKILL.md` and
`skills/triage-validation/SKILL.md`. Rewritten in our own words, cut to what the discoverer and the
validator need, and reorganised around bountyproof's two accounts, negative control first and stop
at the primitive. The sources describe the timing test as a slow follow-up request whose delay the
payload can tune; that is corrected here, since in the standard probe the ambiguous request itself
hangs for the back-end's own read timeout. The report URLs are theirs, unchanged. See
`docs/credits.md`.
