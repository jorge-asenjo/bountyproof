# SSRF

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **The server fetches something you name.** Parameters such as `url`, `uri`, `link`, `src`,
  `source`, `feed`, `image`, `avatar_url`, `callback`, `webhook`, `endpoint`, `target`, `dest`,
  `host`, `proxy`; paths like `/preview`, `/unfurl`, `/fetch`, `/proxy`, `/import`, `/render`,
  `/screenshot`, `/export`, `/pdf`, `/webhooks/test`.
- **Features that fetch on purpose.** Link previews, import from URL, remote attachments, avatar
  from URL, webhooks and their "send a test" button, feed readers, integrations that ask for a base
  URL, OIDC discovery and JWKS URLs, `request_uri`, SAML metadata URLs. Stored URLs count too: a
  profile website or an integration setting that a background job fetches later.
- **Renderers and converters.** HTML to PDF, screenshots, social cards, invoices built with a
  headless browser or wkhtmltopdf; SVG and XML parsed on the server (`<image href>`, external
  entities); media and office converters that follow references inside the file (playlists, linked
  images).
- **Relays that are not HTTP.** A TURN server for WebRTC that relays to any peer address, a
  "clone this repository" field handed to `git`, SMTP or database connection testers.
- **Response hints.** A connection error, a timeout or the title of a fetched page in the response;
  your receiver logs a library `User-Agent` (`python-requests`, `Go-http-client`, `node-fetch`,
  `HeadlessChrome`). The host runs on AWS, GCP, Azure or Kubernetes, where metadata and cluster
  APIs sit one hop away.
- **White-box smells (with reachability, not alone).** An HTTP client called with a request field
  (`requests.get(body["url"])`, `fetch(req.query.url)`, `http.Get(u)`); redirects followed by
  default; a validator that resolves the name, checks the IP, then fetches by name again; string
  blocklists (`startsWith("http://127")`); one parser for the check and another for the fetch;
  libcurl with every protocol left on.

## Tests

**Setup.** An out-of-band receiver you control that logs DNS and HTTP with source IP and the full
request, and a fresh label on it for every parameter and every request. A redirector of your own
that answers 30x to an address you choose. Account A is usually enough; for stored URLs fetched
later, B helps show who triggered the fetch. Never aim the fetcher at hosts you do not own.

1. **Inventory.** Every parameter, header and file format that carries a URL or a host name,
   including stored settings and documents the server parses.
2. **Prove the fetch, one sink at a time.** One label, one parameter, one request; wait a minute or
   two, then read the log. Note source IP, `User-Agent`, DNS only or full HTTP, and which of your
   headers were forwarded. A parameter with no hit is a result: write it down, it tells the fixer
   which field is live.
3. **Blind or full-read.** Point the sink at a page of yours with a unique body. If that body (or
   its title or length) comes back, you have full-read. Only status or timing changes: semi-blind.
   Nothing: blind.
4. **Baselines before anything internal.** Record the answer for your receiver (success), a closed
   port on your host (refused), an unused documentation address such as `192.0.2.1` (timeout) and a
   name that does not resolve. That is what "nothing" looks like here.
5. **Internal targets, read-only.** `127.0.0.1` and `localhost` on the app's own port; the cloud
   metadata root (`169.254.169.254/latest/meta-data/` on AWS; GCP wants `Metadata-Flavor: Google`
   on `metadata.google.internal/computeMetadata/v1/`; Azure wants `Metadata: true` and an
   `api-version`). AWS with IMDSv2 enforced answers 401 to a GET without a token: that status alone
   shows reach. Stop at a non-secret path (`instance-id`, the metadata index). Do not fetch role
   credentials; if a secret shows up anyway, redact it, never use it, and say so in the report.
6. **Filter bypasses, one at a time, only against a filter you saw reject the plain form.** Other
   spellings of the address (`2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`, `0`), IPv6 forms
   (`[::1]`, `[::ffff:127.0.0.1]`), a name you own that resolves to an internal address, your
   redirector answering 302 (or 307 for POST), DNS rebinding with a short TTL (a handful of tries,
   no more), userinfo and fragment confusion (`allowed.example@127.0.0.1`,
   `127.0.0.1#@allowed.example`), and values encoded once more than the filter decodes.
7. **Other schemes.** `file:///etc/hostname` for one harmless file. `gopher://` and `dict://` only
   to show the scheme is accepted, aimed at your own receiver. Never send commands to an internal
   service: no Redis writes, no flushes, no mail.
8. **Renderers.** Put an `<img>`, an `<iframe>` or a small `fetch()` aimed at your receiver into the
   HTML the PDF or screenshot service renders, then the internal address, and look for its content
   in the output.
9. **Stored URLs.** Save a receiver label in the field, trigger the job (or wait), and record the
   delay and the component that fetched.
10. **Relays.** Ask a TURN relay to allocate an internal peer and compare with a public peer you own.

## The check that separates a real bug from a 200 OK

SSRF reports die in the gap between "the server fetched my URL" and "the server reached something I
could not". The finding is real only when all three hold:

1. **The fetch is real and attributed.** A DNS and HTTP hit on a label used by exactly one request on
   one parameter, from the target's address space. A hit carrying a browser `User-Agent` from your
   own IP is a client-side fetch. A URL echoed in an error, a parser exception or a delay prove
   nothing on their own.
2. **Reach beyond the internet.** Content from an internal or link-local endpoint (metadata index,
   an internal banner, a page served only on localhost), or a repeatable difference between an
   internal target and all four baselines that parsing or DNS cannot explain, such as the IMDSv2
   401 or an open port answering differently from a closed one, several times over.
3. **The filter really ran.** For a bypass, show the plain form rejected and the bypass form
   reaching, side by side.

Then stop. One internal response on a non-secret path is the proof. No port sweeps beyond the two or
three ports the differential needs, no credentials pulled or used, no writes to internal services.

## What triagers reject

- **An inbound hit and nothing else** from a feature that fetches URLs by design: webhooks, link
  previews, image proxies.
- **URL echoes and parser errors** read as fetches. No hit on a unique label means no request left.
- **Client-side fetches.** The victim's browser made the call; that is XSS or CSRF territory.
- **Timing alone.** DNS, validators and rate limits all change response times.
- **"Metadata access"** with no metadata in any response, and "internal scan" with no internal hit.
- **Fetchers boxed in by design:** an egress proxy with no internal routes. Show reach or expect
  informative.
- **Admin-set URLs in self-hosted products** where configuring the target is the admin's job. Name
  the low-privilege path that sets it.
- **Requests sent to third parties** "to prove reach". Your own hosts only.

## Chains that make it pay

- **Metadata → cloud role credentials.** Describe what the role could reach; do not use it (see
  `cloud-misconfig.md`).
- **Internal control planes:** Kubernetes API, kubelet, Spring Boot actuators, search and cache
  admin ports (see `k8s.md` and `springboot.md`).
- **Renderer → `file://` → local file read** (see `lfi.md`).
- **Gopher to an unauthenticated internal service → code execution.** Report the accepted scheme
  and the reachable port; the write is impact you describe (see `rce.md`).
- **A repository URL handed to `git`, or a file handed to a media tool:** the tool's own options turn
  a fetch into execution (see `rce.md`).
- **Open redirect on an allowed host → allowlist bypass** (see `open-redirect.md`).
- **Upload of SVG or XML parsed on the server → fetch** (see `file-upload.md`).
- **OIDC discovery, JWKS or `request_uri` → SSRF before login** (see `oauth.md`).
- **An LLM tool that fetches URLs → SSRF through a prompt** (see `llm-ai.md`).
- **`Host` steering the front-end's upstream → routing SSRF** (see `host-header.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Blind fetch to your own host from a feature that fetches by design | Informative or Low |
| Semi-blind with a proven internal differential (link-local answer, open port) | Low to Medium |
| Full-read of internal services, or one local file | Medium to High |
| Metadata response with credentials reachable | High to Critical |
| Proven primitive with a described chain to code execution or cluster access | Critical |

The cheat sheet's internal SSRF row is the floor for a proven internal hit. Use `S:C` only when the
reach crosses into another authority, such as the cloud account behind the metadata service.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/2262382 (a critical SSRF through an analytics and reporting
  feature, $25,000)
- https://hackerone.com/reports/826361 (a project import's remote attachment URL fetched internal
  addresses, $10,000)
- https://hackerone.com/reports/1960765 (a chat link-preview endpoint reaching internal services,
  partly blind, $6,000)
- https://hackerone.com/reports/1409727 (full-read SSRF through an "import as document" feature,
  $5,000)
- https://hackerone.com/reports/333419 (a WebRTC TURN relay forwarding TCP and UDP to internal hosts
  and metadata, $3,500)
- https://hackerone.com/reports/341876 (the metadata service reached through SSRF, ending in root
  on a subset of containers)

More in the same class:
https://hackerone.com/reports/2429894,
https://hackerone.com/reports/746024,
https://hackerone.com/reports/671935,
https://hackerone.com/reports/398799,
https://hackerone.com/reports/374737,
https://hackerone.com/reports/892049,
https://hackerone.com/reports/1062888,
https://hackerone.com/reports/2301565,
https://hackerone.com/reports/3176157,
https://hackerone.com/reports/265050,
https://hackerone.com/reports/347139,
https://hackerone.com/reports/707014,
https://hackerone.com/reports/826097,
https://hackerone.com/reports/811136,
https://hackerone.com/reports/429617,
https://hackerone.com/reports/1719719,
https://hackerone.com/reports/305974,
https://hackerone.com/reports/1624140,
https://hackerone.com/reports/2035332,
https://hackerone.com/reports/530974,
https://hackerone.com/reports/632101,
https://hackerone.com/reports/590020,
https://hackerone.com/reports/549882,
https://hackerone.com/reports/1189367,
https://hackerone.com/reports/878779,
https://hackerone.com/reports/508459,
https://hackerone.com/reports/398641,
https://hackerone.com/reports/644238,
https://hackerone.com/reports/3024673.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-ssrf.md`, `docs/disclosed-reports/hunt-oauth.md` (one URL, an SSRF in
a token endpoint), `skills/hunt-ssrf/SKILL.md` and `skills/triage-validation/SKILL.md`. Rewritten in
our own words, cut to what the discoverer and the validator need, and reorganised around
bountyproof's two accounts, negative control first and stop at the primitive. The source's Redis
probe over gopher (a flush of the whole store) is dropped here because it destroys data; the scheme
is proven against your own receiver instead. The report URLs are theirs, unchanged. See
`docs/credits.md`.
