# Host header injection

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **The server writes absolute URLs.** Password reset, email verification, invitations, magic
  links, share and export links, notification emails; `Location` on redirects, canonical and
  `og:url`, script and asset URLs, `<base href>`, a generated `redirect_uri`, OIDC discovery fields
  (`issuer`, `authorization_endpoint`, `jwks_uri`).
- **Headers a proxy is trusted to set.** `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`,
  `X-HTTP-Host-Override`, `Forwarded: host=…`, and `X-Forwarded-Proto` or `X-Forwarded-Port` when
  they become part of a URL. Framework trust settings decide which one wins: `USE_X_FORWARDED_HOST`
  in Django, `trust proxy` in Express, and their equivalents elsewhere.
- **Routing by name.** A reverse proxy or ingress that picks its upstream from `Host`
  (Kubernetes ingress, one vhost per tenant, wildcard routing for `*.target.example`), a default
  vhost that answers any name, internal vhosts (`admin`, `internal`, `staging`) on the same front
  door.
- **Path overrides.** `X-Original-URL` and `X-Rewrite-URL` on IIS and ASP.NET style stacks and some
  gateways, sitting behind an edge that blocks paths.
- **Response markers.** A random `Host` gets a normal page instead of 400, 404 or 421; your value
  shows up in the body, in `Location` or in `Set-Cookie` attributes.
- **White-box smells (with reachability, not alone).** Email links built from `request.host`,
  `req.headers.host`, `$_SERVER['HTTP_HOST']`, `request.get_host()` or
  `url_for(..., _external=True)`; `ALLOWED_HOSTS = ['*']`; no fixed `SERVER_NAME` or base URL;
  `trust proxy` set to true with no fixed proxy list.

## Tests

**Setup.** A domain of your own with DNS and HTTP logging (`attacker.example`) and a fresh label for
every test. B is the victim and you own B's mailbox; A is the attacker, often with no session.
Reset links are requested for B only, never for anyone else. A client that can send any `Host`,
two `Host` headers and absolute-form request lines.

1. **Baseline.** A normal request, then the same with `Host` set to a random unknown name. If the
   edge answers 400, 404 or 421, `Host` itself is out; the forwarded headers may still pass.
2. **Reflection sweep, one header per request.** `Host`, `X-Forwarded-Host`, `X-Host`,
   `X-Forwarded-Server`, `X-HTTP-Host-Override`, `Forwarded`, each with its own label. Search body
   and headers for it. Then forms that slip past an edge that checks the name: junk in the port
   (`target.example:bp123`), a second `Host` header, an absolute-form request line with the real
   host and a foreign `Host`, a header line indented with a space.
3. **Reset poisoning.** Request a reset for B with each candidate that reflected, one per request,
   and one control without it. Open B's mailbox and read the host of every link. Do the same for
   verification, invitation and magic-link emails.
4. **Token delivery and use.** If a link points to your label, open it as B: the token reaches your
   log. Note whether anything fetched it with no click (mail scanners, link previews). Then use that
   token on the real host to set B's password. That is the whole proof.
5. **Cached responses.** If the reflection lands in a cacheable page, move to `cache-poison.md`:
   busted key and a clean second client.
6. **Routing SSRF.** A normal request line with `Host` set to your label. A DNS or HTTP hit from the
   target's infrastructure means the front door routes by name. Then `localhost`, an internal name
   seen in certificates or DNS, or `169.254.169.254` with a read-only path on the request line.
   Compare each with the unknown-name baseline.
7. **Path override.** `X-Original-URL: /bp-<random>` on a request for `/`: a 404 for your path means
   the header is honoured. Then a path the edge denies, compared with the denial you get asking for
   it directly.
8. **OAuth and OIDC.** Ask for the discovery document with a forwarded host and see whether `issuer`
   and the endpoints move. On the authorization flow, see whether a generated `redirect_uri` or form
   action carries your label. It only counts when B's code lands on your log (see `oauth.md`).

## The check that separates a real bug from a 200 OK

Host values get echoed everywhere, and an echo is rarely a bug. The finding is real when these hold:

1. **The value lands where it matters.** For a reset, the email in B's mailbox carries your host in
   the token link; many mailers use a fixed base URL whatever the HTTP response showed. For routing,
   a hit or content from the place you pointed at, coming from the target's side. For an override, a
   response for the overridden path that differs from the denied direct request.
2. **The token works.** The token captured on your log resets B's password on the real host, or the
   OAuth code logs in as B. A link to your host whose token is bound to something you cannot supply
   is not a takeover.
3. **B's part is stated.** B clicks the link, or a scanner fetches it with no action by B. Say which;
   it sets `UI`.
4. **Others are affected.** A reflection that only reaches your own uncached response, with no
   email, no cache and no routing, is not the finding.

Then stop. One reset of B's own account; afterwards set B's password again and end B's sessions. For
routing, one internal answer on a harmless path.

## What triagers reject

- **A reflected `Host` in a response only you receive:** no cache, no email, no routing.
- **A 2xx on the reset request with the header added,** while the email link still uses the real
  host.
- **Tricks the edge drops.** A status that changes while the body stays byte-identical to the
  baseline usually means the front door normalised your value away.
- **A one-click takeover written up as zero-click.**
- **A redirect to your host from your own request:** an open redirect at most (see
  `open-redirect.md`).
- **A DNS hit from a routing probe with nothing returned or reached** (see `ssrf.md` for what reach
  needs).
- **Resets requested for anyone but B.**

## Chains that make it pay

- **Reset or magic-link poisoning → token on your host → takeover** (see `forgot-password.md` and
  `ato.md`).
- **Unkeyed forwarded host → cached script `src` or redirect → every visitor** (see
  `cache-poison.md` and `xss.md`).
- **Routing by `Host` → internal services or cloud metadata** (see `ssrf.md` and
  `cloud-misconfig.md`).
- **Path override → past the edge's rules to admin routes** (see `auth-bypass.md`).
- **OIDC discovery or `redirect_uri` built from the host → authorization code to you** (see
  `oauth.md`).
- **Smuggled `Host` → an internal virtual host** (see `http-smuggling.md`).
- **Invitation or verification links on your host → a verified account or team access you should
  not have** (see `business-logic.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Reflection with no cache, no email and no routing | Informative or Low |
| Poisoned verification or invitation links, or an override reaching harmless routes | Low to Medium |
| Routing SSRF to an internal service | Medium to High |
| Cached script or redirect served to every visitor | High |
| Reset or magic-link token delivered to your host and redeemed after one click | High |
| The same with no click needed (a fetcher opens the link) | Critical |

The click decides most of the rating: score `UI:R` unless you showed the token arriving with no
action by B.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/1096609 (web cache poisoning through the `Host` header, $2,900)

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-host-header.md` (no report URLs), `docs/disclosed-reports/hunt-cache-poison.md`
(the one URL), `skills/hunt-host-header/SKILL.md` and `skills/triage-validation/SKILL.md`. Rewritten
in our own words, cut to what the discoverer and the validator need, and reorganised around
bountyproof's two accounts, negative control first and stop at the primitive. The sources say
Django, Rails and Express all read `X-Forwarded-Host` through `get_host()`; that call is Django's
alone, and Django and Express honour the header only when configured to. They also rate reset
poisoning Critical by default, corrected here to High when the victim has to click. The
report URL is theirs, unchanged. See `docs/credits.md`.
