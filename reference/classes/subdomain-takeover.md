# Subdomain takeover

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **DNS that points to someone else's platform.** A `CNAME` into a provider namespace: static
  hosting (`*.github.io`, `*.gitlab.io`, `*.netlify.app`), object storage (`*.s3.amazonaws.com`,
  S3 website endpoints, `*.blob.core.windows.net`), app platforms (`*.azurewebsites.net`,
  `*.cloudapp.azure.com`), CDN services, and hosted help-desk, docs or status pages.
- **The thing at the other end is gone.** The CNAME target does not resolve; a delegated zone
  answers `SERVFAIL` or `REFUSED` from its name servers; the host returns the provider's
  "nothing here" page (`NoSuchBucket`, a missing Pages site, an unknown-domain error from a CDN, a
  deleted deployment or project).
- **A lapsed domain in the chain.** The CNAME or an SPF `include:` points to a domain whose
  registration expired. Claiming it means buying it, which needs the program's agreement.
- **A records to released cloud addresses.** Rare and a lottery to claim; usually skip.
- **Where they hide.** Old campaign and launch hosts, `staging.`, `preview.`, `beta.`, `docs.`,
  `status.`, `help.`, `cdn.`, `assets.`, brands the company bought; certificate transparency logs;
  subdomains named in JS bundles, CSP headers, CORS allowlists and OAuth `redirect_uri` lists; mail
  records (`selector._domainkey`, SPF includes, MX).
- **White-box smells (with reachability, not alone).** Infrastructure code where the DNS record
  outlives the resource it pointed to; teardown scripts that delete the app but not the record; a
  wildcard `*.target.example` CNAME to a provider.

## Tests

**Setup.** Your own account on each provider, free tier. A marker file with a random name
(`bp-<random>.html`) holding one plain line with your handle and the date: no script, no form, no
redirect, nothing at `/` if the provider lets you choose. Read the program rules first: some exclude
takeovers, some want a report before any claim. Spend nothing (domain purchases, paid plans) without
the program's agreement. B is your own test account on the main app, for any chain you need to show.

1. **Confirm the record and what it points to.** Follow the CNAME chain and any NS delegation to the
   end, resolve the final name, and fetch the subdomain over HTTP and HTTPS. Do the same for a live
   sibling on the same provider: that is your baseline for a claimed resource.
2. **Check whether the provider lets anyone take the name.** Many platforms now ask for a TXT
   record, add random suffixes or hold deleted names for a while. Public fingerprint lists tell you
   what to expect, but the claim is the test. If the name cannot be bound to your account, stop:
   it is informative.
3. **Claim, minimally.** Create the resource with exactly that name (the bucket in the right region,
   a Pages site with that custom domain, an app or CDN service with that host) and upload only the
   marker file.
4. **Verify from outside.** From a clean client, fetch `<subdomain>/bp-<random>.html` over HTTP, and
   over HTTPS if the provider issued a certificate. Keep the DNS answers, the response and a
   screenshot with the address bar, all timestamped.
5. **Read what the name is trusted for, without touching users.** Does the main app set cookies with
   `Domain=.target.example`? Is the host in a CSP `script-src` or `frame-src`, a CORS allowlist, an
   OAuth `redirect_uri` list or wildcard, a `postMessage` origin check, a script tag on the main app,
   or a mail record? Collect each from headers, config or JS.
6. **Show one chain on B only, if the rating depends on it.** For example: sign in as B on the main
   app, open your marker URL, and show your server log receiving B's parent-scoped cookie, then end
   B's session. Or start an OAuth flow as B with `redirect_uri` on the claimed host and show the code
   arriving in your log. Log only while that test runs, and discard every request that
   is not B's.
7. **Hold, report, release.** Keep the claim until triage has checked it, then delete the resource
   and say so in the report. Leave nothing running.

## The check that separates a real bug from a 200 OK

A dangling record is a candidate, not a takeover. The finding is real when these hold:

1. **You control what the subdomain serves.** Your marker, at its random path, served under the
   target's subdomain to a clean client. A provider error page, an NXDOMAIN or a scanner hit is not
   control.
2. **The name is the target's and in scope.** The subdomain sits under a domain the program lists
   (or a wildcard it lists), and the record is the company's own, not a customer's vanity domain
   pointed at the company's platform.
3. **Trust is shown, not assumed.** A subdomain is a different origin from the main app. Script on
   your host cannot read the app's pages or its host-only cookies. What it can do: receive cookies
   scoped to the parent domain (HttpOnly ones too, because the browser sends them in the request),
   set cookies for the parent domain, and pass any allowlist that trusts the name. Each impact you
   claim needs the header or config that grants it.

Then stop. One marker file, one screenshot, nothing else served. Release the resource after triage.

## What triagers reject

- **"Points to an unclaimed service"** with no claim made.
- **Names the provider will not hand to another account,** however the error page looks.
- **Domains out of scope or not the company's,** including customers' custom domains.
- **Anything served beyond a marker:** phishing pages, scripts, redirects, logging visitors. That
  breaks the rules, whatever it was meant to prove.
- **Same-origin claims.** "Reads the main app's cookies" when they are host-only, or "XSS on the
  main app" with no CSP entry, script include or `postMessage` trust behind it.
- **Purchases made without asking:** a lapsed domain or a paid tier.
- **Mail chains tested on real people.** Spoofed mail goes to your own mailbox only.
- **Claims left running** long after the report, or never released.

## Chains that make it pay

- **Claimed host in an OAuth `redirect_uri` list or wildcard → authorization code to you →
  takeover** (see `oauth.md`).
- **Parent-domain session cookies → sent to your host → session hijack; or cookies set from your
  host → session fixation** (see `session.md`).
- **Host in CSP `script-src`, or loaded as a script by the main app → your code in the main origin**
  (see `xss.md`).
- **CORS allowlist trusting `*.target.example` with credentials → cross-origin reads** (see
  `cors.md`).
- **`postMessage` handlers that trust the subdomain → messages the app acts on** (see `xss.md`).
- **Mail records (a DKIM selector CNAME, an SPF include on a lapsed domain, MX) → mail that passes
  checks, or mail received for the domain → reset links** (see `forgot-password.md` and `ato.md`).
- **Login or recovery flows that trust the subdomain → authentication bypass** (see
  `auth-bypass.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Dangling record you could not claim | Informative |
| Claimed, marker served, no trust attached to the name | Low to Medium |
| Claimed host receives parent-scoped session cookies, or is trusted by CORS or `postMessage` | Medium to High |
| Claimed host in a CSP script allowlist or loaded as a script, or receiving the domain's mail | High |
| Claimed host in the OAuth `redirect_uri` list, with B's code redeemed | High to Critical |

The takeover is the mechanism; the rating follows the trust the name carries, proven on your own
accounts. Most chains need the victim to visit a link (`UI:R`).

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/335330 (a dangling subdomain, once claimed, used to get past login)

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`skills/hunt-subdomain/SKILL.md` (the library has no disclosed-reports file for this class),
`docs/disclosed-reports/hunt-auth-bypass.md` (the one URL) and `skills/triage-validation/SKILL.md`.
Rewritten in our own words, cut to what the discoverer and the validator need, and reorganised
around bountyproof's two accounts, negative control first and stop at the primitive. The skill says
a claimed subdomain is same-origin with its siblings and can read the main app's cookies; it is a
separate origin, and the real cookie risk is parent-scoped cookies sent to it or set from it. The
report URL is theirs, unchanged. See `docs/credits.md`.
