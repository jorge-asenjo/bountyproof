# XSS

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Input that comes back inside HTML.** Search and filter pages, error pages, `q`, `search`,
  `redirect`, `return_url`, `next`, `callback`, `utm_*` on marketing pages, `/preview` and `/render`
  endpoints, and request headers echoed into a page (`Referer`, `User-Agent`, `Host`,
  `X-Forwarded-Host`).
- **Content written by one user and read by another.** Comments, tickets, wiki pages, profile, team
  and org names, labels, file names in upload lists, order notes that staff read, support consoles,
  audit-log viewers. Who opens the page sets the price.
- **Rich text.** Markdown that passes raw HTML through, link renderers that keep `javascript:` URLs,
  diagram and math renderers, a custom sanitizer allowlist that includes `style`, `svg` or `math`.
- **Client-side sources and sinks.** Bundles that read `location.hash`, `location.search`,
  `document.referrer`, `window.name`, storage or `postMessage` data and write it to `innerHTML`,
  `outerHTML`, `insertAdjacentHTML`, `document.write`, jQuery `.html()` or `$(…)`, `eval`,
  `setTimeout` with a string, `srcdoc`, or a script `src`. In frameworks: `dangerouslySetInnerHTML`,
  `v-html`, `bypassSecurityTrustHtml`.
- **Message handlers.** `addEventListener('message'` with no check on `event.origin`, or a check
  built from `indexOf`, `startsWith`, `endsWith` or a regex without anchors.
- **Uploads served from the app's own origin** with an active type: `image/svg+xml`, `text/html`,
  XML (see `file-upload.md`).
- **Template syntax in the page.** AngularJS (`ng-app`) or Vue mounted on server-rendered HTML that
  contains user input: `{{…}}` is evaluated in the browser (client-side; the server-side case is
  `ssti.md`).
- **Weak defences.** No CSP, or `script-src` with `'unsafe-inline'`, `'unsafe-eval'`, wildcards or
  hosts that serve JSONP or user files; HTML served on API-like paths; no
  `X-Content-Type-Options: nosniff`.
- **White-box smells (with reachability, not alone).** Rails `html_safe`, `raw`, `<%==`; Django
  `mark_safe`, `|safe`, `{% autoescape off %}`; Jinja2 `Markup(`; Go `template.HTML(`; Handlebars
  `{{{…}}}`; PHP `echo` of request data; sanitized output that is later re-parsed or moved into
  another element namespace.

## Tests

**Setup.** Two accounts you own: A (plants the payload) and B (the victim who views it), each in its
own browser profile. One unique marker per sink, letters and digits only (`bp7k2q9x`), that you have
checked is absent from the page before you send it. A collector you own for blind and stored cases,
with one sub-label per sink. A current browser for every claim: a proxy showing your string in a
response is not execution.

1. **Baseline.** Request the page without your input and search it for the marker; then send the
   marker alone and list every place it returns: body, attribute, inline script, JSON, header, a
   later page, an email.
2. **Character probe.** Marker plus `'` `"` `<` `>` and a backtick. For each return point, note the
   context (text, quoted or bare attribute, script string, URL) and which characters come back raw.
   Encoding on output (`&lt;`, `&quot;`, `<`) is the negative result; record it per context.
3. **One payload that fits the context.** A tag with an event handler for text, a quote break and a
   handler for an attribute, a string break for script, a `javascript:` URL for `href` or `src`.
   Make it print `document.domain` plus a number of your own (`91234`), never a bare `alert(1)` that
   the page may already contain.
4. **Stored path.** As A, save the payload in a field B can see. As B, open every view that renders
   it: list, detail, notification, export, email, a staff view you own. The view that fires decides
   the severity.
5. **DOM sources.** Start with the fragment (`#…`): browsers keep it client-side, so a hit there
   proves a client-side sink. Then the query string, `window.name` (set by a page you host before it
   navigates), storage and `document.referrer`. Break on the sink in the debugger to confirm the
   path.
6. **postMessage.** From a page on `attacker.example`, frame or open the target and post the message
   shape the handler expects. Probe the origin check with a lookalike origin you own
   (`target.example.attacker.example`). Aim it at B's session only.
7. **Sanitizers and Markdown.** Raw HTML in the body, `javascript:` links with entity-encoded or
   mixed-case schemes, then namespace confusion (`svg` or `math` wrapping `style`) when the
   allowlist permits those tags. Write down the sanitizer and its version.
8. **Blind sinks,** only where the program accepts blind XSS. Fields staff may read: tickets,
   contact forms, the username of a failed login, `User-Agent`. The payload only requests your
   collector with its sink label and `document.domain`; no cookies, no page content, no actions,
   because the browser that fires it belongs to a real person.
9. **A CSP is enforced.** Read it first. Look for allowed hosts that serve JSONP or user uploads, a
   missing `base-uri`, `strict-dynamic` next to a script that builds `<script>` elements from data.
   Only execution under the live policy counts.
10. **Uploaded SVG or HTML.** Navigate straight to the file's URL. An `<img>` never runs SVG
   scripts, and the CSP that applies is the one on the file's own response.

## The check that separates a real bug from a 200 OK

Your payload visible in a proxy is the classic false positive of this class. The finding is real
only when all three of these hold:

1. **It runs on the target's origin.** In B's browser, a current version, the script executes and
   prints a `document.domain` that is the in-scope host. A sandboxed iframe, a `null`, `data:` or
   `blob:` origin, or a separate user-content domain is not the target.
2. **Your input drove it.** The number or marker in the output is yours, and the same page without
   your input runs nothing. Encoded reflection, a WAF block page, or a `text/plain` or
   `application/json` response that the browser shows as text are all negative.
3. **Someone other than the author runs it.** Reflected: B loads a URL or a page A controls, with no
   pasting into the console or the address bar. Stored: B opens an ordinary view. postMessage: the
   message comes from an origin A controls.

Then stop. One execution in B's browser is the proof. Describe the impact instead of exercising it:
whether the session cookie is `HttpOnly`, which CSRF token and same-origin API calls the script
could reach, and who opens the page. Reading B's own profile into B's console is as far as it goes.

## What triagers reject

- **Self-XSS:** it only fires for the account that wrote it, or the victim has to paste it.
- **Encoded or inert reflection:** `&lt;script&gt;`, `%3C…`, a `%22` inside an attribute (browsers
  do not URL-decode attribute values), JSON or plain text that renders as text.
- **The wrong origin:** sandbox domains, user-content CDNs, preview iframes with `sandbox`, `null`
  origins.
- **HTML injection with no script.** Markup that cannot execute belongs to a lower class.
- **A blocked input called a filter bypass.** A request validator or WAF rejecting `<` is not
  output; getting a payload past it means nothing unless the value then reaches a page raw.
- **Old or special browsers only:** legacy MIME sniffing, or a browser extension.
- **"Session hijack" with an `HttpOnly` cookie,** and "ATO" without the chain shown.
- **Program exclusions:** third-party widgets out of scope, reverse tabnabbing, missing CSP or
  headers on their own.

## Chains that make it pay

- **Stored XSS in a page staff open → actions with their role.** Name the admin-only call the
  script could make; prove the execution, not the promotion (see `auth-bypass.md`).
- **XSS → same-origin requests → email change → reset → takeover.** Requests from the page carry the
  cookie whatever its `SameSite` value. Prove it on B only (see `ato.md`).
- **XSS on a sign-in or OAuth callback origin → token or `state` read from the URL → takeover** (see
  `oauth.md`).
- **Reflection through an unkeyed header + a shared cache → served to every visitor.** Use a cache
  buster on your own key (see `cache-poison.md` and `host-header.md`).
- **Self-XSS + CSRF on the same field, or + login CSRF → it fires for B** (see `csrf.md`).
- **SVG or HTML upload served inline from the main origin → stored XSS** (see `file-upload.md`).
- **XSS on a subdomain that CORS trusts with credentials → API data read cross-origin** (see
  `cors.md`).
- **Redirect parameter that accepts `javascript:` → one-click XSS** (see `open-redirect.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Self-XSS, HTML injection without script, sandbox or user-content origin | Informative or N/A |
| Reflected or DOM XSS behind one click on an ordinary page | Low to Medium |
| Stored XSS that other users open, written by a low-privilege account | Medium |
| XSS on sign-in, payment or OAuth pages, or fired in a staff view | Medium to High |
| Chained to takeover or an admin action, proven on your own accounts | High to Critical |

`UI:R` and `S:C` are the usual pair. The rating follows what the script can reach and who runs it,
not the cleverness of the payload.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/603764 (a message handler with an incomplete origin check, DOM XSS
  on a login page)
- https://hackerone.com/reports/231053 (one `postMessage` from any origin gave XSS on every tenant
  storefront of a hosted platform, $3,000)
- https://hackerone.com/reports/398054 (`postMessage` XSS on a page with a lead-capture form)
- https://hackerone.com/reports/900619 (a payments subdomain trusting `postMessage` data)
- https://hackerone.com/reports/1549451 (DOM XSS from a configuration value in the URL of an
  advertising endpoint)
- https://hackerone.com/reports/868934 (a search parameter that reached a DOM sink)

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-xss.md` and `skills/hunt-xss/SKILL.md`; the report URLs come from the
DOM XSS entries of `docs/disclosed-reports/hunt-dom.md`, because `hunt-xss.md` cites none.
Rewritten in our own words, cut to what the discoverer and the validator need, and reorganised
around bountyproof's two accounts, negative control first and stop at the primitive. Two claims in
the source are corrected here: client-side template injection is not limited to AngularJS before
1.6 (1.6 dropped the sandbox, and Vue compiles in-page templates too), and an SVG's scripts never
run from an `<img>`; opened as a page, it obeys the CSP of its own response. The report URLs are
theirs, unchanged. See
`docs/credits.md`.
