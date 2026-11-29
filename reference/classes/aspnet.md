# ASP.NET

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Headers.** `X-Powered-By: ASP.NET`, `X-AspNet-Version` (.NET Framework only; Core never sends
  it), `X-AspNetMvc-Version`, `Server: Microsoft-IIS/…` or `Server: Kestrel` (Core),
  `MicrosoftSharePointTeamServices` or `SPRequestGuid` (SharePoint).
- **Cookies.** `ASP.NET_SessionId`, `.ASPXAUTH` (Forms authentication), `__RequestVerificationToken`
  (MVC anti-forgery), `.AspNetCore.Antiforgery.*`, `.AspNetCore.Identity.Application`,
  `.AspNetCore.Cookies`, `.AspNetCore.Session`, `FedAuth`, `ARRAffinity`.
- **Form fields and scripts.** `__VIEWSTATE`, `__VIEWSTATEGENERATOR`, `__EVENTVALIDATION` (Web
  Forms), `__VIEWSTATEENCRYPTED` (its presence means the state is encrypted), `__REQUESTDIGEST`
  (SharePoint), `WebResource.axd` and `ScriptResource.axd` tags, `_framework/blazor.*.js`.
- **Paths.** `.aspx`, `.ashx`, `.asmx?WSDL`, `.svc?wsdl` and `/mex`, `trace.axd`, `elmah.axd`,
  `Telerik.Web.UI.WebResource.axd`, `/swagger/index.html`, `/swagger/v1/swagger.json`,
  `/_framework/*.dll` or `.wasm` (Blazor WebAssembly), SignalR `…/negotiate`, `/_layouts/15/`.
- **Error pages.** The "Server Error in '/' Application" page with a `Version Information` line
  (custom errors off); the Core developer exception page with query, cookies and headers (the app
  runs as Development); "A potentially dangerous Request… value was detected" (request validation).
- **White-box smells (with reachability, not alone).** A `<machineKey>` in a committed or leaked
  `web.config`; `BinaryFormatter`, `LosFormatter`, `ObjectStateFormatter`,
  `NetDataContractSerializer`, `TypeNameHandling` other than `None`, `JavaScriptSerializer` with a
  type resolver; `[AllowAnonymous]` on a controller, or Web API actions with no `[Authorize]`;
  entities bound straight from the request (overposting); `Html.Raw` or `Response.Write` with
  input; `Path.Combine(root, input)`, which drops `root` when `input` is absolute.

## Tests

**Setup.** Two accounts you own: A (attacker) and B (victim), plus anonymous first. An OOB collector
and a marker (`bp-<random>`). ViewState, Telerik and service payloads are deserialization: **never
send a gadget that runs a command on a live host.** Keys are checked offline. `trace.axd` and ELMAH
hold other users' requests and errors: find your own entry and read nothing else.

1. **Framework or Core.** Cause a harmless error: post `__VIEWSTATE=AAAA` to a form page, or send
   `?q=<bp` to trip request validation. Read the version line if the error page shows one. Framework
   and Core have different weak points; the rest of the list depends on which you face.
2. **ViewState posture.** On each Web Forms page, note whether `__VIEWSTATEENCRYPTED` is present.
   Base64-decode `__VIEWSTATE`: a value starting `/wE` with readable strings inside is signed but not
   encrypted, so check whether it carries personal data in clear. Send it back with one byte
   changed: a MAC error is the baseline; a page that accepts the change has no MAC at all, which on
   a patched framework should not happen.
3. **Candidate keys, offline.** With a `machineKey` from a leak, a committed config or a public list
   of sample keys, recompute the MAC of a ViewState you captured (with its generator value) on your
   own machine. A match means the key is live. If the program wants it shown online, the least
   intrusive proof is a ViewState you signed that the page accepts without error, carrying no gadget.
4. **Authentication tickets.** With a live key pair, forge a `.ASPXAUTH` ticket for B's user name and
   load B's profile. On Core, a leaked Data Protection key ring (`key-*.xml`) does the same for
   `.AspNetCore.*` cookies. Forge for B only.
5. **Diagnostic handlers.** Baseline: `/bp-<random>.axd` (404). Then `trace.axd`, `elmah.axd` and the
   developer exception page. If one opens, make a request (or an error) carrying your marker and open
   that entry alone.
6. **Edge rules that ASP.NET reads differently.** Where the proxy or IIS blocks a path (`/admin`
   gives 403), compare it with `GET /` plus `X-Original-URL: /admin` or `X-Rewrite-URL: /admin`, and on
   unpatched .NET Framework with a cookieless segment (`/(S(bp))/admin/`). Baseline each trick on a
   path that does not exist.
7. **Web services.** Read the WSDL or metadata, then call, as anonymous and as A, one read operation
   that the UI keeps for admins. Compare with the denial on the UI path.
8. **Request validation is a filter, not encoding.** Classic validation looks at query, form and
   cookies for `<` followed by a letter, `!`, `/` or `?`, and for `&#`. Core has none. Test the real
   sinks: attribute and JavaScript contexts, `javascript:` URLs, JSON bodies to Web API, reflected
   headers (see `xss.md`).
9. **Components.** `Telerik.Web.UI.WebResource.axd?type=rau` answering with the upload handler
   message, plus a version from the script resources, is a lead. Any upload test needs the program's
   permission and a harmless text file; never an `.aspx`.
10. **Client code and files.** Blazor WebAssembly ships its assemblies to the browser: decompile them
   offline for routes, keys and checks done only on the client. Download handlers (`.ashx?file=`):
   aim traversal at one harmless file such as `C:\Windows\win.ini`, not `web.config` (see `lfi.md`).

## The check that separates a real bug from a 200 OK

IIS and ASP.NET produce a lot of convincing noise: detailed errors, MAC messages, WSDL pages,
handler banners. None of it is a finding by itself. It is real when:

1. **Your marker is in the diagnostic output.** The entry you created from anonymous or A shows up
   in the trace or the error log.
2. **The key matches.** The offline MAC check passes on a ViewState the server issued, or a forged
   ticket opens B's account. A sample key that does not match is nothing.
3. **ViewState claims rest on a key or a missing MAC.** A different error for garbage than for a
   real ViewState only means base64 or format parsing failed before the MAC check; it is not a path
   around the MAC.
4. **The trick is the only difference.** Protected content through the header or path variant, the
   denial without it, and nothing on a path that does not exist.
5. **The role should not have it.** A service operation returns data or performs an action that the
   UI refuses to the same role.

Then stop. One entry, one key match, one forged login into B, one file.

## What triagers reject

- **Banners and detailed errors** with no secret in them: `X-AspNet-Version`, `Server`, the version
  line.
- **Unencrypted ViewState with nothing sensitive in it,** or with no key in hand.
- **MAC-error differentials** presented as a bypass.
- **IIS short-name (`~1`) enumeration on its own.**
- **WSDL, metadata or Swagger exposure** with no operation that should have been refused.
- **Request validation "bypasses"** with no script that runs.
- **A component version** with no working, permitted request.
- **Blazor assemblies being downloadable.** That is how the framework works; only what is inside
  can matter.
- **MAC failures from a farm with unsynchronised keys.** Operational, not a vulnerability.

## Chains that make it pay

- **`web.config` through traversal or a source leak → `machineKey` → ViewState deserialization**
  (see `lfi.md`, `source-leak.md`, `deserialization.md`, `rce.md`; describe, do not fire a gadget).
- **Live key → forged `.ASPXAUTH` or Core cookie → any account** (see `ato.md`).
- **`trace.axd` or ELMAH with other users' cookies and headers → session hijack** (see `session.md`).
- **`X-Original-URL` honoured → edge rule skipped,** and the same header poisons caches (see
  `auth-bypass.md`, `cache-poison.md`).
- **Admin operation in a service → other accounts' data** (see `auth-bypass.md`, `idor.md`).
- **Overposting on MVC or Web API models** (see `api-misconfig.md`).
- **Upload of `.aspx` or `web.config` into a served folder** (see `file-upload.md`, `rce.md`).
- **Blazor client code → hidden or unprotected API routes** (see `spa-api.md`, `shadow-api.md`).
- **SignalR hub methods without authorisation** (see `websocket.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Banners, detailed errors, WSDL, short names, ViewState without secrets | Informative or Low |
| Personal data in clear ViewState, a service operation open to the wrong role | Low to Medium (by the data) |
| Edge rule skipped through a header or path variant | Rated by what the protected path gives |
| `trace.axd` or ELMAH with other users' cookies or tokens | High |
| Live `machineKey` or Data Protection keys | High to Critical (forged login for any user) |
| ViewState or component deserialization with code execution | Critical |

The key is the finding that pays; the error page that leads to it is not. Say which key, how you
know it is live, and what it opens.

## Public reports

None in the reference library's verified set for this class. The patterns come from its
methodology notes, not from cited disclosures.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`skills/hunt-aspnet/SKILL.md` and `skills/triage-validation/SKILL.md`. Rewritten in our own words,
cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. Three claims in the source are
corrected here: the presence of `__VIEWSTATEENCRYPTED` (always empty) means the state is
encrypted, classic request validation does inspect cookies, and the "dual-parser" error difference
is a decoding failure before the MAC check, not a way past it. See `docs/credits.md`.
