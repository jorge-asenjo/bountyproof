# Laravel

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Cookies and tokens.** `laravel_session` (or `<app>_session`), `XSRF-TOKEN`, and encrypted cookie
  values that start with `eyJpdiI6` (base64 of `{"iv":`). A `<meta name="csrf-token">` tag and hidden
  `_token` fields in forms. `X-Powered-By: PHP/…`.
- **Response markers.** Status `419` ("Page Expired") on a POST without a valid token, which is
  close to unique to Laravel; the default `404 | Not Found` page; an Ignition or Whoops debug page
  with a stack trace, which means `APP_DEBUG` is on.
- **Framework paths.** `/_ignition/health-check`, `/_ignition/execute-solution`, `/telescope`,
  `/horizon`, `/_debugbar/open`, `/nova`, `/livewire/…` (`livewire.js`, `/livewire/update`),
  `/sanctum/csrf-cookie`, `/api/user`, `/broadcasting/auth`, `/storage/…` (the public disk).
- **Files that should not be served.** `/.env`, `/.env.backup`, `/.env.production`,
  `/storage/logs/laravel.log`, a listing under `/storage/` or `/vendor/`.
- **Signed links.** URLs with `signature=` and often `expires=`: email verification, unsubscribe,
  downloads, invitations.
- **White-box smells (with reachability, not alone).** `$guarded = []` or `$request->all()` passed
  to `create()`, `update()` or `fill()`; `Model::find($id)` with no policy or gate; `whereRaw` or
  `DB::raw` with input; `{!! $var !!}` in Blade; `unserialize()` on user data; a `viewTelescope` or
  `viewHorizon` gate that returns true; routes outside the `auth` middleware group; a signed route
  without the `signed` middleware; `Storage::download($request->path)`; public Livewire properties
  holding IDs without `#[Locked]`.

## Tests

**Setup.** Two accounts you own: A (attacker) and B (victim), plus anonymous first. A marker
(`bp-<random>`) in one of B's objects. Three rules for this stack: never run the public Ignition
exploit (it truncates and rewrites the application log), never use a leaked `APP_KEY` against
anything but your own cookies and accounts, and treat Telescope, Horizon and Debugbar as other
people's data: find your own entry and read nothing else.

1. **Debug mode.** As anonymous, cause a harmless error (a GET on a POST-only route, a malformed
   parameter). An Ignition or Whoops page means debug is on. Write down what it shows: versions,
   queries, configuration, environment values. Then `GET /_ignition/health-check`; an answer of
   `{"can_execute_commands":true}` means runnable solutions are on. With Ignition before 2.5.2,
   debug plus that answer is the known code-execution precondition. Report it with that evidence and
   let the program decide whether it wants the exploit run.
2. **Environment from the query string.** Request a read-only page with `?--env=local` and compare
   it with the same page without it. A debug page or a different environment banner means
   `register_argc_argv` is on and the version predates the fix (11.31.0, 10.48.23, 9.52.17).
3. **Dashboards.** Request `/telescope`, `/horizon` and `/_debugbar/open` as anonymous and as A.
   Baseline: a 403 or 404 in production. If one opens, send a request carrying your marker, then find
   that entry in the dashboard and show only it. In Horizon, the job list and counts are enough; do
   not open failed-job payloads.
4. **Files.** Request the `.env` variants and the log. If `.env` is readable, log in nowhere with its
   values. Check `APP_KEY` offline: decrypt your own `XSRF-TOKEN` cookie with it (AES-256-CBC, with an
   HMAC-SHA256 over the IV and value). A MAC that verifies means the key is the live one. Other
   secrets go through the read-only check in `source-leak.md`.
5. **Signed URLs.** Get one legitimate signed link for A. Baseline: it works once. Then change one
   parameter to B's value, drop `signature`, drop `expires`, add a parameter, swap scheme or host,
   and reuse it after expiry. Look at B's object as B afterwards.
6. **Mass assignment.** On A's create and update requests, add `is_admin`, `role`,
   `email_verified_at`, `team_id` or `user_id` with B's value, or `balance`. Reload A's record (and
   B's) and see what persisted and whether behaviour changed.
7. **Authorisation.** Swap route-bound model IDs between A and B on every verb (see `idor.md`). On
   `/broadcasting/auth`, ask as A for A's private channel (baseline, expect a signature) and then for
   B's (`private-App.Models.User.<B_id>`); a signature for B's channel means A can listen to B's
   private events.
8. **Livewire.** As A, send an update that sets a public property holding an ID (`postId`, `userId`)
   to B's value, then call the component's save or show action.
9. **Injection and deserialization.** Raw query builders go to `sqli.md`. On very old versions
   (5.6.29 and earlier) with a known key, encrypted cookies were unserialized: that is
   `deserialization.md`, with an OOB-only gadget in the local lab.

## The check that separates a real bug from a 200 OK

Laravel answers many probes with the app's normal layout and a 200. A dashboard path that returns
the login view, or a debug page from a staging copy, looks like a finding and is not. It is real
when:

1. **It is production and in scope.** The debug page, dashboard or file comes from the in-scope
   host, with that app's real configuration, not a demo or a sample `.env.example`.
2. **Your own marker is inside.** For Telescope, Debugbar, logs or traces, the entry you created
   from anonymous or from A shows up. That proves exposure without reading anyone else.
3. **The key decrypts your cookie.** For `APP_KEY`, the offline MAC check passes on a cookie the
   server issued to you.
4. **B's side changed.** For signed links, mass assignment, broadcast auth and Livewire, B's object
   or B's channel is affected when you look from B's account, and A's own baseline behaved normally.

Then stop. One entry, one decrypted cookie, one changed object of B's is the proof.

## What triagers reject

- **Fingerprints:** `419` pages, `laravel_session`, `X-Powered-By: PHP`, version numbers.
- **A debug page with nothing secret on it.** Stack traces alone are low; debug pages with live
  credentials are a different report.
- **`can_execute_commands: false`,** or an Ignition endpoint on a version after the fix, written up
  as code execution.
- **Telescope or Horizon login pages** and 403s.
- **`.env.example`** or keys that fail the offline check.
- **"Forge any user's session with `APP_KEY`."** With the default drivers the session cookie holds
  only an encrypted session ID, so the key alone does not hand over other sessions.
- **Signed links where only a harmless parameter changed** (language, theme, tracking).
- **Mass assignment that persists a field with no effect.**

## Chains that make it pay

- **Debug page or log → database, mail or cloud credentials** (see `source-leak.md`,
  `cloud-misconfig.md`).
- **`APP_KEY` → forged signed URLs** for verification, unsubscribe or downloads (see
  `auth-bypass.md`); **with an app that unserializes decrypted data → code execution** (see
  `deserialization.md`, `rce.md`).
- **Telescope → other users' requests with cookies or tokens** (see `session.md`, `ato.md`).
- **Mass assignment of `email_verified_at` or `role`** (see `auth-bypass.md`); **of `team_id` or
  `user_id`** (see `idor.md`).
- **Broadcast channel auth → B's private notifications** (see `idor.md`, `websocket.md`).
- **Livewire public property → actions on B's objects or prices** (see `idor.md`,
  `business-logic.md`).
- **Upload to the public disk served under `/storage/` with an active type** (see `file-upload.md`,
  `xss.md`).
- **Reset links built from the request host when trusted hosts are not set** (see `host-header.md`,
  `forgot-password.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Fingerprints, `419`, debug page without secrets | Informative or Low |
| Debug page, log or `.env` with live secrets | Medium to High (by what the secret opens) |
| Telescope, Horizon or Debugbar readable by anonymous or any user | High |
| Signed-link forgery or broadcast auth on another account | Medium to High |
| Mass assignment to admin, verified state or another team | High |
| Ignition code execution, or deserialization with a live key | Critical |

The framework does not raise the rating. A leaked key is only as severe as what you show it opens,
and a dashboard only as severe as the data in it.

## Public reports

None in the reference library's verified set for this class. The patterns come from its
methodology notes, not from cited disclosures.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`skills/hunt-laravel/SKILL.md` and `skills/triage-validation/SKILL.md`. Rewritten in our own words,
cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. Two claims in the source are corrected
here: debug mode alone is not code execution (that needs a vulnerable Ignition with runnable
solutions), and a leaked `APP_KEY` does not by itself let you forge another user's session. See
`docs/credits.md`.
