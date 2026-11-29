# Android apps (APK)

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

The app is a map of the backend and a box of client-side mistakes. Bug bounty pays for the
backend bugs it leads you to, and for the client flaws that hand a backend credential to an
attacker. Use it only when an Android package is named in the program's
scope.

- **Manifest signals.** `android:exported="true"`, intent filters with a custom `android:scheme` or
  an `android:host`, `android:autoVerify`, a `<provider>` with `grantUriPermissions`,
  `usesCleartextTraffic`, and a `network_security_config.xml` whose domain list names hosts you
  have not seen on the web.
- **WebView smells.** `setJavaScriptEnabled(true)`, `addJavascriptInterface`, `loadUrl` fed from an
  intent extra or a deep-link parameter, a URL check built on `contains` or `endsWith`, and code
  that adds the user's token to every page the WebView opens.
- **Intent redirection.** An activity that pulls an `Intent` out of its extras (`getParcelableExtra`)
  and starts it, reaching components that were never exported.
- **Strings.** Base URLs, paths such as `/v1/`, `/internal/`, `/admin/`, sibling hosts (`api2.`,
  `staging.`), `AKIA` keys, `sk_live_` keys, `-----BEGIN PRIVATE KEY`, JWTs (`eyJ…`) and the HMAC
  secrets that sign them. `ya29.` strings are short-lived OAuth access tokens and are almost always
  dead.
- **Mobile-only API behaviour.** Headers like `X-App-Version` or `X-Device-Id`, an `okhttp`
  user agent, endpoints that only answer with those headers, and older API versions the app still
  calls.
- **White-box smells (with reachability, not alone).** Authorization decided in the app (a hidden
  admin screen, a feature flag the client reads), a signing key shipped in the APK, a backend
  endpoint that trusts a device ID as identity.

## Tests

**Setup.** Get the APK the program names: install it from the official store on a test device or
emulator you own and pull the installed base and split APKs, or use the program's own download. No
third-party mirrors (their builds may be altered) and no apps the program does not list. Treat the
file as untrusted data: its own folder, decompiled with jadx or apktool, its code never run on your
host. Two app accounts you own, A and B, with a marker (`bp-victim-<random>`) in a private field of
B. The phone talks to many hosts (analytics, crash reporting, ads); only in-scope hosts are tested.
Every request you replay from the harness passes the `scope-guard`, which must allow each backend
host, and a host found only inside the APK is out of bounds until `notes/scope.json` lists it.

1. **Static map.** Exported components, deep-link schemes and hosts, network config, base URLs and
   paths. Check every host against the scope file before anything else.
2. **Sort the strings.** Public by design: Firebase config, maps keys, publishable payment keys,
   OAuth client IDs and the "secret" of a public mobile client. Confidential: cloud keys, server
   API tokens, signing secrets, private keys. Only the second group is a lead.
3. **Traffic baseline.** As A, use each feature once through your proxy. Since Android 7 apps ignore
   user-installed CAs unless their network config allows them, so you may need instrumentation to
   see the traffic. That is setup, not a finding.
4. **Backend tests, A against B.** Replay the app's requests: A's own object first, then B's ID (see
   `idor.md`), extra fields such as `role` or `verified` (see `api-misconfig.md`), the older API
   version, the mobile endpoint without its token (see `auth-bypass.md`), and paths found in the
   strings that no screen calls (see `shadow-api.md`).
5. **Shipped signing secret.** First send a token with a broken signature and see it refused. Then
   sign one for B with the key from the APK. Acceptance is the finding (see `jwt-crypto.md`).
6. **Deep link into a WebView.** On your device, logged in as B, open the app's link with a
   parameter pointing at `attacker.example` (from a browser page or `adb shell am start`). Control:
   the same link with an allowed host. Watch whether the WebView loads the foreign page, sends it
   B's cookie or bearer header, or exposes a JavaScript bridge to it.
7. **Exported components.** From `adb`, standing in for a malicious app with no special permission,
   send the intent with crafted extras. Count it only if it reaches a sensitive action or B's data.
8. **Custom schemes and app links.** A scheme any app can register, used as an OAuth redirect, lets
   another app catch the code. Prove it with a second app you build, on your own device, against
   B's login (see `oauth.md`). For app links, check `/.well-known/assetlinks.json` on the in-scope
   host and whether verification actually passes.
9. **Cloud services the app uses.** Firebase, storage buckets and identity pools found in the app
   go through `cloud-misconfig.md`, with the same scope and restraint.
10. **Found confidential secrets.** One identity call, only on a host the scope file lists. If none
   applies, report where the secret sits and why it looks live.

## The check that separates a real bug from a 200 OK

A decompiled string or an exported activity proves nothing about the program's security. The
finding is real when:

1. **The backend misbehaved for an in-scope host.** A's session read or changed B's object, a forged
   token was accepted, or a mobile endpoint answered without the credential it needs. B's marker or
   B's changed state, seen from B's side, is the evidence.
2. **The credential moved.** Your receiver logged B's token from the deep link or the hijacked
   redirect, and one call with it to the in-scope backend returned B's marker.
3. **The secret is confidential and live.** Not a public-by-design key, not expired, and confirmed
   by one identity call or explained precisely.
4. **The attacker's position is realistic.** A link the victim taps, or an ordinary installed app.
   Nothing that needs a rooted victim phone, physical access or adb on the victim's device.

Then stop. One object, one token used once, one identity call. Log B out, revoke what leaked, and
leave real users' accounts alone.

## What triagers reject

- **Client hardening reports:** no root detection, no pinning, no obfuscation, `allowBackup`,
  debuggable logs on your own device, screenshots allowed.
- **Exported components with no exploitable effect.**
- **Public-by-design keys** and the client secret of a public mobile client.
- **Expired tokens and endpoint inventories** offered as findings on their own.
- **Hosts outside scope,** including third-party SDK backends the app happens to call.
- **Attacks that need a compromised device:** root on the victim's phone, a malicious CA installed,
  physical access.
- **Pinning bypass presented as the bug.** It is how you saw the traffic.

## Chains that make it pay

- **App-only endpoint with a missing ownership check → B's data or a write → takeover** (see
  `idor.md` and `ato.md`).
- **Signing key in the APK → token for any user** (see `jwt-crypto.md`).
- **Deep link → WebView loading attacker content with the user's token → takeover after one tap.**
- **Custom scheme as OAuth redirect → code caught by another app → takeover** (see `oauth.md`).
- **Deep link that performs a state change without confirmation → one-tap CSRF** (see `csrf.md`).
- **Strings reveal an old API version or hidden host in scope → unauthenticated access** (see
  `shadow-api.md` and `api-misconfig.md`).
- **Cloud keys or open Firebase rules from the app → backend data** (see `cloud-misconfig.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Client hardening, public keys, endpoint lists, expired tokens | Informative |
| Exported component or deep link with a minor state change | Low to Medium |
| App-revealed backend bug: cross-account read | Medium to High |
| Cross-account write, or token theft after one tap | High |
| Live confidential secret, forged tokens for any user, takeover chain | High to Critical |

Rate the backend impact, not the app. A link the victim must tap is `UI:R`; an attack that needs a
malicious app installed first raises attack complexity, and the report must say so.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/583987 (a mobile app deep link performing a "follow" action for the
  user without consent, $1,540)

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`skills/apk-redteam-pipeline/SKILL.md`, with the report URL from
`docs/disclosed-reports/hunt-csrf.md`. Rewritten in our own words, cut to what the discoverer and
the validator need, and turned from a red-team pipeline into bug bounty work: the program's own
app, your own device, two accounts you own and stop at the primitive. Downloads from third-party
mirrors and the advice to try found credentials at once are left out, and one claim is corrected:
`ya29.` strings are short-lived access tokens, not refresh tokens. The report URL is theirs,
unchanged. See `docs/credits.md`.
