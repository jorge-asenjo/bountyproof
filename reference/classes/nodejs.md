# Node.js

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Fingerprints.** `X-Powered-By: Express`; the Express 404 body `Cannot GET /path` inside a
  `<pre>`; the NestJS JSON 404 `{"statusCode":404,"message":"Cannot GET /path","error":"Not Found"}`;
  the Fastify 404 `Route GET:/path not found`; cookies `connect.sid` (express-session), `session` plus
  `session.sig` (cookie-session), `koa.sess`; weak ETags `W/"…"`; `/socket.io/?EIO=4` answering.
- **Development mode in production.** Stack traces with `node_modules/` paths in error bodies, or a
  `SyntaxError` from the body parser echoed back for a broken JSON body. Both mean `NODE_ENV` is not
  `production`, which also changes template caching and error handling.
- **Project files served as static.** `/package.json`, `/package-lock.json`, `/.env`, `/server.js`,
  `/node_modules/…`: the static root is the project root.
- **Parsers that build objects.** The extended query parser turns `a[b]=1` into `{a:{b:"1"}}` and
  `a[]=1` into an array. JSON bodies merged into settings, profiles or filters. Both open type
  confusion, operator injection and prototype keys.
- **Features with a sink behind them.** Convert, thumbnail, PDF export, ping or "test connection"
  (a binary run through `child_process`); template preview or custom email text (EJS, Pug,
  Handlebars, Nunjucks); "formula", "expression" or "filter" fields (`eval`, `Function`, `vm`, an
  expression library); download or preview by file name.
- **A proxy in front.** Rate limits, IP allowlists, geo rules or audit logs that read the client
  address while the app sits behind a load balancer.
- **White-box smells (with reachability, not alone).** A recursive merge or `_.set` on `req.body`;
  `exec(` with a template string; `res.render(view, req.query)` or the whole body passed as render
  data; `app.set('trust proxy', true)`; `path.join(root, req.params.file)` with no check that the
  result stays under `root`; token or OTP comparisons that never check the type; a session secret
  copied from documentation; `vm` used as if it were a sandbox; `unserialize` from `node-serialize`
  on a cookie.

## Tests

**Setup.** Two accounts you own: A (attacker) and B (victim), plus anonymous. An OOB collector with
a fresh subdomain per test and a marker (`bp-<random>`). One rule above the rest: **server-side
prototype pollution changes the whole process for every user until it restarts.** On a live host,
only use a probe whose change is cosmetic and that you can set back, ask first if the program rules
are silent, and leave gadget hunting (`shell`, `NODE_OPTIONS`, template options) to the local lab.

1. **Fingerprint.** Send a request to a path that does not exist and a POST with `{"a":` as the
   body. The error shapes name the framework and tell you whether development mode is on.
2. **Type confusion, baseline first.** On a login, reset or OTP check for A, send the normal string
   value and note the answer. Then the same field as an array (`code[]=1`), as an object
   (`code[$ne]=x`, `{"code":{"$gt":""}}`) and as a number. A different outcome from the baseline
   wrong value is the lead (see `nosqli.md` for operators).
3. **Prototype pollution, safe probe.** Find an endpoint that merges your JSON into an object. Read
   a response that lists an object's properties or shows a formatting choice, and record it. Send
   `{"__proto__":{"bp<random>":"1"}}`, then `{"constructor":{"prototype":{"bp<random>":"1"}}}`, and
   the query form `__proto__[bp<random>]=1`. Look for the key on a different, fresh response you did
   not send it to. For Express, a cosmetic probe is `json spaces`: set it to `1`, watch JSON responses
   gain indentation, then set it back to `0` straight away.
4. **Trust proxy.** Baseline: fail a login on A's account until the limit answers, or call an
   IP-gated path and get its denial. Then change `X-Forwarded-For` (and `X-Real-IP`) on each request.
   If the counter resets or `127.0.0.1` opens the gated path, the header is trusted. A handful of
   requests on your own account is enough; work out the brute-force window instead of running it.
5. **Template engines.** Where your text is rendered on the server, send arithmetic in the engine's
   syntax: `<%= 7*7 %>` (EJS), `#{7*7}` (Pug), `{{7*7}}` (Nunjucks; Handlebars has no arithmetic, so a
   literal or an error is expected). Read the raw HTTP response, then go to `ssti.md` for the proof.
6. **Commands.** On a feature that runs a binary, send the normal value, then the value with a
   separator and a delay (`;sleep 5`, `$(sleep 5)`), then with `sleep 0`. Repeat. Without a shell
   (`execFile`, `spawn`), metacharacters do nothing but a leading `-` may add an option, so try
   argument injection too. An OOB DNS lookup carrying your marker is the cleaner proof (`rce.md`).
7. **Paths.** On a download by name, fetch A's own file first. Then `../` in plain, encoded
   (`..%2f`, `%2e%2e%2f`) and absolute forms. Aim at one harmless file outside the folder, such as the
   app's own `package.json`. Name `/proc/self/environ` and `.env` as the impact; do not read them.
8. **Session secrets.** If a source leak or a default gives you the secret, check it offline: recompute
   the signature of your own `connect.sid` or `session.sig` cookie. No request needed.

## The check that separates a real bug from a 200 OK

Node apps echo a lot. A key you sent coming back in the same response proves only that the parser
kept it. The finding is real when:

1. **Pollution reaches an object you never touched.** The property appears on a fresh object in a
   later response, or behaviour changes (indentation, a flag read by an auth check), and the baseline
   before showed nothing. `JSON.parse` makes `__proto__` an own property, so seeing it echoed is not
   pollution.
2. **The server computed it.** For templates, `49` sits in the raw response, and a second expression
   (`7*8`) gives `56`. Client-side rendering does not count.
3. **The delay follows your number.** Five seconds for `sleep 5`, none for `sleep 0`, twice in a row,
   or an OOB hit with your marker from the target's network.
4. **The header alone flips the result.** The limit resets only when `X-Forwarded-For` changes, and
   the gated path returns protected content, not a default 200.
5. **The file is outside the root.** Its content is real, not the app's error page.

Then stop. Revert any probe you set, read one file, run one benign command, and describe the rest.

## What triagers reject

- **Banners and verbose errors:** `X-Powered-By: Express`, stack traces with no secret in them.
- **`__proto__` accepted or echoed** with no persisted property and no effect.
- **Client-side pollution with no gadget.** That is a DOM issue for `xss.md`, and it needs script.
- **Rate-limit bypass with nothing sensitive behind it,** or a spoofed IP that only changes a log line.
- **`package.json` exposed on its own.** A dependency list is low or informative unless a vulnerable
  package is reachable.
- **"Sandbox escape" from `vm`** with no input path from an untrusted user.
- **ReDoS and event-loop blocking.** It is DoS; never test it on a live host.
- **Gadget payloads fired at production.** Breaking the process for everyone ends the report and the
  engagement.

## Chains that make it pay

- **Pollution → a flag read from the prototype (`isAdmin`, `role`) → privilege for A**
  (see `auth-bypass.md`).
- **Pollution → template or `child_process` options → code execution,** proven in the lab first
  (see `rce.md`).
- **Object-building query parser → database operators → login or reset bypass** (see `nosqli.md`,
  `forgot-password.md`).
- **Trusted `X-Forwarded-For` → realistic OTP or reset-code window** (see `mfa-bypass.md`).
- **Traversal → `.env` or process environment → cloud keys** (see `lfi.md`, `cloud-misconfig.md`).
- **cookie-session secret known → a cookie whose user ID you choose → takeover of B**
  (see `session.md`, `ato.md`). With express-session the cookie holds only an ID, so the same secret
  is worth far less.
- **Server-side fetch features (webhooks, previews, PDF renderers that load URLs)** (see `ssrf.md`).
- **`node-serialize` style cookie deserialization** (see `deserialization.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Banner, stack trace, exposed `package.json` | Informative or Low |
| Rate-limit bypass with a realistic brute-force window on a sensitive code | Medium |
| Traversal reading one file outside the root | Medium to High (High when that file holds live secrets) |
| Prototype pollution with an authorisation or business effect | Medium to High |
| Template injection, command injection, pollution to code execution | High to Critical |

Rate the effect you proved, not the gadget you think exists: pollution with no reachable gadget is a
primitive, not RCE.

## Public reports

None in the reference library's verified set for this class. The patterns come from its
methodology notes, not from cited disclosures.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`skills/hunt-nodejs/SKILL.md` and `skills/triage-validation/SKILL.md`. Rewritten in our own words,
cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. One claim in the source is corrected
here: EJS evaluates `<%= %>` tags, not `{{= }}`; the live-host gadget payloads are left out because
they pollute the process for every user. See `docs/credits.md`.
