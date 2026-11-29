# Insecure deserialization

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Blobs with a known header.** Java: bytes `AC ED 00 05`, base64 `rO0AB`, often gzipped first
  (base64 `H4sI`); `Content-Type: application/x-java-serialized-object`. .NET: `BinaryFormatter`
  output in base64 starts `AAEAAAD/////`; a `__VIEWSTATE` form field starts `/wE`. PHP: `O:<n>:"Class":`
  or `a:<n>:{`, raw, URL-encoded or base64 (`Tzo`, `YTo`). Python pickle: `\x80` then the protocol
  byte, base64 `gASV` (protocol 4) or `gAWV` (5). Ruby Marshal: `\x04\x08`, base64 `BAh`.
- **Where those blobs travel.** Cookies (remember-me, session stores that serialize), hidden form
  fields, `state`, `data` or `token` parameters that round-trip through the client, job and queue
  payloads, cache entries, project exports and imports, model files (`.pkl`, `.joblib` and older
  `.pt` are pickle underneath), Java RMI, JMX and T3 ports.
- **A remember-me cookie answered with `deleteMe`.** Apache Shiro's marker: the cookie is an
  encrypted serialized object, and old releases shipped a fixed default key.
- **Type names inside JSON, XML or YAML.** `@type` (fastjson), `@class` or `["com.x.Type", {…}]`
  (Jackson with default typing), `$type` (Json.NET with `TypeNameHandling` on), YAML tags such as
  `!!python/object` or `!ruby/object`, XML beginning `<java version=` (`XMLDecoder`), or XML whose
  element names are Java class names (XStream).
- **PHP `phar://`.** A path you control reaches `file_exists`, `getimagesize`, `fopen` and similar.
  Before PHP 8.0 those calls unserialize the archive's metadata with no `unserialize()` in sight.
- **Errors that name the parser.** `StreamCorruptedException: invalid stream header`,
  `InvalidClassException`, `ClassNotFoundException`, `unserialize(): Error at offset`,
  `UnpicklingError`, `System.Runtime.Serialization` in a .NET trace.
- **White-box smells (with reachability, not alone).** `ObjectInputStream.readObject` with no
  `ObjectInputFilter`; `XMLDecoder`; XStream without an allowlist; `BinaryFormatter`, `LosFormatter`,
  `NetDataContractSerializer`, `SoapFormatter`; `TypeNameHandling` other than `None`;
  `unserialize($input)` without `allowed_classes`; `pickle.loads`, `joblib.load` or `torch.load`
  without `weights_only=True` on uploaded files; `yaml.load` with an unsafe loader; `Marshal.load`
  or `YAML.unsafe_load` on request data; `node-serialize`'s `unserialize`.

## Tests

**Setup.** One account you own, at the lowest role that reaches the blob; use your own cookie or
your own object only. An out-of-band collector (DNS and HTTP) and a fresh marker per request
(`bp-ds-<random>`). When you can match the library versions, build and run the payload in a local
lab first, so the live request is a single shot. Allowed effects: one DNS lookup or a short `sleep`.
Never a shell, a download or a file write. Send one payload at a time: a bad object can kill a
worker thread, and a burst of them is a DoS. Stay away from queues and caches that workers share
with other customers.

1. **Baseline the blob.** Send the legitimate value unchanged (it works), then with one byte flipped
   in the middle, then with the value removed. Record status, length and error text for each. If the
   flipped byte gives a MAC, signature or padding error, the blob is protected: go to test 6.
2. **Parse probe, no gadget.** Send a well-formed object of a type the platform knows but the
   feature does not expect: a plain `java.util.HashMap` or `String`; `O:8:"stdClass":0:{}` against
   `O:12:"BpNoSuchCls1":0:{}`; a pickle of a plain dict. If "valid but wrong type" and "garbage"
   answer differently, the server parses before it checks.
3. **JDK-only DNS probe (Java).** The URLDNS chain uses only JDK classes and makes the target resolve
   a hostname while reading the object; nothing runs. A lookup of your marker proves that your
   bytes were deserialized.
4. **Gadget fingerprint, then one chain.** Learn the libraries from stack traces, jar names in
   errors, leaked `pom.xml` or lockfiles (see `source-leak.md`) and version banners. Pick the single
   chain that matches and give it a DNS lookup or `sleep` as its effect. Spraying every gadget is
   noisy, unrepeatable and can crash the service.
5. **Python, PHP, Ruby.** Pickle: a `__reduce__` that returns a harmless callable, such as
   `socket.gethostbyname` on your marker host or `time.sleep(5)`, shows arbitrary calls without a
   shell. PHP: a chain for the framework in use (the phpggc catalogue) with `gethostbyname` and your
   marker host as function and argument. Ruby: a chain for the exact Ruby and gem versions, same
   DNS effect.
6. **Signed or encrypted blobs.** Look for the key: framework defaults, sample keys copied from
   documentation, `secret_key_base`, `APP_KEY` in a leaked `.env`, a `machineKey` in a leaked
   `web.config`. Test a candidate offline by verifying or decrypting the target's own legitimate
   blob; no request is needed. Only then forge one object whose effect is the DNS probe.
7. **ViewState.** Flip one byte of `__VIEWSTATE`. "Validation of viewstate MAC failed" means the MAC
   is on, and since .NET 4.5.2 it cannot be switched off. Without the key, stop here; with a leaked
   one, test 6 applies.
8. **Polymorphic JSON and YAML.** Name a platform type whose only effect is a lookup: fastjson
   `{"@type":"java.net.Inet4Address","val":"<marker-host>"}`; a `java.net.URL` under Jackson default
   typing; a Json.NET `$type` whose error message shows whether the type was resolved;
   `!!python/object/apply:time.sleep [5]` for PyYAML.
9. **JNDI lookups in logged strings.** `${jndi:dns://<marker-host>/a}` in headers and fields that get
   logged, one marker per field. Pipelines may process logs hours later, so note marker, field and
   time. Stop at the DNS hit: serving a class over LDAP means loading your code into their JVM.

## The check that separates a real bug from a 200 OK

1. **The effect belongs to your object.** The lookup arrives with this request's marker, from the
   target's address space, only when the crafted object is present. The legitimate blob and the
   broken blob, sent the same way, produce nothing.
2. **Deserialization and execution are separate claims.** A URLDNS hit confirms untrusted
   deserialization. A gadget's effect (a scaling `sleep`, a lookup made by a called function) shows
   code execution. Report the one you have.
3. **Timing repeats and scales.** Interleave `sleep 0`, `5` and `10`, three rounds each.
4. **Keys proven offline.** A claimed default or leaked key verifies the target's own blob before you
   forge anything with it.

Then stop: one lookup or one scaled delay is the proof. No commands beyond it, no reading files or
environment, no persistence, and expire or log out of any session you forged.

## What triagers reject

- **"This cookie decodes to a serialized object"** with no sign that the server accepts modified
  bytes. It may be signed and checked.
- **An error on a flipped byte.** That is the integrity check doing its job.
- **URLDNS sold as RCE.** It confirms deserialization; without a working gadget, expect a lower
  rating and say so yourself.
- **DNS hits from your own resolver, proxy or browser,** or with no marker tying them to the request.
- **Gadget sprays** with no single chain that reproduces.
- **"The default key exists in this version"** without showing the target's blob verifies under it.
- **Running your own code where that is the product:** a notebook, a model sandbox, a script
  feature. It counts only when it reaches another user's or the platform's context.
- **Deserialization in the browser.** Client-side parsing is not a server bug.
- **Crashes** from deep nesting or huge collections: usually excluded, and against our conduct.

## Chains that make it pay

- **Leaked key in `.env`, `web.config` or app config → forged signed object → execution or
  session forgery** (see `source-leak.md`, `aspnet.md` and `laravel.md`).
- **Signed session store + known secret → a session for any user, no gadget needed** (see
  `session.md` and `ato.md`).
- **Upload + a `phar://` path in another feature → PHP object injection** (see `file-upload.md` and
  `lfi.md`).
- **Type names in API JSON → URL or JNDI fetch → internal reach** (see `ssrf.md` and
  `springboot.md`).
- **User-written job or queue payload → read by a privileged worker → execution there.** Prove it on
  a payload only your account produces.
- **Model or dataset import → pickle on a shared training or inference worker** (see `llm-ai.md`).
- **Execution confirmed → `rce.md` for how far the proof goes.**

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| A blob that decodes to serialized data, server-side acceptance not shown | Informative |
| Untrusted deserialization confirmed by a JDK-only DNS probe, no gadget | Medium (programs vary) |
| A known or leaked signing key that verifies the target's blobs | Medium to High |
| A gadget chain or forged object that runs code, authenticated | High to Critical |
| The same from a cookie or public endpoint with no login | Critical |

The rating follows the furthest step you actually showed. A plausible gadget on the classpath is not
the same as one that fired, so score the probe you ran and name the gap that remains.

## Public reports

None in the reference library's verified set for this class. The patterns come from its
methodology notes, not from cited disclosures.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-deserialization.md`, `skills/hunt-deserialization/SKILL.md`, the
deserialization patterns in `docs/disclosed-reports/hunt-rce.md`, and
`skills/triage-validation/SKILL.md`. Rewritten in our own words, cut to what the discoverer and the
validator need, and reorganised around bountyproof's two accounts, negative control first and stop
at the primitive. Two claims in the sources are corrected here: that deserialization leads to RCE
with no preconditions (it needs a reachable gadget or a forgeable key), and that a ViewState with no
separate `__VIEWSTATEMAC` field is unsigned (the MAC sits inside the blob). The report URLs are
theirs, unchanged. See `docs/credits.md`.
