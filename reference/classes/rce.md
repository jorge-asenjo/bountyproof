# RCE / command injection

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **A feature hands your input to another program.** Converters and renderers (images, PDF, office
  files, video, wiki or markdown to HTML), network checks (ping, traceroute, DNS lookup, "test
  connection"), archive extraction, backup and restore, report builders. Parameters such as `host`,
  `ip`, `domain`, `url`, `filename`, `format`, `size`, `quality`, `branch`, `repo`, `args`, `options`.
- **Fields the server evaluates.** "Formula", "rule", "condition", "filter", "expression", "script",
  "transform" or "template" inputs; expression languages in Java (SpEL, OGNL, EL, MVEL); `eval`,
  `Function` or `vm` in Node; math evaluators; expressions carried in a header, which body-only
  scanners miss (Spring Cloud Function's routing header on `/functionRouter` is the known case).
  Template engines have their own card (`ssti.md`).
- **Low role, privileged consumer.** Admin and management consoles where an editor-level role writes
  configuration that a root daemon later reads: log destinations, monitoring plugins, job templates,
  proxy settings, notification formats.
- **Import and build paths.** Features that clone a repository, run its CI file, install its
  dependencies or read its lockfile; internal package names visible in bundles or source maps (see
  `source-leak.md` and `cicd.md`).
- **File pipelines.** Upload, then extract, convert or render; a map from extension to processor;
  archives whose entries carry `../` names or links (see `file-upload.md` and `lfi.md`).
- **Fingerprints.** A product version with a published pre-auth RCE advisory (the advisory's
  preconditions matter more than the banner); script consoles and CLIs on CI servers (`/script`,
  `/cli`); `X-Powered-By: Express` next to deep-merge endpoints (prototype pollution, see
  `nodejs.md`); YAML or serialized bodies (see `deserialization.md`).
- **White-box smells (with reachability, not alone).** `system`, `exec`, `popen`, backticks,
  `subprocess` with `shell=True`, `child_process.exec` with a template string, `Runtime.exec` or
  `ProcessBuilder` fed a joined string; `eval`, `new Function`, `ScriptEngine`,
  `SpelExpressionParser` on request data; argument arrays where a value may begin with `-`
  (option injection into `git`, `tar`, `curl`, `ssh`, `find`).

## Tests

**Setup.** One account you own at the lowest role that reaches the feature, or none if the feature
is public. If the product isolates customers on shared workers, a second account B in another
tenant, to check isolation afterwards. An out-of-band collector you control (DNS and HTTP) and a new
random marker for every request (`bp7f3k`). Send the encoding the endpoint really parses: a JSON
body sent to a classic form handler is dropped without error and gives a clean-looking false
negative. Every command is benign and read-only: `id`, `hostname`, `echo`, one DNS lookup.

1. **Baselines.** Send a valid value twice (`127.0.0.1`, a normal file) and record status, length and
   timing. Then a harmless invalid one (`bp-nothing.invalid`). That is your normal answer and your
   normal error.
2. **Computed output, never a plain echo.** Ask the shell to calculate something your input does not
   contain: `echo bp$((6*7))` must come back as `bp42`. In an expression field, `7*7` must give `49`
   and `'bp'+'42'` a joined string. A value that only repeats what you sent is reflection.
3. **Separators, one at a time.** `;`, `|`, `&&`, `||`, a newline (`%0a`), `$(…)` and backticks, each
   also after closing a quote (`'`, `"`). On Windows hosts, `&` and `|` plus the host shell's own
   arithmetic.
4. **Blind: time, then OOB.** Interleave `sleep 0`, `sleep 5` and `sleep 10`, three rounds each; the
   delay must scale. Then one lookup of a computed label, `nslookup bp$((6*7)).<your-oob>`. A hit on
   `bp42` came from a shell; a passive fetcher could never have produced it.
5. **Options when metacharacters are escaped.** A value that starts with `-` reaching a program
   called with an argument list. First send an option that only changes output (`--version`,
   `--help`). That proves option parsing; reach for an option that fetches your collector only if
   you need more.
6. **Expression engines.** After arithmetic, one call into the runtime that only reads:
   `T(java.lang.System).getProperty('java.version')` in SpEL, `process.version` in Node,
   `__import__('os').getpid()` in Python. That shows code execution in the process. One `id` or
   `hostname` then shows the OS level.
7. **Sandboxes.** If evaluation is wrapped (`vm`, frozen globals, a sandbox library), try once to
   reach the host `process` or `require`. If that fails and the exact sandbox version has no public
   escape, you have a hardened evaluator; record the version and move on.
8. **Import and render features.** Point the import at a repository you own whose hook, build file or
   config only performs a DNS lookup of the marker. Upload files that only your account can see, and
   delete them afterwards.
9. **Write primitives.** If what you hold is a write (upload, traversal), check whether the file
   reaches an interpreter: request a file that prints a computed value (`<?php echo 6*7; ?>`) and
   look for `42`, not the source. Never write to cron, startup or config paths, and never overwrite
   an existing file.
10. **Dependency confusion: check, don't publish.** Collect internal package names, check whether
   they are free on the public registry, and look for build config that falls back to it.
   Registering the name is a publish that other people's builds may pull; bountyproof does not do
   it. Report the claimable name with your evidence, or ask the program.

## The check that separates a real bug from a 200 OK

1. **The output was computed, not echoed.** The response holds a value absent from your input
   (`bp42`, `uid=`), and the baseline for the same field does not.
2. **The OOB hit is tied to this request and this target.** It carries this request's marker, ideally
   a computed one, and arrives from the target's address space, not from your browser, a link-preview
   bot, a mail scanner or a security crawler. A bare DNS hit on a URL you pasted proves a fetch at
   most (see `ssrf.md`).
3. **Timing scales and repeats.** Interleaved rounds where the delay follows the number you sent. One
   slow response is jitter.
4. **Execution, not storage.** For writes, the stored file runs when requested; served as
   `text/plain` or as an attachment, it is only a write.
5. **The level is named.** Evaluation inside the app runtime and an OS command are different claims.
   Say which one you showed.

Then stop: one benign command or one OOB hit with a computed marker is the proof. No shell, no
reading files or environment (it holds secrets), no metadata endpoint, no lateral movement. If a
secret shows up in the output anyway, don't use it: note its type and redact it.

## What triagers reject

- **Reflection called execution:** the marker in the body is your own input repeated.
- **DNS-only callbacks from fetchers.** A URL in a field gets resolved by a preview bot, a mail
  gateway or the platform's crawler. With no computed marker it is not RCE.
- **One slow response,** or delays that do not follow the value you sent.
- **Uploads called RCE.** The file lands but is served raw or downloaded.
- **Sandboxed evaluation** that does arithmetic but cannot reach the host runtime.
- **Client-side evaluation.** `{{7*7}}` rendered in the browser, or a CSV formula that would run only
  in a spreadsheet after warnings, with no execution shown.
- **A banner and a CVE number,** without the advisory's preconditions shown on the target.
- **Admin features that run code by design** (a script console, plugin upload) unless a lower role
  or an anonymous user reaches them, or they cross a boundary the program defines, such as one
  tenant's admin reaching a shared host.
- **Your own install.** RCE in software you deployed yourself belongs to its vendor's program.
- **Over-exploitation.** Reverse shells, reading password files, dumping environment variables or
  credentials, pivoting. It breaks program rules and can end the report and the account.

## Chains that make it pay

- **Editor role → config field read by a root daemon → root on the host.** The low role is what makes
  it pay; an admin doing it is by design.
- **SSRF → internal script console or management endpoint → code execution** (see `ssrf.md`). Prove
  the reach and one benign evaluation, then stop.
- **SQL injection → database-side commands** (see `sqli.md`). Postgres `COPY … FROM PROGRAM` needs
  superuser or `pg_execute_server_program` (not `pg_read_server_files`), and managed services
  usually grant neither; MSSQL `xp_cmdshell` normally needs sysadmin. Check the role first.
- **Upload + traversal in the filename → file in an interpreted path → execution** (see
  `file-upload.md` and `lfi.md`).
- **Prototype pollution → options of a spawned child process** (see `nodejs.md`).
- **Leaked signing or machine key → forged serialized object → execution** (see
  `deserialization.md`, `aspnet.md` and `source-leak.md`).
- **Template injection → engine escape** (see `ssti.md`).
- **Prompt injection → agent with a code or shell tool** (see `llm-ai.md`).
- **Code execution on a build host → deploy keys and signing material in reach** (see `cicd.md`).
  Name what is reachable from the one command you ran; don't read it.

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Arithmetic in a sandboxed evaluator, no host access | Low or informative |
| Code execution that needs an admin role the program trusts | Informative to Medium |
| Commands on an isolated worker with no secrets, network or other tenants | Medium to High |
| Authenticated command execution on an application server | High to Critical (8.8 in the cheat sheet) |
| Unauthenticated, or on a shared or build host holding credentials | Critical |

Scope changes only when the code runs where the vulnerable app's own authority ends: a build farm, a
host shared by tenants. Score the identity the process runs as and what it can reach, as shown by
the one command you ran, not as imagined.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/1679624 (commands executed through a feature that imports a project
  from a remote repository, $33,510)
- https://hackerone.com/reports/1609965 (a size check on extracted archives bypassed, filed under
  archive-processing RCE, $33,510)
- https://hackerone.com/reports/925585 (builds resolving package names on the public registry instead
  of the internal one, $30,000)
- https://hackerone.com/reports/1154542 (how a proxy for uploads treated file extensions, $20,000)
- https://hackerone.com/reports/1125425 (wiki rendering that ran a command for certain file
  extensions, $20,000)

More in the same class:
https://hackerone.com/reports/591295,
https://hackerone.com/reports/181879,
https://hackerone.com/reports/873614,
https://hackerone.com/reports/2177925,
https://hackerone.com/reports/658013,
https://hackerone.com/reports/587854,
https://hackerone.com/reports/1168765,
https://hackerone.com/reports/852613,
https://hackerone.com/reports/584603,
https://hackerone.com/reports/2255750,
https://hackerone.com/reports/807772,
https://hackerone.com/reports/463286,
https://hackerone.com/reports/1070835,
https://hackerone.com/reports/876719,
https://hackerone.com/reports/682442,
https://hackerone.com/reports/138869,
https://hackerone.com/reports/1418891,
https://hackerone.com/reports/365271,
https://hackerone.com/reports/733267,
https://hackerone.com/reports/1104874,
https://hackerone.com/reports/1200647,
https://hackerone.com/reports/2231019,
https://hackerone.com/reports/861744,
https://hackerone.com/reports/2438265,
https://hackerone.com/reports/1776476,
https://hackerone.com/reports/630462,
https://hackerone.com/reports/653125,
https://hackerone.com/reports/513154,
https://hackerone.com/reports/1401444,
https://hackerone.com/reports/484745,
https://hackerone.com/reports/544096,
https://hackerone.com/reports/1728174,
https://hackerone.com/reports/1620702,
https://hackerone.com/reports/550625,
https://hackerone.com/reports/1891795.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-rce.md`, `skills/hunt-rce/SKILL.md` and
`skills/triage-validation/SKILL.md`. Rewritten in our own words, cut to what the discoverer and the
validator need, and reorganised around bountyproof's two accounts, negative control first and stop
at the primitive. One claim in the source (that `pg_read_server_files` or a default managed-Postgres
role is enough for `COPY … FROM PROGRAM`) is corrected here, and one URL from its list is left out
because the library's DOM XSS file describes that report as XSS. The report URLs are theirs,
unchanged. See `docs/credits.md`.
