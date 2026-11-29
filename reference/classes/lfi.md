# Path traversal / LFI

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Parameters that name a file.** `file`, `path`, `page`, `template`, `view`, `lang`, `locale`,
  `theme`, `layout`, `include`, `doc`, `download`, `img`, `pdf`, `report`, `dir`, `name`; JSON
  fields such as `filename`, `path` or `key`; path segments after `/download/`, `/static/`,
  `/files/`, `/export/`.
- **Features that handle files.** Downloads and exports, attachment viewers, avatar and thumbnail
  processors, document converters, package or artifact registries, backup, restore and import
  features that unpack archives, copy or rename endpoints.
- **Response markers.** Errors that echo a filesystem path (`failed to open stream`,
  `No such file or directory`, `FileNotFoundException`, `ENOENT`), different answers for names that
  exist and names that don't, a `Content-Type` that follows the extension you sent.
- **Tech fingerprints.** PHP `include` behind `?page=` (stream wrappers such as `php://filter` then
  matter); Java servlets with `WEB-INF/`; Node `res.sendFile` or `fs.readFile`; Python `send_file`
  or `open(os.path.join(…))`; nginx `alias`; Tomcat behind a proxy; Windows hosts (`\`, drive
  letters).
- **Archive and image pipelines.** Imports from zip or tar (entry names with `../`, symlinks), and
  image converters that follow paths written inside the file (ImageMagick coders, SVG references,
  PNG text chunks naming a profile file).
- **White-box smells (with reachability, not alone).** `path.join(base, input)` or
  `os.path.join(base, input)` with no check that the resolved path stays under `base` (Python's
  join also discards `base` when the input is absolute); `startsWith(base)` without a trailing
  separator, so `/srv/files-old` passes a check for `/srv/files`; a filter that strips `../` once;
  URL decoding after the check; `new File(base, name)`; `include($_GET['page'] . '.php')`; an nginx
  `location /static` without a trailing slash in front of `alias /var/www/static/`; extraction code
  that writes each entry's name as given (`ZipEntry.getName()`, `tarfile.extractall` with no filter).

## Tests

**Setup.** One account you own (A), and B when files are stored per user. Upload or create a file
of your own with a known name and content (`bp-<random>.txt`) so you know where the intended
directory is and what a real read looks like. Choose a target outside it whose content is harmless
and recognisable: `/etc/os-release` or `/etc/hostname` on Linux, `C:\Windows\win.ini` on Windows.
`/etc/passwd` is accepted almost everywhere and holds no hashes, but its first line is all you keep.
Never `.env`, keys, `/proc/self/environ`, logs or config files: they hold secrets.

1. **Baseline.** Your own file by its normal name, then a missing name (`bp-missing-<random>.txt`).
   Record both answers. That is your existence control.
2. **An indirect path to your own file.** `x/../bp-<random>.txt` or `./bp-<random>.txt`. Your file
   coming back means traversal sequences are resolved rather than refused, and nothing else was
   touched.
3. **Out of the directory.** Enough `../` to reach the root (spare ones are harmless), then the
   target. Then the absolute path alone, because some joins drop the base for absolute input.
4. **Encodings and filters, one at a time.** `%2e%2e%2f`, double encoding (`%252e%252e%252f`),
   `..%5c` and `\` on Windows, `....//` against a filter that strips once, mixed slashes. If a fixed
   extension is appended, aim at a target that already ends in it or record the limit; the null
   byte only works on very old runtimes.
5. **Traversal in the URL path.** Clients collapse `../` before sending, so send it raw
   (`--path-as-is`) or encoded. Probe disagreements between proxy and backend: `..;/` for Tomcat
   behind a proxy, `/static../` for an nginx `alias` missing its slash.
6. **PHP includes.** When the parameter is included rather than read,
   `php://filter/convert.base64-encode/resource=` plus the page you are on returns its source as
   base64. Pick that page, not a config file.
7. **Archives.** Build a zip or tar of your own holding a symlink to the harmless target, import it,
   and open the imported entry. Test write traversal (`../` in an entry name) only where the rules
   allow writes: one new, uniquely named, empty text file in a place you can read back, never over
   an existing file, never in system or startup paths, and listed in the report for removal.
8. **Converters.** Upload an image or document of your own that refers to the harmless target in
   the way the converter resolves it, and check whether the output carries the target's bytes.
9. **No content returned.** Compare an existing and a missing target outside the directory
   (`/etc/os-release` against `/etc/bp-missing-<random>`) plus a third known file. A stable
   difference is an existence oracle, weaker than a read; call it that.

## The check that separates a real bug from a 200 OK

A changed response to `../` is not a read. The finding is real only when all three of these hold:

1. **Content, not your path.** The response carries the target's own bytes (`ID=` and `NAME=` lines
   of `os-release`, the `[fonts]` section of `win.ini`), not your input echoed in an error message.
   For a source read, the base64 decodes to the real source of that page.
2. **It differs from nothing.** The missing-file control answers differently, and the body is not a
   generic page that would have matched anyway.
3. **It is outside what A may read.** The path really left the intended directory, and the same
   file is not already served to A (a public static asset, a document A owns).

Then stop. One harmless file is the proof. Do not read keys, `.env`, environment, logs or other
users' files; if one comes back by accident, keep a redacted excerpt and report it. Describe the
code-execution routes (log or session poisoning, filter chains, an uploaded archive) instead of
trying them: each one plants or runs code on a shared server.

## What triagers reject

- **Your path echoed in an error message.** That is the formatter, not the disk.
- **A status or error difference alone.** The app may refuse `../` by string match without opening
  anything.
- **Files that are public anyway,** or traversal that stays inside the app's own public directory.
- **An existence oracle** filed as a read.
- **A version banner or scanner hit** for a known traversal CVE without the read on this host.
- **"Server compromise"** claimed from `/etc/passwd`.
- **Secrets or many files read "to show impact".** One file proves the class; the rest breaks the
  rules.

## Chains that make it pay

- **Read → secrets → backend access.** Name the config, `.env` or cloud credential file the same
  request would reach; if a secret does appear, check its validity read-only (see `source-leak.md`
  and `cloud-misconfig.md`).
- **PHP include → source → more bugs,** and filter chains or log and session poisoning → code
  execution. Describe, do not plant (see `rce.md`).
- **Traversal on write or unpack (zip slip) → code or config overwritten → RCE** (see
  `file-upload.md`).
- **An upload plus `phar://` → deserialization** (see `deserialization.md`).
- **`WEB-INF/` or app config read → source, keys and internal routes** (see `springboot.md`,
  `aspnet.md`, `laravel.md`).
- **A per-user file store with traversal → other users' files,** shown on B (see `idor.md`).
- **The same read by another road:** `file://` through SSRF or XXE (see `ssrf.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Existence oracle, or traversal limited to public files | Low or informative |
| Read of a harmless system file outside the directory | Medium (the cheat sheet's 6.5 with a login) |
| Read that reaches secrets, source or other users' files | High |
| Write or unpack outside the directory, or a read that leads to code execution | Critical |

`C:H` means the request can read any file the process can; say which files that includes rather
than reading them.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/1439593 (a bulk import that kept symlinks when unpacking a tar
  archive, reading arbitrary files, $29,000)
- https://hackerone.com/reports/827052 (a file-copy step that trusted the name it was given and
  copied files from anywhere on disk, $20,000)
- https://hackerone.com/reports/733072 (traversal in a package registry API, $12,000)
- https://hackerone.com/reports/822262 (traversal in a package registry API, $12,000)
- https://hackerone.com/reports/1497169 (traversal in a management console, $10,000)

More in the same class:
https://hackerone.com/reports/1132378,
https://hackerone.com/reports/2995025,
https://hackerone.com/reports/3712279,
https://hackerone.com/reports/1394916,
https://hackerone.com/reports/1378889,
https://hackerone.com/reports/2434811,
https://hackerone.com/reports/301432,
https://hackerone.com/reports/307808,
https://hackerone.com/reports/682774,
https://hackerone.com/reports/1302155,
https://hackerone.com/reports/1415820,
https://hackerone.com/reports/519220,
https://hackerone.com/reports/1400238,
https://hackerone.com/reports/1404731,
https://hackerone.com/reports/243156,
https://hackerone.com/reports/1858574,
https://hackerone.com/reports/876295,
https://hackerone.com/reports/727727,
https://hackerone.com/reports/436928.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-lfi.md` and `skills/hunt-lfi/SKILL.md`. Rewritten in our own words,
cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. One claim in the source (that Node
traversal comes from `express.static` or from `path.join` used without `path.normalize`) is
corrected here: `express.static` refuses traversal, and `path.join` already normalises, so the fix
is to resolve the path and check it stays under the base. The report URLs are theirs, unchanged.
See `docs/credits.md`.
