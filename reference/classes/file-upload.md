# File upload

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Anything that takes a file.** Paths `/upload`, `/uploads/`, `/files`, `/attachments`, `/avatar`,
  `/media`, `/import`, `/restore`, `/backup`, `/theme`, `/plugin`, `/convert`, `/preview`,
  `/thumbnail`; multipart bodies with `filename=`; presigned upload flows (`/presign`, signed storage
  URLs) where the client picks the key or the type.
- **Where the file comes back from.** The app's own origin (`app.target.example/uploads/…`) or a
  separate sandbox domain or bucket. On fetch, read `Content-Type`, `Content-Disposition`,
  `X-Content-Type-Options` and any `Content-Security-Policy: sandbox`. Those headers decide most of
  the outcome before you send a payload.
- **Something processes it.** Thumbnails and resizing (ImageMagick, libvips, GD), video transcoding
  (FFmpeg), document previews and conversion (LibreOffice, Ghostscript, PDF renderers), metadata
  readers (ExifTool), archive extraction (imports, themes, plugins, bulk upload), XML-based formats
  (DOCX, XLSX, SVG).
- **Stack hints.** PHP on Apache (per-directory `.htaccess`), IIS (`web.config`, `.aspx`), Java
  servlet containers (`.jsp`, `.war`, PUT enabled), old runtimes.
- **Validation tells.** Errors that name the extension, MIME type or magic bytes; a check that lives
  only in the `accept=` attribute; the original name kept in the stored path or echoed back raw.
- **White-box smells (with reachability, not alone).** Extension checked by blocklist or `endswith`;
  MIME type taken from the request part; the file written under the client's name; archive
  extraction (`extractall`, unzip helpers) without a check that each entry stays inside the target
  folder; stream functions on a user-influenced path in PHP before 8 (`phar://`); an uploads folder
  inside the web root with script handlers enabled.

## Tests

**Setup.** Two accounts you own, A and B, and an OOB collector you control. Upload only to your own
accounts, keep files small and delete them afterwards. Never upload a shell that takes commands: to
show server-side execution, use a file that prints one computed value (the result of `7*191`, or a
hash of your marker) and does nothing else.

1. **Baselines.** As A, upload a normal image. Record where it is stored, its URL, the headers it is
   served with, and whether it was re-encoded (resizing usually strips appended content). Then upload
   a `.txt` with a marker and see how that is served. These are your negative controls.
2. **Decide the channel.** Served from a sandbox domain with `attachment`? Browser-side execution is
   out; spend your time on processing and paths. Served inline from the app's origin? Test active
   content next.
3. **Active content in the browser.** An SVG whose script writes `document.domain`, an HTML file, and
   a file with an allowed extension and an HTML body. Open each stored URL as B, in a real browser,
   as a top-level navigation. Note the served `Content-Type` and `nosniff`.
4. **Execution on the server.** Against the extension check: case changes, alternative extensions
   the handler maps, double extensions, trailing dots, spaces or slashes where the platform strips
   them; a mismatched content type; magic bytes in front of the code. Per-directory configuration
   (`.htaccess`, `web.config`) only where the stack reads it, and only to map your marker file. Fetch
   the file: the computed value means execution, the raw source means storage.
5. **Filename and path.** `../` and its encodings in `filename`. Check where the file ended up and
   read it back from there if a route serves it. Write only new marker files; never overwrite one
   that exists.
6. **Archives.** A zip whose entry is named `../bp-marker.txt`; an archive holding a symlink entry
   (`zip -y`, or tar without dereferencing) that points at a harmless readable file such as
   `/etc/hostname`. After extraction, see where entries landed and whether the link's target is
   served back. No decompression bombs.
7. **Parsers.** An XML format with an external entity pointing at your collector; an image or media
   file that references a URL (SVG `<image href>`, an HLS playlist for a video feature) aimed at your
   collector. One hit with your marker proves the fetch; internal reach needs `ssrf.md`'s proof.
8. **Who can fetch it.** Can A open B's upload by its URL or ID, and are upload paths guessable?
   (see `idor.md`)

## The check that separates a real bug from a 200 OK

"Upload successful" means bytes were stored. The finding is real when one of these holds:

1. **Server-side execution.** Fetching the file returns the computed value, not the source. A stored
   `.php` served back as text is a write primitive, not code execution.
2. **Stored XSS.** Script runs on the target origin (`document.domain` is the in-scope host) when B
   opens the URL top-level in a real browser. `Content-Disposition: attachment`, a sandbox domain, a
   `null`, `data:` or `blob:` origin, or a CSP sandbox each rule it out. An SVG loaded through `<img>`
   never runs script.
3. **Path or archive escape.** Your marker file exists outside the upload folder and you read it from
   there, or the symlink's target comes back in a response.
4. **Parser fetch.** An OOB hit carrying your marker arrives from the target's infrastructure, timed
   with your upload.

Then stop. One marker, one fetch. Delete what you uploaded, and give the program the exact path of
anything you wrote outside the upload folder.

## What triagers reject

- **Accepted, never executed or rendered.** Any extension stored and served as a download or as
  plain text.
- **Sandboxed serving.** A separate domain or `attachment` disposition, with no inline render path.
- **Self-only XSS.** A file only you can open, with no share, attachment or profile view that puts it
  in front of B.
- **Traversal characters echoed back** while the stored name on disk is clean.
- **Hosting any file type** on a CDN or bucket meant for it, with no effect on the target.
- **Denial of service.** Huge files, decompression bombs, pixel floods.
- **Metadata left on your own photo,** unless other users' location or data leaks and the program
  counts it.
- **A DNS lookup only** from a parser, with nothing fetched.

## Chains that make it pay

- **Served inline on the target origin → stored XSS → actions as B** (see `xss.md`).
- **Write outside the folder → config or template replaced → code execution,** shown with a new
  marker file only (see `lfi.md` and `rce.md`).
- **Symlink inside an archive → arbitrary file read** (see `lfi.md`).
- **Processor fetches a URL → internal services or metadata** (see `ssrf.md` and
  `cloud-misconfig.md`).
- **XML parsed from an upload → local file read** (see `lfi.md`).
- **PHP archive metadata read through `phar://` → object deserialisation** (see
  `deserialization.md`).
- **Presigned upload with a client-chosen key or type → overwrite of others' objects, or HTML served
  inline** (see `cloud-misconfig.md`).
- **Uploads reachable by ID → B's private files** (see `idor.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Any type accepted, served from a sandbox or as a download | Informative |
| Stored XSS through an upload served on the target origin | Medium to High |
| Processor fetch with internal reach shown | Medium to High |
| Archive or filename escape that reads files | High |
| Server-side execution, or a write that leads to it | Critical |

Say how the file reaches its consumer (served, parsed, extracted) and with which headers; the rating
follows that consumer, not the upload form.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/1609965 (a size check on decompressed archives bypassed in a file
  processing pipeline, $33,510)
- https://hackerone.com/reports/1439593 (symlinks kept when an uploaded import archive was untarred,
  giving arbitrary file read, $29,000)
- https://hackerone.com/reports/1154542 (an upload proxy that mishandled file extensions, $20,000)
- https://hackerone.com/reports/748903 (an unrestricted upload, grouped in the source with web
  shell and stored script outcomes)
- https://hackerone.com/reports/583184 (arbitrary file write through upload path handling)

More in the same class:
https://hackerone.com/reports/1890284,
https://hackerone.com/reports/3589247,
https://hackerone.com/reports/3780695.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-file-upload.md` and `skills/hunt-file-upload/SKILL.md`, plus three
report URLs whose own descriptions match this class, from `docs/disclosed-reports/hunt-rce.md`
(1609965, 1154542) and `docs/disclosed-reports/hunt-lfi.md` (1439593). Rewritten in our own words,
cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. Three claims in the sources are
corrected here: a symlink survives only inside an archive (and `tar --dereference` stores the
target's content, not the link), `.phps` and `.inc` are not executed by default PHP handlers, and
browsers do not sniff a file declared as PDF into HTML. The report URLs are theirs, unchanged. See
`docs/credits.md`.
