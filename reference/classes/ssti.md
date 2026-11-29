# SSTI

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Features that let users write placeholders.** Email and notification templates
  (`{{ first_name }}`), invoice and PDF designers, CMS page and theme editors, marketing automation,
  "preview" buttons, custom welcome or error messages, report titles, webhook payload templates.
- **Values that end up inside template source.** A name, subject or label pasted into the text of a
  confirmation email or a PDF before rendering; error messages built by concatenation; view or
  fragment names built from a parameter (`lang`, `template`, `view`, `theme`, `layout`).
- **Response markers.** Engine errors in the body (`jinja2.exceptions`, `TemplateSyntaxError`,
  `Twig\Error`, `freemarker.core`, `org.apache.velocity`, `org.thymeleaf`,
  `ActionView::Template::Error`, `SpelEvaluationException`); a blank gap where a probe was sent,
  meaning it evaluated to nothing.
- **Tech fingerprints.** Python (Jinja2, Mako), PHP (Twig, Smarty, Blade), Java (FreeMarker,
  Velocity, Thymeleaf, Pebble, Spring SpEL, Struts OGNL), Ruby (ERB, Slim, Haml), Node (Handlebars,
  Pug, EJS, Nunjucks).
- **Expression languages outside templates.** Spring headers or properties evaluated as SpEL, OGNL
  in old Struts, EL in Java bean-validation messages built from user input
  (`buildConstraintViolationWithTemplate`).
- **White-box smells (with reachability, not alone).** `render_template_string(`,
  `Environment().from_string(`, `Template(user_input)`; `createTemplate(` in Twig; a FreeMarker
  `Template` built from a `StringReader`; `Velocity.evaluate(`; `ERB.new(`; `pug.compile(`,
  `ejs.render(`, `Handlebars.compile(` on request data; `parseExpression(` on request data; a
  Spring controller that returns a view name built from a parameter.

## Tests

**Setup.** One account you own (A), plus B when the output reaches another user (a shared template,
an email to a teammate). A unique marker (`bp7k2q9x`). Read the raw HTTP response, and the raw
source of any email or PDF, for every result: what the browser shows after its own scripts run does
not count here.

1. **Baseline.** Send the marker alone and find every place it comes back: page, preview, PDF,
   email, export. Note whether it is escaped.
2. **Arithmetic with odd numbers.** Put the marker next to a product that cannot occur by chance
   (`1337*7331`, which gives `9801547`) in each syntax: `{{…}}`, `${…}`, `<%= … %>`, `#{…}`, `{…}`.
   The computed number beside your marker in the raw response is evaluation; the literal coming
   back is the negative result.
3. **Rule out coincidence and the browser.** Change the operands: the result must change with them.
   If the raw response holds the literal and only the rendered page shows the number, the
   evaluation is client-side (see `xss.md`).
4. **Fingerprint.** `{{7*'7'}}` gives `7777777` on Jinja2 and `49` on Twig. Then one construct
   unique to the engine you suspect (`?upper_case` for FreeMarker, `#set` for Velocity, a Ruby
   method in ERB), or the engine named in a syntax error.
5. **Every render path.** Live previews are often rendered by a script in the page while the real
   send uses the server engine, and the reverse. Trigger the real path on your own account: send the
   email to A, generate the PDF, publish the page in a space you own.
6. **Reach, without commands.** Check what the context exposes with harmless reads. In Jinja2,
   `{{ ''.__class__ }}` returning `<class 'str'>` means the object graph is open, while a security
   error means `SandboxedEnvironment`. Note known sandboxes: Twig's sandbox, Liquid, Handlebars from
   4.6 on (prototype access blocked by default). Do not print `config`, `settings`, the environment
   or request objects: they carry secret keys and credentials.
7. **Code execution, only where the program allows it.** One benign command (`id`, `hostname`) or
   one request to your collector with a unique label, once. No shells, no file writes, no reading
   files or environment. Where the rules forbid it, report evaluation plus the reach from step 6 and
   describe the RCE.
8. **Output you cannot see.** When the result lands somewhere else (a mail to another user, a log,
   a document generated later), route it to a place you own: A as recipient, a PDF you download.

## The check that separates a real bug from a 200 OK

`49` on a page is where most SSTI reports go wrong. The finding is real only when all three of
these hold:

1. **Computed on the server.** The raw response bytes, or the raw email source, hold the result of
   an expression you chose, with operands you varied, next to your marker.
2. **Evaluation, not display.** The literal probe is absent from the raw response while its result
   is there, and the marker sent alone comes back unchanged.
3. **The reach is stated from evidence.** Sandboxed or open, from step 6. RCE is claimed only with
   the output of step 7, or an out-of-band hit tied to that render.

A syntax error caused by your input shows it reached the template parser; follow it to an evaluated
expression before you call it SSTI. Then stop. Arithmetic plus one reach check proves the injection;
one benign command is the most you run for RCE. Do not browse the file system or the environment.

## What triagers reject

- **Client-side `{{…}}`** (AngularJS, Vue) filed as SSTI. It is XSS at most.
- **A literal probe coming back,** or a `49` that was already in the page.
- **Stack traces alone:** an engine error with no evaluated expression.
- **Placeholders working as designed.** A sandboxed engine that only reaches the documented
  variables is the feature, unless those variables expose other users' data.
- **"RCE" from arithmetic** inside a sandbox.
- **Secrets dumped "to show impact"** (`config`, environment variables).
- **Template editors restricted to admins** in products where editing templates is code by design.
  It counts when a low-privilege role can edit, or when the editor's input reaches the server
  engine unsandboxed against the product's own documentation.

## Chains that make it pay

- **Open engine → commands as the render worker** (see `rce.md`).
- **Sandboxed engine → data the context exposes:** other customers' or tenants' fields reached from
  A's template, shown on B (see `idor.md`).
- **Rendered output not escaped → stored XSS for every viewer or recipient** (see `xss.md`).
- **A template or view name you control → other templates or files** (see `lfi.md`).
- **A low-privilege role edits a template that staff or other users' emails render** (see
  `auth-bypass.md`).
- **Prototype pollution in Node → template compile gadgets → code execution** (see `nodejs.md`).
- **Expressions evaluated from Spring headers or properties → code execution** (see
  `springboot.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Engine error only, or a sandbox with nothing reachable | Low or informative |
| Client-side template injection | As XSS (see `xss.md`) |
| A sandbox that exposes other users' or tenants' data | Medium to High |
| Open engine, runtime objects reachable, no command run | High |
| A benign command or a labelled out-of-band hit shown | Critical |

Who can reach the field sets `PR`: an anonymous contact form and a paid-plan template editor are
far apart. Scope changes only if you show the render escaping its own component.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/125980 (server-side template injection that reached code
  execution)
- https://hackerone.com/reports/125027 (client-side template injection with a sandbox escape,
  giving script execution)

More in the same class:
https://hackerone.com/reports/164224,
https://hackerone.com/reports/217790,
https://hackerone.com/reports/423541,
https://hackerone.com/reports/2332623.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-ssti.md` and `skills/hunt-ssti/SKILL.md`. Rewritten in our own words,
cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. Two claims in the source are corrected
here: Mako uses `${…}`, not `#{…}` (that is Pug's and the Ruby engines' interpolation), and values
passed to a template as variables are never parsed, so a syntax error caused by your input means it
reached the template source. The report URLs are theirs, unchanged. See `docs/credits.md`.
