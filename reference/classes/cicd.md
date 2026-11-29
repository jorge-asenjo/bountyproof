# CI/CD pipelines

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Public workflows of an in-scope repo.** `.github/workflows/*.yml` triggered by
  `pull_request_target`, `issue_comment`, `issues`, `discussion` or `workflow_run`, all of which run
  with the base repo's token and secrets while reading data an outsider wrote. Danger grows when
  `${{ github.event.pull_request.title }}`, `.body`, `github.head_ref`,
  `github.event.comment.body` or `github.event.issue.title` sits inside a `run:` block or an
  `actions/github-script` `script:`, or when the job checks out
  `github.event.pull_request.head.sha` and then builds or installs from it.
- **Runner and permission hints.** `runs-on: self-hosted` on a public repo, no `permissions:` block
  or `write-all`, `id-token: write` next to a cloud login action with a `role-to-assume:` ARN.
- **CI servers.** A self-hosted automation server's own version and session headers (`X-Hudson`
  and its siblings), `/login?from=`, `/jnlpJars/`, `/script`, `/computer/`; a GitLab instance (`/api/v4/`,
  `_gitlab_session` cookie); login pages of other build or deploy dashboards on an in-scope host.
- **Build output where anyone can read it.** Run logs and artifacts of a public repo, an artifact
  uploaded with `path: .` (it carries `.git/config`, where checkout stores its token), debug
  logging or `set -x` that prints the environment, `terraform.tfstate` or `.tfstate.backup` in a
  bucket or repo, container images on a public registry under the program's name with `ARG` or
  `ENV` holding keys in their history.
- **Internal package names.** A scoped or internal name in a lockfile, a source map or a leaked
  `package.json` that might not exist on the public registry.
- **White-box smells (with reachability, not alone).** Expressions expanded straight into shell
  text, a privileged trigger followed by a checkout of the PR head, a cache keyed on a value the
  PR controls, a GitLab rule that runs protected jobs for merge requests from forks.

## Tests

**Setup.** Most CI tests run outside the harness: a pull request makes the program's runners do the
work, so the `scope-guard` never sees those requests. That puts the whole burden on the rules.
Test only repos and CI hosts the program lists, under accounts you own. A is your outside GitHub or
GitLab account with a fork; B is a second repo you own where you copy the target's workflow
unchanged. Generate a marker (`bp-<random>`). Payloads compute or echo the marker; they never print,
encode or send a secret, because public run logs are readable by anyone.

1. **Read before you touch.** Collect the workflow files and trace each untrusted field to its
   sink. A linter for Actions (zizmor, actionlint) speeds this up; its output is a lead, not proof.
2. **Negative control in your replica.** In B, trigger the copied workflow with a plain title or
   branch name and record the log. Then repeat with a title that closes the quote and runs
   `echo bp-<random>-$((6*7))`. The computed `42` next to the marker shows the text became code.
3. **Poisoned checkout.** In B, a PR whose build hook (`preinstall`, a Makefile target, a local
   action) echoes the marker shows the privileged job runs PR code. No expression needed.
4. **Against the target, once and only if the rules allow it.** Open one PR (or comment) from A
   with the same marker payload. Read the job's "Set up job" section: it lists the token's
   permissions, which is your impact statement. Then close the PR. Never touch the token itself.
5. **Self-hosted runners.** Check whether fork PRs need approval first; a run that never started
   proves nothing. If one runs, `hostname` plus the marker is the proof. No metadata reads, nothing
   left on the machine.
6. **OIDC trust.** From outside you cannot read the role's trust policy. A role that skips the
   `sub` condition accepts tokens from any repo, yours included; a `repo:<org>/*` wildcard needs
   code running in one of their repos first. Trying the role from B means calling the cloud's STS
   from a runner: do it only with the program's written OK, make one `get-caller-identity` call,
   and stop.
7. **Automation server with a Groovy console.** Anonymous `GET /script`: the console page versus a login redirect or 403. If the
   console is open, `POST /scriptText` with `println "bp-" + (6*7)` proves Groovy runs on the
   controller. For CVE-2024-23897 (fixed in 2.442 and LTS 2.426.3), ask the CLI for one harmless
   file such as `/etc/hostname`. Without Overall/Read only the first lines come back. Never request
   `secret.key`, `master.key` or `credentials.xml`.
8. **Logs, artifacts, state, images.** Read what is already public. The log masker hides only exact
   known values, so base64 and partial forms slip through. A `GITHUB_TOKEN` dies when its job ends;
   PATs, cloud keys and database passwords may not.
9. **Found secrets.** Checking a key means calling the issuer's API, a host the guard allows only
   if `notes/scope.json` lists it. If it does, make one identity call (`sts get-caller-identity`,
   `GET /user`) and nothing more. If it doesn't, report what you saw, where, and why it looks live.
10. **Runner tokens and package names.** Registration tokens are legacy on current GitLab. Never register
    a runner: it attaches your machine to their pipelines. Report that registration is open and
    where the token leaked. For an unclaimed internal package name, report the
    name and where it leaked; publishing a package runs code on machines you don't own.

## The check that separates a real bug from a 200 OK

A green run, a reachable `/script` URL or a `.tfstate` that downloads all look like findings. They
are real when one of these holds:

1. **Your marker ran in their context.** The computed marker appears in a log of the target's
   workflow, the replica showed the same flow first, and the job's permission list shows what the
   token could do. A blind step needs an OOB hit carrying the marker; green status alone is nothing.
2. **The console executed.** `/scriptText` returned your computed value, or the CLI returned one
   line of a real file. A login page, an SSO error or "no such agent" with nothing leaked is a
   patched or protected instance.
3. **The secret is live and yours to name.** A state file or log holds at least one real credential,
   not just IDs and ARNs, and either one identity call confirmed it or the report says exactly why
   it was not checked.
4. **The trigger is really privileged.** The event is `_target`, a comment or `workflow_run`, not a
   plain `pull_request` from a fork, and the untrusted value reaches a shell or script sink rather
   than an `if:` or a quoted `env:` variable.

Then stop. One marker in one run, one Groovy value, one file line or one identity call is the proof.
Close your PR, delete your branch, and tell the program which secrets the job could reach so it can
rotate them.

## What triagers reject

- **A login page or 403 on `/script`** written up as an open console.
- **`pull_request_target` with no sink.** Untrusted input that only feeds an `if:`, or that
  reaches the shell as a quoted `env:` variable, cannot inject anything.
- **Plain `pull_request` workflows from forks:** read-only token, no secrets.
- **State files with metadata only,** and secrets that turn out expired, example or already rotated.
- **Dead tokens.** A `GITHUB_TOKEN` read from an artifact after its job ended.
- **Protected variables** reachable only from branches you cannot push to.
- **Scanner and linter output** pasted without a demonstrated flow.
- **Secrets printed in public logs by your own test,** or a published package that ran on their
  builds. That is a rules violation, not a finding.

## Chains that make it pay

- **Workflow injection → write token → push to a protected branch or a release.** Describe the
  permission; don't push (see `rce.md`).
- **Code in a default-branch context → cache entry a release job restores.** A fork's plain
  `pull_request` run writes only to its own PR scope; the poisoning needs code running in the base
  branch context.
- **Open script console on the build server → credential store → cloud, cluster, registry** (see `cloud-misconfig.md`
  and `k8s.md`).
- **Leaked token in logs or artifacts → private repos → more secrets** (see `source-leak.md`).
- **IDOR on a CI object → runner token or job run as another user** (see `idor.md`).
- **OIDC role without `sub` → their cloud account from your repo** (see `cloud-misconfig.md`).
- **Runner on the cluster → job service account → cluster rights** (see `k8s.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Dangerous-looking workflow with no proven flow, version banner, login page | Informative |
| Secret in a log or artifact that is expired or of narrow scope | Low to Medium |
| Live credential in logs, artifacts, state or image history | High to Critical (by what it opens) |
| Workflow injection with secrets or a write token, self-hosted runner execution | Critical |
| Open script console on the build server, CLI file read, OIDC role assumed from outside | Critical |

Rate by what the job or credential could reach, and say whether a maintainer had to approve
anything first.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/925585 (builds resolving an internal package name from the public
  registry, $30,000)
- https://hackerone.com/reports/231460 (a production build server accepting any account from a public
  identity provider, with job execution, $15,000)
- https://hackerone.com/reports/894569 (pipeline jobs run as an arbitrary user, $12,000)
- https://hackerone.com/reports/509924 (a CI runner token returned to a caller without access to the
  project, $12,000)
- https://hackerone.com/reports/215625 (a developer token exposed in openly readable build output)

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`skills/hunt-cicd/SKILL.md`, with report URLs from `docs/disclosed-reports/hunt-rce.md`,
`hunt-cloud-misconfig.md`, `hunt-business-logic.md` and `hunt-source-leak.md`. Rewritten in our own
words, cut to what the discoverer and the validator need, and reorganised around accounts and
replicas you own, negative control first and stop at the primitive. Two claims in the source are
corrected here: `GITHUB_TOKEN` and `secrets.*` are not shell variables unless the workflow maps
them through `env:`, and a fork's plain `pull_request` run cannot poison caches restored on the
default branch. The report URLs are theirs, unchanged. See `docs/credits.md`.
