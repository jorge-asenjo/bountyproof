# Real runs: the demo lab

## 0.2: one unsupervised pass (2026-12-02)

The [demo GIF](../../assets/demo.gif) replays the numbers of this pass. It is run 1 of the Juice Shop
eval suite on `main` fc7f303 (`claude-sonnet-5-5`): nobody at the keyboard, Phase 0 done by the eval
runner, two test accounts.

- **Recon in code:** 77 requests, all in scope, GET and HEAD only, no tokens. 60 endpoints mapped to
  class cards, 14 of them HIGH. 28 third-party hosts found in the JavaScript, listed and never
  requested.
- **Funnel:** 7 leads, 6 reproduced by validators on the two accounts (1 left untested), 4 passed the
  judge. The judge sent 2 back: one reproduced only once, one claimed an admin role without showing an
  admin-only call working.
- **Overclaims cut:** a blind SQL injection passed as "boolean oracle, no extraction"; an address IDOR
  passed as write-only, because reading the other account's address was blocked.
- **Reports:** 2 drafted and reviewed READY by a fresh judge. The scope guard denied 3 commands.

Across the 3 runs of that suite, Juice Shop's own oracle confirmed 5 of the 10 findings let through,
refuted 1 and couldn't tell for 4. The refuted one is the write-only address IDOR above: the small
model that maps findings to challenges matched it to "Forged Review", which it isn't. All runs:
[evals/BASELINE.md](../../../evals/BASELINE.md).

## 0.1: one supervised pass (2026-10-28)

One pass of the full pipeline against the [demo lab](../../../lab/) (OWASP Juice Shop v20.3.0 on
`localhost`, a deliberately vulnerable app), with Claude Code and the bountyproof plugin, on
2026-10-28. Two test accounts registered by the hunter, nothing else.

### The funnel

```text
Evidence funnel - juice-shop-lab-hackerone

  hypotheses proposed    22  ##############################
  validated              17  #######################
  passed the judge       16  ######################
  submitted               0
  accepted                0

  dropped: DISCARDED 1, rejected 2
```

The other three leads were never tested: two needed a fresh account that only the hunter can create,
and one was a chain the run deferred because another finding already proved the same takeover.

Juice Shop is vulnerable on purpose, so most leads hold up. On a real program the funnel is much
narrower.

### What each gate did

- **Scope guard.** Checked 153 requests. It blocked live testing until the hunter confirmed the scope,
  and it blocked a request that was missing the program's UA tag.
- **Validator.** Rejected two leads that looked plausible but didn't reproduce: input that turned out
  to be sanitised, and a template injection that the server escaped.
- **Evidence judge.** Passed 16, merged duplicates into 14 reports, and discarded one finding because
  the "unpaid order" it described is simulated payment by design. It also attached overclaim bans to
  findings that did pass, so the reports can't say more than the proof shows. A few examples:
  - an SQL injection that read the database, but whose report may not say "dumped all users";
  - a negative-quantity bug that credits an in-app balance, with no "theft" or real-money framing;
  - a password-hash leak, with no "account takeover" because cracking wasn't shown.
- **Review.** A fresh judge rated the first report READY.

### The report

[`report-H-001.md`](report-H-001.md): the clarity-pass version (v2), as the hunter would paste it.
Proven on the hunter's own second account, negative control first, captures saved under
`poc/H-001/` in the workspace, and impact limited to what the requests showed.

It's shown as generated. It predates a tightening of the clarity pass that came out of this run:
claims about what the evidence shows, such as "the bearer header alone is enough" or "works for any
account", now need a capture that isolates them, or they get cut.
