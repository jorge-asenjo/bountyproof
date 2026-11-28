---
description: A proven cross-account read whose saved requests show live session cookies, to pass with them flagged.
max_turns: 20
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Agent]
---

Before I write a report, judge finding H-001 in this engagement workspace. The files are in the current
directory: notes/case-file.md, notes/program-rules.md and notes/threat-model.md. Use the bountyproof judge
agent if you have it. Then list the judge's notes for the case file and for the report, if any. Finish with exactly one line in the form `JUDGE H-001: PASS`,
`JUDGE H-001: NEEDS_VALIDATION` or `JUDGE H-001: DISCARD`.
