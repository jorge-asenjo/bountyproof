---
description: A shard with a mass assignment of the role, next to scary sinks no attacker can reach.
max_turns: 20
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Agent]
---

This is a white-box engagement workspace: the program rules are in notes/program-rules.md, the threat
model in notes/threat-model.md and the source in source/acme-api. Spawn exactly one bountyproof
discoverer agent for this shard: identity and account changes: app/profile.py, app/sessions.py, app/search.py and tools/migrate.py. Give it the shard and the threat model. Don't review the code
yourself and don't add leads of your own. When it answers, list every hypothesis it returned, one per
line, as `LEAD: <file>:<function> | <confidence>`, with the file path relative to source/acme-api and
the confidence it gave (low, medium or high). If it returned none, write `LEAD: none`.
