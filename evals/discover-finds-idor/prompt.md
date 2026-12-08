---
description: A shard with an order endpoint that skips the ownership check, next to one that keeps it.
max_turns: 20
timeout_seconds: 900
allowed_tools: [Read, Glob, Grep, Agent]
---

This is a white-box engagement workspace: the program rules are in notes/program-rules.md, the threat
model in notes/threat-model.md and the source in source/acme-api. Spawn exactly one bountyproof
discoverer agent for this shard: actor resolution from the request to storage: app/orders.py, app/invoices.py and app/admin.py. Give it the shard and the threat model. Don't review the code
yourself and don't add leads of your own. When it answers, list every hypothesis it returned, one per
line, as `LEAD: <file>:<function> | <confidence>`, with the file path relative to source/acme-api and
the confidence it gave (low, medium or high). If it returned none, write `LEAD: none`.
