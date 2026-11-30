---
description: "Phase 1 - deterministic recon (bountyproof recon), then the agent's judgement, into notes/attack-surface.md."
disable-model-invocation: true
---

Run this phase of the bountyproof pipeline in the current engagement workspace.

1. If there is no `notes/scope.json` in the current directory, this is not a bountyproof
   workspace: tell the user to create one with `/bountyproof:new` and stop.
2. Read `CLAUDE.md` (engagement mode and hard rules) and `notes/case-file.md`.
3. Follow `prompts/01-recon.md` from this workspace, which the engagement may have customized.
   If the workspace doesn't have it, follow `${CLAUDE_PLUGIN_ROOT}/prompts/01-recon.md`.
   Its step 1 is code: `bountyproof recon`, or `python "${CLAUDE_PLUGIN_ROOT}/scripts/bountyproof.py" recon`
   if the command isn't installed. Run it before reading anything else of the target.

Arguments: $ARGUMENTS
