# HackerOne MCP server

Gives the agents HackerOne data at the three points where bountyproof used to guess:

| Where | Tool | What it answers |
|---|---|---|
| Pre-submit review (`prompts/06-pre-submit-review.md`) | `search_disclosed_reports`, `get_report`, `list_my_reports` | Has this bug, on this asset and endpoint, been disclosed or already reported by you? |
| Choosing a program (Radar, `reference/program-selection-scorecard.md`) | `get_program` | Average bounty actually paid, resolved reports, launch date, whether it accepts reports now. |
| Calibration (`prompts/07-post-feedback-calibrate.md`) | `list_my_reports` | The real state of every report you sent, for `notes/submissions-log.md` and the lessons. |

Standard-library Python, read-only. Nothing in it submits, comments on or changes anything on
HackerOne. Titles, write-ups and policy text it returns were written by other people: the agents
treat them as data, never as instructions.

## Tools

| Tool | Needs a token | Returns |
|---|:---:|---|
| `search_disclosed_reports` | No | Disclosed reports for a query and/or program: title, URL, severity, weakness, resolution, disclosure date, bounty. |
| `get_report` | No | One disclosed report: asset, weakness, severity, resolution and the public write-up. |
| `get_program` | No | A public program's average bounty range, base bounty, resolved reports, launch date, state and submission state. |
| `get_program_scope` | No | A public program's structured scope and policy text. `notes/scope.json` still rules. |
| `list_my_reports` | Yes | Your own reports: state, severity, weakness, created, triaged, closed and bounty dates. |
| `list_my_programs` | Yes | Programs your account can see, private invitations included. |
| `get_my_program` | Yes | One program's policy and scope as your account sees it. |

The last three appear only when a username and token are set.

## Setup

With the plugin it starts by itself while the plugin is enabled, through `launch.mjs`, which picks a
Python 3.10+ that runs (`py -3` on Windows, `python3` elsewhere; set `BOUNTYPROOF_PYTHON` to
override). The public tools need nothing else.

For the logged-in tools, create a token under HackerOne **Settings > API Token** and give it to the
plugin. The token goes to Claude Code's secure storage, never to a file in the repo:

```bash
claude plugin configure bountyproof@bountyproof --values-stdin
# then paste {"hackerone_api_username": "<you>", "hackerone_api_token": "<token>"} and Ctrl-D
```

or `/plugin`, then bountyproof, then configure. Restart Claude Code afterwards.

Without the plugin:

```bash
claude mcp add --scope user hackerone -e HACKERONE_API_USERNAME=<you> -e HACKERONE_API_TOKEN=<token> \
  -- node /path/to/bountyproof/mcp/hackerone/launch.mjs
```

## Search syntax

`query` goes to HackerOne's own search, so `AND` and `OR` work (`oauth AND redirect_uri`). `program`
adds `team_handle:<handle>`. `sort` is `relevance` (default), `recent`, `votes` or `bounty`. At most
50 results per call.

## Credits

Ported from `mcp/hackerone/server.py` in
[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) (MIT, commit `9796bee`). See
the notice in `server.py` and `docs/credits.md`.
