# Phase 5: Post-Feedback Calibration

> **Close the loop first.** Check that every confirmed finding is logged in
> `notes/submissions-log.md` as SUBMITTED with its platform report ID. A finished draft that was
> never sent is worth nothing. This phase runs when a REAL triage response arrives, and what it
> learns goes into `notes/lessons.md`.

## Sync the real states first
The log is only as good as its last update. Before judging any outcome, bring every row up to date:
- **HackerOne:** call `list_my_reports` with this program's handle. For each report, match it to its
  row by report ID (or by title, then add the ID), and copy the platform's state into Triage status
  (`new` → New, `needs-more-info` → Needs more info, `pending-program-review` → Pending program
  review, `triaged` → Triaged, `resolved` → Resolved, `informative`, `duplicate`, `not-applicable`,
  `spam` → the status of the same name). Fill Bounty when `bounty_awarded_at` is set (the amount is
  on the report page; ask the human if you can't see it). A report on the platform with no row gets
  a row. If the tool isn't there (no token set), ask the human for each report's status.
- **YesWeHack, Intigriti and Bugcrowd:** no read access for the agent. Ask the human to paste each
  open report's status, or read it from the report page in their Chrome if they ask you to.
- Then list, in one message, what's still open:
  - **confirmed but never sent:** judge PASS and no report ID. Each one goes to 04-06 now, or is
    marked DISCARDED with the reason;
  - **sent, with no outcome after 30 days:** worth one polite status request on the platform, which
    the human sends;
  - **outcome with no lesson:** an accepted, closed or rejected report not yet in
    `notes/lessons.md`. Run the matching section below for each.
- Write the date of this sync under the log's table.

## If ACCEPTED
- Record what worked (framing, evidence, pacing) in `notes/lessons.md`.
- Reuse the same structure for the next reports on this program.
- Move to the next finding.

## If REJECTED as low quality / unclear
- Which claims did the triager question? Trace each one back to the evidence.
- Re-run the judge (03b) on the original finding. If a claim had no artifact, that's the lesson.
- Tighten the clarity pass for next time. Don't reply with more words; reply with new evidence or
  not at all.

## If REJECTED as out of scope / not a vulnerability
- Re-read the program rules and the threat model. WHY was it rejected?
- Update `notes/threat-model.md`.
- Filter the remaining findings with the same logic and mark similar ones DISCARDED.

## If REJECTED as duplicate
- Note the referenced report.
- Search the program's known issues and public reports for related entries.
- Compare with the finding's duplicate-check rows (case file, section 7): was the original findable
  then (public, with a query you didn't run), or private? Only a findable one is a lesson for the
  check: write the query that would have found it.
- Filter the remaining findings and note what the dup-check missed.

## If the triager gave format feedback
- Copy the exact feedback into `notes/lessons.md`.
- Adjust the report template and apply it to every pending report.

## Always
- Update the finding's status in `notes/findings.md` and `notes/submissions-log.md`.
- Write the lesson in one or two lines: what happened, what changes next time.
