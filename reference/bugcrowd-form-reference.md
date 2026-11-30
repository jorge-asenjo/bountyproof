# Bugcrowd Form Reference

Not captured from a live form yet: written from Claude-BugHunter's Bugcrowd notes and Bugcrowd's
public docs. On the first real report, compare it with the form and fix what differs.

## Section 1: TARGET & TYPE
| Field | Type | Notes |
|-------|------|-------|
| Target* | Dropdown | The program's targets. Pick the asset where the bug lives. QA and production can be separate targets: pick the one you tested |
| Vulnerability type* | Searchable VRT tree | Bugcrowd's Vulnerability Rating Taxonomy. The node you pick suggests a priority (P1 highest to P5) |
| Technical severity | Priority | Starts at the VRT node's suggestion. Change it only with a severity request (Section 4) |

### Choosing the VRT node
Search the tree in this order and take the **most specific node that describes the bug
accurately**. Never a node that fits worse because it suggests a higher priority: the triager
moves it and trusts the rest of the report less.
1. The class: `IDOR`, `XSS`, `SSRF`, `race`, `2FA`, `CSRF`.
2. What leaks or breaks: `PII`, `disclosure of secrets`, `account takeover`.
3. The control bypassed: `access control`, `authentication bypass`.
4. The endpoint type: `rate limiting` > `login`, `change password`, `SMS-triggering`.
5. The parent's `Other` node (`Broken Access Control > Other`, `Server Security Misconfiguration >
   Other`). Then the description starts with one sentence saying why no closer node exists.

| Our class | Look first under | Then |
|---|---|---|
| IDOR / BOLA | Broken Access Control > IDOR | Broken Access Control > Other |
| Privilege escalation, missing function-level checks | Broken Access Control | Broken Authentication and Session Management |
| Auth or 2FA bypass, OTP or reset-token brute force | Broken Authentication and Session Management | Server Security Misconfiguration > No Rate Limiting on Form |
| Stored / reflected / DOM XSS | Cross-Site Scripting (XSS) > the variant and who it reaches | |
| SSRF | Server-Side Request Forgery: internal reach vs external only | |
| Race condition, business logic | Broken Access Control or Application-Level DoS, by the impact shown | the parent's Other |
| Exposed secrets or personal data | Sensitive Data Exposure | |

The tree and its default priorities change between VRT versions, and programs can remap them.
Read the priority the form suggests for this program; the table only says where to start looking.

## Section 2: TITLE
| Field | Type | Notes |
|-------|------|-------|
| Summary title* | Text input | `[Class] in [exact endpoint or feature] lets [attacker role] [impact shown] [whose data]` |

## Section 3: LOCATION
| Field | Type | Notes |
|-------|------|-------|
| URL / location | Text input | The exact URL or endpoint, e.g. `https://app.target.example/api/v2/orders/{id}` |

## Section 4: DESCRIPTION
| Field | Type | Notes |
|-------|------|-------|
| Description* | Markdown editor | Everything else: severity request (only if needed), description, steps, PoC, expected vs actual, remediation |

Order of the body:
1. **Severity request**, only when the VRT's suggested priority is lower than what the PoC shows.
   First section, short: the node you chose and its suggested priority, the priority you ask for,
   and two or three reasons, each pointing to an artifact (a response, a screenshot) or to the
   program's own focus areas by name. Ask for what the evidence shows, never for a chain you didn't
   run.
2. **Description:** what the bug is, where, what you showed. Two or three sentences.
3. **Steps to reproduce:** setup (accounts A and B, roles), then numbered steps with the exact
   requests.
4. **Proof of concept:** the request and response that show it, redacted.
5. **Expected vs actual.**
6. **Remediation:** one or two sentences.

Chains: one report per independent fix. If a chain needs two of your reports, send the links
first, then the report that shows the chained impact and cites the others by their submission ID.

## Section 5: ATTACHMENTS
| Field | Type | Notes |
|-------|------|-------|
| Attachments | File upload | Screenshots, short videos, a redacted HAR |

## Key differences from the other platforms
- **VRT instead of CWE or CVSS**: the node decides the suggested priority. CVSS isn't a form field;
  quote the vector in the body only if the program asks for it.
- **Severity is argued in the body**, in a severity request, not in a separate field.
- **Test accounts**: most programs ask you to register on the target with your
  `@bugcrowdninja.com` alias. Check `notes/program-rules.md` and say which accounts you used.
- **Confidentiality**: nothing about the report goes public until the program allows it.
- **Program URL**: `https://bugcrowd.com/engagements/{handle}` (older programs: `https://bugcrowd.com/{handle}`)
