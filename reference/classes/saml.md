# SAML / SSO

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **SAML endpoints answer.** Paths such as `/saml/acs`, `/saml/consume`, `/sso/saml`,
  `/auth/saml/callback`, `/Shibboleth.sso/SAML2/POST`, `/adfs/ls/`, `/simplesaml/`, and logout
  routes like `/saml/slo`. Fields `SAMLResponse`, `SAMLRequest`, `RelayState`, `SigAlg` and
  `Signature` in a form body or a query string.
- **Metadata you can read.** `/saml/metadata`, `/Shibboleth.sso/Metadata`,
  `/FederationMetadata/2007-06/FederationMetadata.xml`. It gives the entity ID, the ACS URLs, the
  bindings, `WantAssertionsSigned` and the certificates. It is public by design: use it as a map,
  never as a finding.
- **Bring-your-own IdP.** An org settings page or an enterprise plan where a customer pastes IdP
  metadata, a certificate or an SSO URL. It is the safest test bed (you own the IdP and the org) and
  the place where tenant boundaries break.
- **Several ways into one account.** Password, social login and SAML on the same user record;
  just-in-time (JIT) provisioning; linking by email; IdP-initiated (unsolicited) logins next to
  SP-initiated ones.
- **Other consumers of the assertion.** Single logout, step-up or re-auth, a mobile or API bootstrap
  that swaps an assertion for a token, a SAML-to-OAuth bridge.
- **White-box smells (with reachability, not alone).** The signature checked on one node and the
  NameID read from another (`getElementsByTagName("Assertion")[0]`, an XPath `//Assertion` with no
  tie to the referenced ID); `wantAssertionsSigned` or `strict` set to false; the key taken from
  `KeyInfo` in the message instead of configuration; `Audience`, `Recipient`, `Destination`,
  `InResponseTo` or `NotOnOrAfter` never compared; DTDs enabled in the XML parser; the assertion's
  issuer not tied to the tenant whose ACS received it.

## Tests

**Setup.** Two accounts you own: A (attacker) and B (victim). Best case: an org of yours at the SP
wired to an IdP you run for the engagement, with B in a second org you also own or holding a
password login. Otherwise A and B are both users of an IdP the SP already trusts. Write a marker
(`bp-victim-<random>`) into B's profile so a session as B is unmistakable. Capture A's full login
in a proxy and keep the raw `SAMLResponse`. The POST binding carries it as plain base64 in a
URL-encoded form field; the Redirect binding (used mostly for requests) applies raw DEFLATE before
base64. Re-encode exactly the way it arrived. Every forged identity below is B's. Never put a real
user's or an admin's identifier in a NameID.

1. **Map the message.** Decode one response. Note what is signed (Response, Assertion, both), the
   reference URIs, issuer, audience, recipient, destination, `InResponseTo`, the validity window,
   any encryption, and the attributes that look like roles, groups or tenants.
2. **Positive and negative control.** Replay A's response unchanged inside its window: you land as
   A (if it fails, the replay check works; note it). Then change one character inside a signed
   value, such as a letter of A's NameID, without re-signing. A sound SP refuses it. If it is
   accepted, nothing checks the signature: repeat once with B's NameID and go to the proof.
3. **Strip.** Delete the whole `Signature` element from the Assertion, then from the Response, then
   both, with B's NameID in place.
4. **Wrap.** Leave the signed element byte-for-byte intact and add a second Assertion carrying B's
   NameID where the application might read first: before or after the signed one, inside
   `Extensions`, inside the signature's `Object`, or as the parent of the signed one. SAML Raider in
   Burp cycles the eight published variants. The verifier finds its element by ID; the application
   may pick one by position.
5. **Signature on the wrong level.** If only the Response is signed, slip an unsigned Assertion into
   it. If only the Assertion is signed, change what sits outside it (`Destination`, `InResponseTo`,
   the Response's `Issuer`).
6. **Key trust.** Sign with a key of your own and put your certificate in `KeyInfo`. Acceptance
   means the SP trusts whatever key the message brings.
7. **Split NameID.** Needs an IdP you don't control that lets you pick your identifier. Register an
   identity that begins with B's identifier and ends in a domain you own
   (`b@target.example.attacker.example`), then insert an empty XML comment right after B's part.
   Comments are outside the canonical form, so the signature still holds; code that reads just the
   text before the comment gets B.
8. **Audience and tenant.** Post an assertion your IdP issued for another SP or another org (both
   yours) to this ACS. On a multi-tenant SP, have the IdP of A's org assert B's email, then post it
   to A's org ACS and to B's. An IdP must not vouch for users outside the org that configured it.
9. **Replay and time.** Resubmit an assertion after logout, after `NotOnOrAfter`, and an
   IdP-initiated response whose `InResponseTo` names no request of yours.
10. **XML parsing.** Add a DOCTYPE with an external entity pointing at your own OOB host, never at a
    local file of value. A DNS or HTTP hit tied to the parser is enough.
11. **Other consumers.** Run test 2 and your closest variant against logout, re-auth and API
    bootstrap endpoints. Put a foreign host in `RelayState` and see where the browser ends.

## The check that separates a real bug from a 200 OK

An ACS often answers 302 to a dashboard whatever you post, and many libraries parse your forged
assertion and then quietly use the signed one. The finding is real only when all of these hold:

1. **The session is B's.** After the forged post, `/me`, the profile page or the session claims show
   B's marker. A dashboard as A means your extra assertion was ignored.
2. **The control was refused.** The one-character tamper of test 2 failed while your variant passed
   (a bypass of a verifier that runs), or the tamper itself passed (no verification at all). Write
   down which; without the control you can't say why it worked.
3. **Nobody vouched for B.** No IdP issued an assertion for B to you: B's identity reached the SP only
   through your edit, or through an IdP that has no authority over B's org. Your own IdP asserting
   users of your own org is the product working.
4. **The parser ran.** Many SPs validate the XML structure first and fail there with a 400 (a
   bad timestamp, a missing attribute, elements out of order), so the signature code never sees it.
   Fix the structure; only a well-formed variant that is refused counts as rejected.

Then stop. One login as B is the proof. Log out, delete any account that JIT provisioning created,
and remove the test IdP configuration when the engagement ends.

## What triagers reject

- **"Accepted", but you are still A.** The SP verified and read the original assertion.
- **Edits to attributes that grant nothing:** display name, locale, avatar. Show a change of NameID,
  role, group or tenant.
- **Your IdP asserting your own org's users.** That is what the customer configured.
- **Metadata, certificates and entity IDs** found in public files.
- **Replay of your own assertion** with no way to obtain anyone else's, or a long window on its own.
- **A DOCTYPE accepted with nothing resolved.**
- **Extension or scanner output** with no session evidence.
- **Forged identities of real users,** an admin's email "to show impact". It breaks the rules and
  sinks the report.

## Chains that make it pay

- **Wrapping or stripping → any user's session** (see `ato.md`).
- **Tenant IdP trusted for any email → login into other organisations,** cross-tenant at scale (see
  `auth-bypass.md`).
- **SAML in front of an OAuth or OIDC issuer → tokens for the forged identity** on every API behind
  it (see `oauth.md`).
- **`RelayState` or ACS URL loosely checked → session or assertion delivered off-site** (see
  `open-redirect.md`).
- **Role or group attribute trusted on JIT provisioning → admin of the org.**
- **DTD processing → OOB fetch from the SP,** then internal reach (see `ssrf.md`).
- **NameID rendered unencoded in an admin console → stored XSS** (see `xss.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Replay inside the window, long validity, `RelayState` redirect carrying nothing | Low or informative |
| Audience or recipient unchecked, needing an assertion issued for another SP | Medium to High (attack complexity high) |
| DTD processing with an OOB hit from the SP | Medium; High with a file read |
| Unsigned, stripped or wrapped assertion accepted for another identity | Critical |
| One tenant's IdP accepted for another tenant's users | Critical |

The rating follows whose identity you can assume and what the attacker needs first: an account at a
trusted IdP, an org of their own, or nothing. Say which in the report.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/136169 (an SSO plugin whose check could be bypassed to log in to the
  site it fronted, $10,000)
- https://hackerone.com/reports/223014 (signature validation bypassed, a forged identity accepted)
- https://hackerone.com/reports/2579939 (same shape: a forged NameID got through a broken signature
  check)
- https://hackerone.com/reports/1923672 (weak URL validation in the SSO flow let an access token
  leak, $2,450)
- https://hackerone.com/reports/2101076 (`RelayState` or return URL validation that sent the signed-in
  flow to an outside endpoint)

More in the same class:
https://hackerone.com/reports/171398.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-saml.md` and `skills/hunt-saml/SKILL.md`, with glosses from
`docs/disclosed-reports/hunt-auth-bypass.md` and `docs/disclosed-reports/hunt-csrf.md`. Rewritten in
our own words, cut to what the discoverer and the validator need, and reorganised around
bountyproof's two accounts, negative control first and stop at the primitive. Two claims in the
source are corrected here: the Redirect binding uses raw DEFLATE (not gzip) and the POST binding
none, and the NameID comment trick needs no re-signing, because comments are excluded from the
signed canonical form. The report URLs are theirs, unchanged. See `docs/credits.md`.
