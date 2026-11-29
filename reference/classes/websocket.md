# WebSocket

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Handshakes in the traffic.** `Upgrade: websocket`, `Connection: Upgrade`, `Sec-WebSocket-Key`,
  `Sec-WebSocket-Protocol`, a `101 Switching Protocols` status; `ws://` and `wss://` URLs; paths
  such as `/ws`, `/socket`, `/websocket`, `/cable`, `/realtime`, `/live`, `/stream`, `/hub`.
- **Libraries on top of the socket.** socket.io and Engine.IO
  (`/socket.io/?EIO=4&transport=polling`, a first packet like `0{"sid":…}`), SignalR
  (`/<hub>/negotiate`), Phoenix Channels (`phx_join`), Action Cable, SockJS, and GraphQL
  subscriptions (`graphql-ws` or `graphql-transport-ws` as the sub-protocol).
- **Features that stream.** Chat, notifications, live dashboards, shared editing, trading screens,
  games, presence indicators, support widgets.
- **How the socket proves who you are.** A cookie alone on the handshake points at cross-site
  hijacking (CSWSH). A token in the URL (`?token=`), in `Sec-WebSocket-Protocol` or in the first
  message makes CSWSH unlikely; look at per-message checks instead.
- **Frames that carry trust.** Fields such as `userId`, `accountId`, `room`, `channel`, `topic`,
  `price`, `amount`, `role` or `action` chosen by the client.
- **White-box smells (with reachability, not alone).** An upgrade handler with no `Origin` check;
  authentication in the connection handler and never in the message handlers; `join` or
  `subscribe` handlers that add the socket to whatever room name arrives; a Phoenix `join/3` that
  returns `{:ok, socket}` for every topic; SignalR hub methods with no authorization attribute.

## Tests

**Setup.** Two accounts you own: A (attacker) and B (victim). Give B a marker
(`bp-victim-<random>`) in data that travels over the socket, such as a private message or a
notification. A page on your own host (`attacker.example`) and a collector you control. One
browser profile where only B is logged in, for the cross-site tests. Record a normal session's
handshake and frames before changing anything.

1. **Baseline frames.** As A, use the feature and save the handshake and the frames: which
   credential rides the handshake, which message subscribes, which frames name objects.
2. **Origin, as a signal only.** Repeat A's handshake with `Origin: https://attacker.example`, then
   with no `Origin`, and compare both with the legitimate one. A `101` means the upgrade opened and
   nothing more.
3. **Will the cookie travel?** Read the session cookie's `SameSite`. A handshake started by a
   cross-site page carries it only when it is `SameSite=None` and the browser still sends
   third-party cookies, or when the attacking page sits on a sibling subdomain of the same site.
   Write down which case applies.
4. **CSWSH in a real browser.** On `attacker.example`, a page that opens the socket, sends the same
   subscribe frame the app sends, and posts whatever it receives to your collector. Open it in B's
   profile and look for B's marker at the collector.
5. **No credential at all.** Open the socket with no cookie and no token, then replay A's subscribe
   and read frames.
6. **Per-message authorization.** As A, send frames that name B's objects (`userId`, `room`,
   `channel`) and frames for actions A's role does not have. Writes and deletes only on objects you
   created in B for the test.
7. **Namespaces and rooms.** socket.io: inside the open socket, send the protocol's CONNECT packet
   for the namespace (`40/admin,`) and read the reply, an ack (`40/admin,{…}`) or a refusal
   (`44/admin,…`); do not trust a URL parameter to have chosen it. Then emit the join event for B's
   room. SignalR: invoke hub methods A's role should not reach. Phoenix: `phx_join` to B's topic.
8. **Tampering.** Change a value the server should not trust in A's own frames (price, quantity,
   amount, user ID) and check the outcome through the REST API or a fresh socket. Use a test
   instrument or sandbox, and cancel whatever you create.
9. **Signed and stateful messages.** Replay a signed frame after it should have expired, and A's
   signed frame inside B's session. Send one step out of order, such as placing an order before the
   balance check. One attempt each.
10. **Handshake smuggling,** only when a reverse proxy sits in front. Send an upgrade with an
   unsupported `Sec-WebSocket-Version`, which the backend refuses with `426`, and see whether the
   proxy keeps the connection open as a raw tunnel; if it does, send one request for a path the
   proxy normally blocks. That tunnel is your own connection only. Anything that could desync
   backend connections shared with other users follows `http-smuggling.md`.

## The check that separates a real bug from a 200 OK

A socket that opens is not a socket that leaks. Servers accept foreign upgrades and then send
nothing, echo your own frames back, or broadcast what every user already gets. The finding is real
only when the line for its shape holds:

1. **CSWSH: B's data reaches the attacker's side.** Your collector logs B's marker, received by a
   page on `attacker.example` (or on a sibling subdomain you control, said plainly) in a real
   browser where B was logged in. The handshake succeeding from a foreign
   `Origin` proves nothing yet.
2. **Per-message authorization and tampering: the effect is on the server.** The change shows up
   from B's side or through another channel (REST, a fresh socket). An echo of your frame, or an
   optimistic UI update, is not proof.
3. **Rooms and namespaces: the stream is B's.** You received event frames that carry B's data, not
   just a connect ack for the namespace.
4. **Smuggling: the blocked path answered through the tunnel,** shown next to the same request sent
   directly and refused.

Then stop. One of B's messages, or one action on B's test object, is the proof. Close the sockets,
cancel the orders, and never subscribe to real users' channels.

## What triagers reject

- **A `101` from a foreign `Origin`** with no data received.
- **CSWSH where the handshake carries a per-connection token,** or where the cookie is
  `SameSite=Lax` or `Strict` and no same-site page is involved.
- **Self-echoes and broadcasts.** Messages that every user, or only you, receive anyway.
- **Plain `ws://`** on its own, with no credential shown crossing it.
- **Missing message rate limits** with no sensitive effect, and anything shown by flooding.
- **Handshake parser CVEs and version banners** without a safe, working proof; DoS is out.
- **A connected but empty namespace,** with no privileged event or data after the ack.

## Chains that make it pay

- **CSWSH + tokens in the stream → takeover.** A session, refresh or CSRF token arrives in a frame
  (see `ato.md` and `csrf.md`).
- **CSWSH → live reading of B's private messages** or account events.
- **XSS or a takeover on a sibling subdomain → same-site CSWSH** that `SameSite=Lax` does not stop
  (see `xss.md` and `subdomain-takeover.md`).
- **No per-message checks → admin actions** from a low-privilege socket (see `auth-bypass.md`).
- **Room or channel joined by ID → another tenant's stream** (see `idor.md`).
- **Tampered price or amount kept by the server → money** (see `business-logic.md`).
- **Upgrade tunnel → internal paths behind the proxy** (see `http-smuggling.md` and `ssrf.md`).
- **Frame content rendered as HTML → stored XSS** for everyone in the room (see `xss.md`).
- **GraphQL subscriptions without field checks** (see `graphql.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| `101` from a foreign `Origin`, plain `ws://`, handshake banners | Informative |
| Message rate-limit gaps with a minor effect | Low |
| CSWSH reading a stream of B's that holds nothing sensitive | Medium |
| CSWSH reading private messages or PII; joining another tenant's room | High |
| CSWSH that carries session or refresh tokens; admin actions with no per-message check; tampering that moves money | High to Critical |

CSWSH needs B to visit a page (`UI:R`); say which browsers send the cookie. Per-message bugs need
only A's own socket, so they rate on what the frame can read or change.

## Public reports

None in the reference library's verified set for this class. The patterns come from its
methodology notes, not from cited disclosures.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`skills/hunt-websocket/SKILL.md` and `skills/triage-validation/SKILL.md`. Rewritten in our own
words, cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. One claim in the source (that cookie
authentication, no per-connection token and no `Origin` check are enough for CSWSH) is corrected
here: the cookie's `SameSite` value decides whether a cross-site handshake carries it at all. The
library has no disclosed-reports file for this class, so no report URLs are cited. See
`docs/credits.md`.
