# gRPC

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Transport markers.** `content-type: application/grpc` (or `+proto`, `+json`), `grpc-status`
  and `grpc-message` trailers, `te: trailers`, HTTP/2 only (ALPN `h2`), and paths shaped like
  `/<package>.<Service>/<Method>`.
- **Ports.** `50051`, `50052`, `9090`, `6565`, `8080`, `8443` and `443`; cleartext HTTP/2 (`h2c`)
  on ports that look internal.
- **Translators facing the browser.** gRPC-Web (`application/grpc-web`,
  `application/grpc-web-text`, `x-grpc-web: 1`), Connect (`connect-protocol-version: 1`, a JSON
  POST to `/<package>.<Service>/<Method>`), grpc-gateway or Envoy JSON transcoding (REST paths
  such as `/v1/users/{id}`, `:list` or `:batchGet` suffixes, `google.api.http` annotations), and
  Envoy in the `server` header. These are usually the part an outside attacker can reach.
- **Schemas lying around.** The reflection services `grpc.reflection.v1.ServerReflection` and
  `grpc.reflection.v1alpha.ServerReflection`, `grpc.health.v1.Health`; `.proto` files in repos,
  mobile apps or bundles; generated clients (`*_pb.js`, `*_grpc_web_pb.js`); the OpenAPI file
  grpc-gateway can emit (`*.swagger.json`).
- **Service names that say "internal".** `admin.`, `internal.`, `ops.`, `debug.`, and methods like
  `Impersonate`, `SetRole`, `Migrate`, `GetConfig`, `Exec`.
- **White-box smells (with reachability, not alone).** Authentication done in the edge proxy and
  absent from the server's interceptors; interceptors that take identity from metadata the proxy
  is supposed to set (`x-user-id`, `x-tenant-id`, `x-forwarded-*`); a per-method allow-list that
  new methods were never added to; internal services registered on the same server as public ones;
  RPCs that accept a URL.

## Tests

**Setup.** Two accounts you own, A (attacker) and B (victim), and their tokens in the metadata
format the client uses (`authorization: Bearer …`). A unique marker (`bp-victim-<random>`) in a
private field of B's data. The service catalog, from reflection, a leaked `.proto` or the
generated client, read offline. Confirm the host and port are in scope; a port you could only reach
through SSRF is a different finding with its own rules (see `ssrf.md`).

1. **Fingerprint.** One POST to a method that cannot exist. `grpc-status: 12` (`UNIMPLEMENTED`)
   confirms gRPC and gives you the "does not exist" baseline.
2. **Catalog.** If reflection answers, list the services and describe their methods. If it does not,
   rebuild the descriptors from protos or the generated client. Mark the methods A's role should
   not reach.
3. **Baselines in status codes.** A method that needs authentication: with A's token (`0`, OK),
   with no metadata (`16`, UNAUTHENTICATED), and A's token on an admin method (`7`,
   PERMISSION_DENIED). Read the trailers, not only the body.
4. **No credentials** on each sensitive method, with the smallest valid message. A `3`
   (INVALID_ARGUMENT) means the server parsed your input; fix the message before you conclude
   anything about authentication.
5. **A on B's objects,** for methods that take an ID. Use B's ID only and continue with `idor.md`.
6. **Identity metadata.** As A, add `x-user-id`, `x-tenant-id`, `x-authenticated-user` or
   `x-forwarded-for` carrying B's values. Send it through the public proxy first, then, only if the
   backend port is in scope, straight to the backend. A header that changes whose data comes back is
   the bug.
7. **Every path to the same method.** Native gRPC, gRPC-Web, Connect JSON and grpc-gateway REST
   often end at one backend. A translator may publish methods the native path hides, or skip the
   credential check the native client goes through.
8. **Tokens.** Unsigned or re-signed JWTs in the `authorization` metadata, following
   `jwt-crypto.md`.
9. **URL arguments.** RPCs that take a URL or a host (webhook, import, render): point them at your
   collector with a unique path and follow `ssrf.md`.
10. **What you never send.** No HTTP/2 Rapid Reset, no stream floods, no load tests. That family is a
   denial of service and stays out; an unpatched version string is informative at most.

## The check that separates a real bug from a 200 OK

gRPC fails in ways that look like success. A body can arrive with an error trailer after it, a
transport answer only means the port speaks HTTP/2, and some methods are anonymous on purpose. The
finding is real only when all of these hold:

1. **`grpc-status: 0` with content.** Status OK plus B's marker, a record that is not public, or a
   privileged result. A non-empty body on its own counts for nothing; read the trailers.
2. **One method, two answers.** The same call with and without credentials, as A and as B's spoofed
   identity, or through the native path and a translator, shown side by side. The failing baseline
   proves the method was meant to be protected.
3. **The effect is real** for mutating methods: read the state again as B through the normal path.
4. **Reachable from outside.** Say how an external attacker gets there: a public port, a public
   translator, or the public proxy passing the spoofed metadata along. A result on a backend port
   alone stays a candidate until that path is shown.

Then stop. One record or one action on B's test object is the proof. Never loop over IDs and never
call destructive admin methods to show reach; a read-only admin call, or the method's description,
is enough to explain the impact.

## What triagers reject

- **Reflection or health service enabled,** on its own. Many teams leave both on by design.
- **`.proto` or descriptor leaks** with nothing callable behind them.
- **`UNIMPLEMENTED`, `UNAUTHENTICATED` or `PERMISSION_DENIED`** read as "the server answered me".
- **Methods anonymous by design,** such as health checks or a public catalogue.
- **Plaintext `h2c`** with no realistic position on the network to read it.
- **Rapid Reset or slowness claims,** and version banners without a safe proof.
- **Internal ports reached through another bug** without saying so; that is a chain, and the first
  link has to be proven and reported.

## Chains that make it pay

- **Reflection → an admin method that needs no credentials** (see `auth-bypass.md`).
- **Proxy forwards identity metadata → act as any tenant** (see `auth-bypass.md` and `idor.md`).
- **A translator re-exposes an internal service → externally reachable missing authorization**
  (see `api-misconfig.md`).
- **RPC with a URL argument → SSRF → cloud metadata** (see `ssrf.md` and `cloud-misconfig.md`).
- **Proto shipped in a mobile app → methods to call on a reflection-off server** (see `apk.md`
  and `source-leak.md`).
- **Forged JWT in metadata → another identity** (see `jwt-crypto.md`).
- **gRPC services inside a cluster reached from a pod or an exposed node port** (see `k8s.md`).
- **Browser client on top → hidden methods listed in the bundle** (see `spa-api.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Reflection or health exposed, proto leak, version banner | Informative to Low |
| Reflection listing internal services that are not public, nothing callable | Low to Medium |
| Plaintext `h2c` carrying credentials, with a network position stated | Low to Medium |
| Unauthenticated or low-privilege read of other users' data | High |
| Admin method with an effect and no credentials, or spoofed metadata crossing tenants | Critical |

Rate the method, not the protocol: what the call reads or changes, for how many accounts, and how
an outside attacker reaches it.

## Public reports

None in the reference library's verified set for this class. The patterns come from its
methodology notes, not from cited disclosures.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`skills/hunt-grpc/SKILL.md` and `skills/triage-validation/SKILL.md`. Rewritten in our own words,
cut to what the discoverer and the validator need, and reorganised around bountyproof's two
accounts, negative control first and stop at the primitive. One claim in the source (that plaintext
`h2c` is a High on its own) is corrected here: reading it needs a position on the network path, and
the rating follows that. The library has no disclosed-reports file for this class, so no report
URLs are cited. See `docs/credits.md`.
