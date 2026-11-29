# Kubernetes and containers

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Control-plane and node ports on an in-scope host.** The API server on 6443, 443 or 8443
  answering `/version` with a JSON body that carries `gitVersion`; the kubelet on 10250 (HTTPS)
  and its read-only twin on 10255 (plain HTTP); etcd's client port 2379 (2380 is the peer port);
  the Docker Engine API on 2375 or 2376; Helm 2's Tiller on 44134; a Kubernetes Dashboard page.
- **Response markers.** A body with `"kind":"Status"` and `"reason":"Forbidden"` that names
  `system:anonymous`; the headers `Audit-Id`, `X-Kubernetes-Pf-Flowschema-Uid` and
  `X-Kubernetes-Pf-Prioritylevel-Uid`, which only an API server sends.
- **Another bug that lands inside a cluster.** An SSRF that can reach `kubernetes.default.svc`,
  the node address on 10250 or the metadata service; a file read that returns
  `/var/run/secrets/kubernetes.io/serviceaccount/token` or an environment with
  `KUBERNETES_SERVICE_HOST`; a command execution whose `hostname` looks like a pod name.
- **Credentials in the wild.** A kubeconfig (`clusters:`, `client-certificate-data`, `token:`) in a
  repo, a CI log, an artifact or a bucket; a service account token (a JWT whose issuer or `sub`
  says `system:serviceaccount:<ns>:<name>`) in a response or a crash dump.
- **Platforms that run your code.** Hosted builds, notebooks, functions, preview environments,
  sandboxes. Your job runs in a pod next to other customers' pods, and the isolation between them
  is the thing under test.
- **White-box smells (with reachability, not alone).** Manifests or Helm charts with
  `privileged: true`, `hostPath` on `/`, `hostPID`, `hostNetwork`, a mount of
  `/var/run/docker.sock`, a default service account token mounted into an internet-facing pod, a
  `ClusterRoleBinding` whose subject is `system:anonymous` or `system:unauthenticated`, roles with
  `*`, `secrets`, `pods/exec` or `nodes/proxy`, and a kubelet config with anonymous auth on and
  `AlwaysAllow` authorization.

## Tests

**Setup.** Cluster findings sit right next to production workloads and live credentials, so most of
the setup is restraint. Check that the host and port are in `notes/scope.json` and that the
program's rules don't exclude infrastructure. There are usually no cluster accounts of your own:
the baseline is what an anonymous caller is meant to get. On a platform that runs customer code,
A and B are two tenants you own, and B runs a small listener that answers with a marker
(`bp-victim-<random>`). Keep an OOB collector ready for blind hops.

1. **Fingerprint, read-only.** `GET /version` and `/healthz`. Both are public by design. Note
   `gitVersion`; it gates every version-specific lead later.
2. **Negative control.** Anonymously request something that must be denied, for example the secrets
   of `kube-system`. Record the 403 `Status` body. A 401 instead means anonymous auth is off and
   the API needs a credential before anything else matters.
3. **Ask the authorizer.** POST a `SelfSubjectReview` (who am I), a `SelfSubjectRulesReview` for one
   namespace, and a `SelfSubjectAccessReview` for each verb that matters: `get`/`list` on
   `secrets`, `create` on `pods`, `pods/exec` and `pods/ephemeralcontainers`, `get` and `create` on
   `nodes/proxy`. These are questions, not actions; they change nothing in the cluster.
4. **One read that proves the answer.** Kubernetes does not filter a list by permission: the
   request either fails with 403 or returns every object the verb covers. So never list secrets
   in full. Ask for metadata only (`Accept:
   application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io`) and you get names without
   `data`. That is enough.
5. **Kubelet.** `GET /pods` on the node's 10250, anonymously. A 401 or 403 is the expected answer. A
   pod list means the kubelet trusts anyone, and `POST /run/<ns>/<pod>/<container>` with
   `cmd=id` returns the output in the response. Run that once, in one container, and nothing else.
   `/exec` and `/attach` need a SPDY or WebSocket upgrade; a plain POST getting no output proves
   nothing either way. Port 10255 has no exec at all, but its `/pods` shows full pod specs, and
   literal `env` values in them are sometimes live passwords.
6. **etcd.** `GET /version` on 2379, then one range on the v3 JSON gateway with `keys_only` set
   and a small `limit`, under a harmless prefix such as `/registry/namespaces/`. Keys, not values.
   Never write: one bad key can break the whole cluster.
7. **Docker API and Tiller.** `GET /version` and `/containers/json` on the Docker port show it
   answers without auth; for Tiller, a version query is enough. Do not create a container or
   install a release; the impact is obvious from the open API.
8. **Dashboard.** The HTML shell loads for everyone. Request one of its JSON list views for
   namespaces or pods: real items with no token is the finding.
9. **From your own workload.** As tenant A, inside a job you started: is a token mounted? Decode it
   and read `aud` and `exp`, then run step 3 with it against `kubernetes.default.svc`. Try the
   node's kubelet, the cloud metadata address (see `cloud-misconfig.md`) and B's listener. Each one
   that answers is a boundary to write down.
10. **Version-gated CVEs.** API server proxy upgrade (CVE-2018-1002105, fixed in 1.10.11, 1.11.5 and
    1.12.3), the ingress-nginx admission controller (CVE-2025-1974, fixed in 1.11.5 and 1.12.1),
    runc's leaked descriptor (CVE-2024-21626, fixed in 1.1.12). The version number only tells you
    where to look. Report the version and the exposed component; don't fire an escape or a proxy
    upgrade on shared infrastructure. Ask the program first if they want it shown.

## The check that separates a real bug from a 200 OK

A 200 from a cluster proves that one request was allowed, and some requests are allowed for
everyone on purpose. The finding is real when these hold:

1. **The authorizer said yes to a verb that matters.** The access review returns `allowed: true`
   for secrets, exec, pod creation or `nodes/proxy`, and one metadata-only read agrees with it. A
   rules review marked `incomplete: true` is a hint, not an answer; ask the specific access review.
2. **The right port and the right primitive.** Exec claims rest on output from `/run` on 10250, or
   from a completed stream. Nothing from 10255 is exec. An etcd claim rests on a range answer with
   keys in it, not on a TLS error from 2380.
3. **The token works where you say it does.** Its `aud` includes the API server, `exp` is in the
   future, and the access review made with it returns the verbs in your report. The API server
   rejects tokens whose audience is some other service.
4. **Across tenants, B's marker.** Your job as A reached B's listener, B's pod, or a node shared
   with B, and the response holds B's marker.

Then stop. The access review plus one metadata read, or one `id` from `/run`, is the proof. Don't
read secret values, don't create pods or containers, don't exec into a second workload, don't
write anywhere. If you obtained a token, stop using it once the review is captured, and say where
it came from so the program can rotate it.

## What triagers reject

- **Public by design:** `/version`, `/healthz`, an API endpoint reachable from the internet that
  answers 401 or 403, managed-cluster hostnames.
- **"Anonymous access" with nothing behind it.** Only 403s, or a 200 on a resource of no value.
- **Read-only kubelet metrics** with no secret in the pod specs, and any "RCE" claimed from 10255.
- **Version banners alone.** A CVE claimed from `gitVersion` with no working, harmless check.
- **Your own sandbox.** Root inside your own container, your own token, your own namespace on a
  platform that hands every customer one. Only the node, other tenants, cluster-wide rights or
  cloud credentials count as a boundary.
- **Over-read reviews.** An `incomplete` rules review taken as a grant list.
- **Dumps and production exec.** Listing every secret, reading values, or running commands in
  several real workloads breaks program rules and buries a good report.

## Chains that make it pay

- **SSRF → kubelet or API server from inside → pod list or exec** (see `ssrf.md`).
- **File read → service account token → review shows `secrets` or `pods/exec`** (see `lfi.md`).
- **Command execution in a pod → token with `nodes/proxy` → exec in every pod on that node through
  the API server,** even with 10250 firewalled (see `rce.md`).
- **`create pods` or ephemeral containers → privileged pod with host mounts → the node.** Report the
  grant; do not build the pod.
- **Pod → cloud metadata → the node's cloud role** (see `cloud-misconfig.md`).
- **Kubeconfig or token in a repo, a log or an artifact → cluster credentials** (see `cicd.md` and
  `source-leak.md`).
- **CI runner inside the cluster → the job's service account → cluster rights** (see `cicd.md`).
- **Open Docker API → privileged container → host root.** Describe it; the open API is the proof.

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Version, health, discovery, a public API endpoint that requires auth | Informative |
| Read-only kubelet pod list with nothing secret in it | Low to Medium |
| Pod specs, logs or etcd keys that expose live credentials | High |
| Dashboard data with no token, exposed Tiller | High |
| Anonymous or tenant access to secrets, pod exec, `nodes/proxy`, etcd values or the Docker API | Critical |
| Escape from your own tenant workload to the node or to another tenant | High to Critical (often `S:C`) |

Say which boundary was crossed: anonymous to cluster, pod to node, or tenant to tenant. The rating
follows that boundary and the verbs actually granted, not the port number.

## Public reports

None in the reference library's verified set for this class. The patterns come from its
methodology notes, not from cited disclosures.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Source:
`skills/hunt-k8s/SKILL.md`. Rewritten in our own words, cut to what the discoverer and the
validator need, and reorganised around bountyproof's two tenants, negative control first and stop
at the primitive. Two claims in the source are corrected here: Kubernetes never filters a list by
permission (it answers 403 or everything), and a plain POST to the kubelet's `/exec` returns a 302
only on old kubelets that redirected streams, while current ones refuse it as not upgraded. See
`docs/credits.md`.
