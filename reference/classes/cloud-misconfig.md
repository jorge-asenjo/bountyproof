# Cloud misconfiguration

> Class card for the `discoverer` and the `validator`. Load it only when a lead belongs to this
> class (see `_index.md`). The judge's minimum proof stays in `../vuln-class-gotchas.md`; this card
> is how you get there without fooling yourself.

## When to suspect

- **Object storage behind the target.** Hostnames such as `<bucket>.s3.amazonaws.com`,
  `s3.<region>.amazonaws.com/<bucket>`, `storage.googleapis.com/<bucket>` and
  `<account>.blob.core.windows.net`, in page source, app bundles, CSP headers or CNAME records.
  Response markers: XML with `ListBucketResult`, `AccessDenied`, `NoSuchKey` or `NoSuchBucket`;
  headers `x-amz-request-id`, `x-amz-bucket-region`, `x-goog-generation`, `x-ms-request-id`.
- **Backend-as-a-service config in the client.** `*.firebaseio.com`, `*.firebasedatabase.app`,
  `firebasestorage.googleapis.com`, a `google-services.json`; an `identityPoolId` or
  `aws_cognito_identity_pool_id` in a JS bundle or a monitoring snippet, often next to a
  `guestRoleArn`.
- **Cloud credentials.** Strings starting `AKIA` or `ASIA`, a service account JSON
  (`"type": "service_account"` with `private_key`), Azure SAS URLs (`sv=`, `se=`, `sig=`), in repos,
  bundles, mobile apps (see `apk.md`) or build logs (see `cicd.md`).
- **Data and admin services on the internet.** Elasticsearch on 9200, Kibana on 5601, Redis on 6379,
  MongoDB on 27017, the RabbitMQ management UI on 15672, a metrics dashboard, Airflow, a CI console, any of them
  answering on an in-scope host.
- **Serverless and managed endpoints.** Function URLs (`*.lambda-url.<region>.on.aws`), `*.run.app`,
  `*.azurewebsites.net`, API gateways with no authorizer.
- **An SSRF that can reach the metadata address** `169.254.169.254` or `metadata.google.internal`
  (see `ssrf.md`).
- **White-box smells (with reachability, not alone).** Infrastructure code with a bucket ACL of
  `public-read` or `public-read-write`, a policy granting `s3:*` to `"Principal": "*"`, GCS bindings
  to `allUsers` or `allAuthenticatedUsers`, Firebase rules with `".read": true`, an identity pool
  allowing unauthenticated identities, IMDSv1 left enabled.

## Tests

**Setup.** Cloud hosts belong to the provider, so the `scope-guard` denies them unless
`notes/scope.json` lists that bucket, project or endpoint. When it isn't listed, the lead stays a
hypothesis; write down what you saw and stop. Have your own cloud accounts for the
"any authenticated user" checks, a marker (`bp-<random>`), and for app-backed stores two app
accounts you own, A and B, each with one record you created.

1. **Attribute first.** Show that the resource belongs to the program: an in-scope page, app or DNS
   record points at it. A bucket guessed from the brand name with nothing linking it is not theirs
   yet, and testing it may hit a stranger.
2. **Negative control.** Request a key that cannot exist and then the bucket root. Record
   `NoSuchKey`, `AccessDenied` and what a listing looks like here, so the next answer means
   something.
3. **Anonymous listing, smallest page.** S3 with `list-type=2&max-keys=5`, the GCS JSON API with
   `maxResults=5`, Azure with `restype=container&comp=list&maxresults=5`. Names are the evidence.
   Download nothing unless one file is needed to show the data is private, and then the least
   sensitive one.
4. **Any authenticated user.** Repeat step 3 signed with your own unrelated cloud account. Some
   buckets refuse anonymous calls but open up to every account on the platform.
5. **Write, only where the rules allow it.** Upload `bp-<random>.txt` holding the marker under a new
   key, read it back from a clean session, delete it. Never overwrite or delete an existing object.
6. **Firebase rules.** For the realtime database, `/.json?shallow=true` returns top-level keys only,
   never the tree. For per-user data, use your own: fetch A's record by its path with no token,
   then with B's token. Firestore works the same way: request A's document directly.
7. **Identity pools.** Without credentials, `GetId` then `GetCredentialsForIdentity` return
   temporary keys when unauthenticated identities are on. Make one `get-caller-identity` call, then
   at most one read-only call against a resource the app obviously uses. No permission
   brute-forcing: those tools fire thousands of calls.
8. **Exposed services.** Metadata calls only: index names and counts from Elasticsearch, `INFO
   server` from Redis, `/api/overview` from RabbitMQ with its default user (which only works
   remotely when the loopback restriction was removed). Don't read documents, don't consume from a
   queue: consuming takes the message away from the real consumer.
9. **Metadata via SSRF.** Ask for the instance ID or the role name, never the keys. IMDSv2 needs a
   PUT plus a header most SSRF can't send; GCP and Azure need their own headers too, which is
   usually why a metadata SSRF fails.
10. **Found keys.** One identity call, only if the issuer's API host is in scope. If not, report the
   key's location and why it looks live, and let the program check it.

## The check that separates a real bug from a 200 OK

Clouds return 200 for public-by-design content all day. The finding is real when:

1. **It is theirs.** An in-scope asset references the bucket, pool, project or service, and you
   wrote that link down.
2. **It was meant to be private.** Object names, the record you planted, or the service's own
   metadata show internal or user data, not the site's images or downloads. A bucket that serves a
   public website is supposed to answer.
3. **The access crossed a line you can name.** Anonymous or any-account listing of private names; a
   marker written and read back by a clean client; B's token or no token reading A's record; an
   identity call returning their account and a role that does more than the app needs; a data
   service answering with no credentials.

Then stop. One listing page, one marker, one identity call or one metadata answer is the proof.
Delete what you wrote, never reuse obtained credentials after the identity call, and name every key
you saw so it can be rotated.

## What triagers reject

- **Public-by-design storage:** static site assets, marketing files, public downloads.
- **`AccessDenied` or "the bucket exists."** Existence is not exposure.
- **`NoSuchBucket` with no record pointing at it.** With a CNAME it belongs in
  `subdomain-takeover.md`.
- **Client config shipped on purpose:** Firebase web keys, `google-services.json`, an identity pool
  whose guest role holds only what the SDK needs.
- **Guessed resources** with no tie to the program.
- **Dead or rotated keys,** and keys checked against hosts the program never put in scope.
- **Mass downloads or reading messages and records** of real users to "show impact."
- **Telemetry flooding, billing abuse, cost attacks.** That is DoS and breaks the rules.

## Chains that make it pay

- **Listing → a config or backup with live keys → the cloud account** (see `source-leak.md`).
- **Writable bucket that serves the site's scripts → stored XSS on every page.** Prove the write
  with your marker file; describe the script swap (see `xss.md` and `file-upload.md`).
- **Dangling bucket name behind a CNAME → takeover** (see `subdomain-takeover.md`).
- **SSRF → metadata → instance role** (see `ssrf.md`).
- **Guest role from an identity pool with broad rights → app data without login.**
- **Database rules missing → B's records with A's token** (see `idor.md`).
- **Console open to any account → job execution** (see `cicd.md`).
- **Pod or runner → metadata → node role** (see `k8s.md`).
- **Keys in a mobile app or bundle → cloud APIs** (see `apk.md`).

## Typical severity

Score with `../cvss-cheat-sheet.md`; these are the usual landing zones.

| Shape | Usual rating |
|---|---|
| Bucket exists, public-by-design content, client config | Informative |
| Listing of internal but non-sensitive names | Low |
| Readable private data, open data service, metadata reached | Medium to High |
| Public write on a bucket the site loads from | High to Critical |
| Live cloud keys or an over-broad guest role reaching production data | High to Critical |
| Admin or CI console open to any account | Critical |

The rating follows the data or rights exposed and how many users they cover. Say whether the access
was anonymous or needed any account on the platform.

## Public reports

Disclosed reports cited in the reference library and checked there by its citation verifier. Read
them at the source for the full technique.

- https://hackerone.com/reports/231460 (a production build server accepting any account from a public
  identity provider, with job execution, $15,000)
- https://hackerone.com/reports/1021906 (a readable bucket holding internal assets, $2,900)
- https://hackerone.com/reports/361438 (a bucket open to anonymous listing and download)
- https://hackerone.com/reports/716292 (an identity provider API key in a public repo that opened
  infrastructure)
- https://hackerone.com/reports/753602 (a staging message broker reachable with default credentials)

More in the same class:
https://hackerone.com/reports/352869.

## Credits

Adapted from Claude-BugHunter by Sachin Sharma
([elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter), commit
`9796bee`), content under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Sources:
`docs/disclosed-reports/hunt-cloud-misconfig.md` and `skills/hunt-cloud-misconfig/SKILL.md`.
Rewritten in our own words, cut to what the discoverer and the validator need, and reorganised
around attribution, negative control first and stop at the primitive. The source's advice to
capture broker traffic, brute-force role permissions and invoke functions is left out under
bountyproof's conduct rules. The report URLs are theirs, unchanged. See `docs/credits.md`.
