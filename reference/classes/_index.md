# Class cards: index

One card per bug class or stack. Each says what makes the class worth suspecting, how to test it,
what separates a real bug from a 200 OK, what triage rejects, the chains that pay, the usual
severity and the public reports behind it.

**How to load them.** Never the whole folder: loading everything costs thousands of tokens per agent
and doesn't find more bugs. Find your leads' signals below and load only those cards, usually one
class card plus, if the target's stack is fingerprinted, its stack card. Three cards per agent is
plenty. A signal is a reason to suspect, not a finding: the card's own check decides.

- **Discoverer:** the cards for the classes your shard's leads point at.
- **Validator:** the card for the candidate's class, and the stack card if the dossier names one.
- **Recon (session 05 and later):** map each surface item to cards with the tables below, and write
  the card names next to it in `notes/attack-surface.md`.

## Signal → card

What, in the recon or in the case file, should make an agent open each card. Signals are
case-insensitive; `{id}` stands for any identifier.

### Stack fingerprints

| Signal (header, cookie, body marker, path) | Card |
|---|---|
| `/_next/static/`, `__NEXT_DATA__`, `self.__next_f`, `X-Powered-By: Next.js`, `x-nextjs-cache`, `Vary: RSC`, `Next-Action` | [nextjs](nextjs.md) |
| `X-Powered-By: Express`, `Cannot GET /`, `connect.sid`, `socket.io`, `package.json` served, `SyntaxError` stack traces with `node_modules/` | [nodejs](nodejs.md) |
| `Whitelabel Error Page`, `/actuator`, `X-Application-Context`, `/v3/api-docs`, `/jolokia`, `/h2-console`, `JSESSIONID` with Spring Security headers | [springboot](springboot.md) |
| `laravel_session`, `XSRF-TOKEN` holding `eyJpdiI6`, `419` page, `/_ignition/`, `/telescope`, `/horizon`, `/_debugbar`, `/livewire/`, `/.env` | [laravel](laravel.md) |
| `X-AspNet-Version`, `X-Powered-By: ASP.NET`, `Server: Kestrel`, `__VIEWSTATE`, `.ASPXAUTH`, `.AspNetCore.*` cookies, `.aspx`, `.ashx`, `.asmx`, `.svc`, `trace.axd`, `elmah.axd` | [aspnet](aspnet.md) |
| An HTML shell (`<div id="root">`, `<app-root>`) with bundles (`main.*.js`, `/assets/index-*.js`) and a separate API host (`api.`, `*-api.`, `gateway.`); `Authorization: Bearer` from JS | [spa-api](spa-api.md) |
| `Upgrade: websocket`, `101 Switching Protocols`, `ws://`, `wss://`, `/socket.io/?EIO=`, `/ws`, `/cable`, `/hub/negotiate`, `phx_join`, `graphql-ws` | [websocket](websocket.md) |
| `content-type: application/grpc` or `application/grpc-web`, `grpc-status`, `grpc-message`, `/<package>.<Service>/<Method>`, ports `50051`, `9090`; `*.proto`, `*_pb.js` | [grpc](grpc.md) |
| `/version` with `gitVersion`, `"kind":"Status"`, `system:anonymous`, `X-Kubernetes-Pf-*`, ports `6443`, `10250`, `2379`; a kubeconfig, a service-account token | [k8s](k8s.md) |
| `.github/workflows/*.yml`, `pull_request_target`, `runs-on: self-hosted`, `X-Hudson`, `/jnlpJars/`, `_gitlab_session`, `terraform.tfstate` | [cicd](cicd.md) |
| `*.s3.amazonaws.com`, `storage.googleapis.com`, `*.blob.core.windows.net`, `ListBucketResult`, `x-amz-request-id`, `*.firebaseio.com`, `google-services.json`, Cognito pool IDs, `AKIA`/`ASIA` keys, `169.254.169.254` | [cloud-misconfig](cloud-misconfig.md) |
| An Android app in the program's scope (Play Store link, `.apk`), `X-App-Version` or `X-Device-Id` headers, `okhttp` user agent | [apk](apk.md) |

### Parameters and body fields

| Signal | Card |
|---|---|
| An object identifier from the client: `id`, `*_id`, `uuid`, `account`, `org`, `tenant`, `file` in path, query, body or headers (`X-User-Id`, `X-Tenant-Id`) | [idor](idor.md) |
| `url`, `uri`, `link`, `src`, `feed`, `image`, `avatar_url`, `callback`, `webhook`, `endpoint`, `proxy`, `host` | [ssrf](ssrf.md) |
| `next`, `url`, `redirect`, `return`, `returnTo`, `continue`, `dest`, `goto`, `callback`, `success_url`, `RelayState` | [open-redirect](open-redirect.md) |
| `file`, `path`, `page`, `template`, `view`, `lang`, `locale`, `theme`, `include`, `download`, `filename`, `dir` | [lfi](lfi.md) |
| `q`, `search`, `filter`, `sort`, `order`, `dir`, `limit`, `report`, `fields`, `columns`, `where` | [sqli](sqli.md) |
| `field[$ne]=`, `field[key]=value`, JSON filters (`filter={…}`, `?where=`), `username`/`password` accepting objects | [nosqli](nosqli.md) |
| Input echoed in HTML, attributes or scripts: `q`, `search`, `redirect`, `return_url`, `callback`, `utm_*` | [xss](xss.md) |
| Input rendered through a template: `{{…}}` evaluated, `template`, `theme`, `layout`, custom email or PDF templates | [ssti](ssti.md) |
| `host`, `ip`, `domain`, `filename`, `format`, `size`, `branch`, `repo`, `args`, `options` passed to tools or converters | [rce](rce.md) |
| `price`, `amount`, `total`, `qty`, `currency`, `discount`, `plan_id`, `seats`, `status`, `step`, `approved` | [business-logic](business-logic.md) |
| `role`, `is_admin`, `verified`, `plan`, `credits`, `owner_id`, `tenant_id` accepted on update or signup; `__proto__`, `constructor`; `_method`, `X-HTTP-Method-Override` | [api-misconfig](api-misconfig.md) |
| `client_id`, `redirect_uri`, `response_type`, `scope`, `state`, `nonce`, `code`, `code_challenge` | [oauth](oauth.md) |
| `SAMLResponse`, `SAMLRequest`, `RelayState`, `SigAlg` | [saml](saml.md) |
| A JWT anywhere (`eyJ…` with two dots): `Authorization: Bearer`, `token`, `id_token`, `access_token`, `?jwt=`; header fields `kid`, `jku`, `x5u`, `jwk` | [jwt-crypto](jwt-crypto.md) |
| `rO0AB` or `AC ED 00 05`, `H4sI`, `__VIEWSTATE` without a MAC, `O:` PHP objects, `@type`, `@class`, `$type`, `!!python/object`, pickle or `.pkl` uploads | [deserialization](deserialization.md) |
| `csrf_token`, `authenticity_token`, `_token`, `X-CSRF-Token` missing or not checked on a cookie-authenticated state change | [csrf](csrf.md) |
| `otp`, `code`, `mfa_token`, `challenge_id`, `pre_auth`, `trusted_device`, `remember_device`, `{"mfa_required":true}` | [mfa-bypass](mfa-bypass.md) |
| `token`, `code`, `new_password`, `email` on reset and recovery calls | [forgot-password](forgot-password.md) |
| `new_email`, `current_password`, `phone` on account settings; `/connect/<provider>`, `/link` | [ato](ato.md) |
| `idempotencyKey`, `clientMutationId`, money scalars (`Money`, `Decimal`, `Float`) in GraphQL mutations | [fintech-graphql](fintech-graphql.md) |

### Paths and endpoints

| Signal | Card |
|---|---|
| `/login`, `/admin`, `/api/admin/*`, `/xmlrpc.php`, legacy login or SOAP endpoints, routes that differ by method or trailing `;` | [auth-bypass](auth-bypass.md) |
| `/oauth/authorize`, `/oauth/token`, `/connect/authorize`, `/auth/callback`, `/.well-known/openid-configuration` | [oauth](oauth.md) |
| `/saml/acs`, `/sso/saml`, `/Shibboleth.sso/`, `/adfs/ls/`, `/simplesaml/`, `/saml/metadata` | [saml](saml.md) |
| `/forgot-password`, `/password/reset`, `/reset?token=`, `/account/recover` | [forgot-password](forgot-password.md) |
| `/mfa`, `/2fa`, `/otp`, `/verify`, `/challenge` | [mfa-bypass](mfa-bypass.md) |
| `/logout`, `/auth/refresh`, `grant_type=refresh_token`, `;jsessionid=`, `?sid=` | [session](session.md) |
| `/graphql`, `/api/graphql`, `/gql`, `/graphiql`, `/playground`; `persistedQuery`, `node(id:)` | [graphql](graphql.md) |
| `/graphql` on a wallet, payments or trading product; `transferFunds`, `withdraw`, `redeem`, `refund`, `balance`, `ledger` | [fintech-graphql](fintech-graphql.md) |
| `/upload`, `/attachments`, `/avatar`, `/media`, `/import`, `/restore`, `/convert`, `/thumbnail`, `/presign` | [file-upload](file-upload.md) |
| `/cart`, `/checkout`, `/payment`, `/refund`, `/coupon`, `/wallet`, `/transfer`, `/subscription`, `/seats`, payment callbacks (`/ipn`, `/webhook`) | [business-logic](business-logic.md) |
| Single-use or limited actions: `/redeem`, `/apply-coupon`, `/claim`, `/withdraw`, `/vote`, `/invite/accept`, `/trial` | [race-condition](race-condition.md) |
| `/preview`, `/unfurl`, `/fetch`, `/proxy`, `/render`, `/screenshot`, `/pdf`, `/webhooks/test` | [ssrf](ssrf.md) |
| `/swagger*`, `/openapi.json`, `/v2/api-docs`, `/api-docs`, `/redoc`, `/odata/`, `$metadata`, `/internal/`, `/debug/` | [api-misconfig](api-misconfig.md) |
| Old or parallel versions answering: `/v1/` next to `/v2/`, `/legacy/`, `/beta/`, `api-v1.`, `legacy-api.`, `?api-version=`, `X-API-Version` | [shadow-api](shadow-api.md) |
| `/.git/`, `/.svn/`, `/.env*`, `.bak`, `.swp`, `.DS_Store`, `*.js.map`, `sourceMappingURL`, `/actuator/env`, `/actuator/heapdump`, `phpinfo`, `/server-status` | [source-leak](source-leak.md) |
| `/api/chat`, `/assistant`, `/copilot`, `/agent`, `/completions`, `text/event-stream` answers, chat widgets, document Q&A | [llm-ai](llm-ai.md) |

### Headers and response markers

| Signal | Card |
|---|---|
| `Access-Control-Allow-Origin` that echoes `Origin` or accepts `null`, with `Access-Control-Allow-Credentials: true` | [cors](cors.md) |
| Cookies without `SameSite` or with `SameSite=None` on an app that changes state from forms or `text/plain` posts | [csrf](csrf.md) |
| `Age`, `X-Cache: HIT`, `CF-Cache-Status`, `X-Varnish`, `Via`, `Cache-Control: public` on pages that vary by user or by header | [cache-poison](cache-poison.md) |
| A front end and a back end in a chain (`Via`, `X-Served-By`, a CDN or load balancer before the app); HTTP/1.1 kept alive to the origin | [http-smuggling](http-smuggling.md) |
| `Host` or `X-Forwarded-Host` reflected in `Location`, links, `og:url`, `<base href>`, reset emails or OIDC metadata | [host-header](host-header.md) |
| A `CNAME` to a cloud service that answers "not found" (`NoSuchBucket`, a hosting provider's 404); `SERVFAIL` on a delegated name | [subdomain-takeover](subdomain-takeover.md) |
| DB errors on a quote: `SQLSTATE`, `syntax error at or near`, `ORA-`, `Unclosed quotation mark`, `SQLITE_ERROR` | [sqli](sqli.md) |
| `MongoServerError`, `CastError`, `unknown operator` | [nosqli](nosqli.md) |
| Template errors: `jinja2.exceptions`, `Twig\Error`, `freemarker.core`, `org.thymeleaf`, `org.apache.velocity` | [ssti](ssti.md) |
| `failed to open stream`, `No such file or directory`, `ENOENT`, `FileNotFoundException` | [lfi](lfi.md) |
| A strict `Content-Security-Policy` with `unsafe-inline` or third-party script hosts; `postMessage` listeners without an origin check | [xss](xss.md) |

### Leads in the case file

The words a hypothesis or dossier uses, mapped to the card the validator needs.

| The lead says… | Card |
|---|---|
| another user's object, cross-account, cross-tenant, BOLA, "change the ID" | [idor](idor.md) |
| reach a protected page or API without logging in, or as a lower role; a privilege check missing | [auth-bypass](auth-bypass.md) |
| take over another account (email change, linking, merge, recovery chains) | [ato](ato.md) |
| skip the second factor; OTP reuse or brute force; trusted device | [mfa-bypass](mfa-bypass.md) |
| reset token leaked, guessable, reusable or sent to the wrong address | [forgot-password](forgot-password.md) |
| session not invalidated, fixation, token in URL, cookie scope | [session](session.md) |
| login with a third party; `redirect_uri`, `state`, code or token theft | [oauth](oauth.md) |
| SAML assertion, signature, XML wrapping, enterprise SSO | [saml](saml.md) |
| forged or altered token; `alg`, `kid`, weak secret, unchecked claims | [jwt-crypto](jwt-crypto.md) |
| the server fetches a URL; internal host, metadata, webhook | [ssrf](ssrf.md) |
| script runs in the page; reflected, stored, DOM | [xss](xss.md) |
| SQL error, boolean or time differential | [sqli](sqli.md) |
| operators in a JSON or query filter; Mongo-style database | [nosqli](nosqli.md) |
| template expression evaluated on the server | [ssti](ssti.md) |
| command injection, code evaluation, a converter or tool fed by input | [rce](rce.md) |
| read a file outside the intended folder; traversal; archive paths | [lfi](lfi.md) |
| serialized object, ViewState, gadget, pickle | [deserialization](deserialization.md) |
| uploaded file executed or served as active content | [file-upload](file-upload.md) |
| price, quantity, coupon, workflow step or plan limit bypassed | [business-logic](business-logic.md) |
| single-use thing used twice; limit exceeded with parallel requests | [race-condition](race-condition.md) |
| extra fields accepted (mass assignment), verb tampering, exposed spec, prototype pollution | [api-misconfig](api-misconfig.md) |
| introspection, resolvers, batching, aliases, persisted queries | [graphql](graphql.md) |
| money-moving mutation, ledger or balance in GraphQL | [fintech-graphql](fintech-graphql.md) |
| cross-site request performs a state change | [csrf](csrf.md) |
| another origin reads an authenticated response | [cors](cors.md) |
| redirect to an arbitrary host (only worth it as part of a chain) | [open-redirect](open-redirect.md) |
| cache serves one client's response to another; cache deception | [cache-poison](cache-poison.md) |
| front end and back end disagree on where a request ends | [http-smuggling](http-smuggling.md) |
| poisoned links or resets through `Host`; routing by host | [host-header](host-header.md) |
| a subdomain points at a service nobody owns | [subdomain-takeover](subdomain-takeover.md) |
| secret, key, `.git`, source map or config exposed | [source-leak](source-leak.md) |
| prompt injection, model output rendered or acted on, AI tool access | [llm-ai](llm-ai.md) |
| old API version or forgotten endpoint still answering | [shadow-api](shadow-api.md) |
| an SPA's API trusts the client's checks | [spa-api](spa-api.md) |
| WebSocket messages, channel subscriptions, handshake origin | [websocket](websocket.md) |
| gRPC services, reflection, metadata headers | [grpc](grpc.md) |
| Kubernetes API, kubelet, service-account token, container escape | [k8s](k8s.md) |
| workflow, runner, pipeline secret, build artifact | [cicd](cicd.md) |
| bucket, storage, cloud identity, serverless function, metadata credentials | [cloud-misconfig](cloud-misconfig.md) |
| Android app: exported component, deep link, WebView, secret in the APK | [apk](apk.md) |
| Next.js, Node.js, Spring Boot, Laravel or ASP.NET specific behaviour | [nextjs](nextjs.md), [nodejs](nodejs.md), [springboot](springboot.md), [laravel](laravel.md), [aspnet](aspnet.md) |
