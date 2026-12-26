# kdex-host
// TODO: Add simple overview of use/purpose

## Description
// TODO: An in-depth paragraph about your project and overview of use

## Getting Started

### Prerequisites
- go version v1.24.0+
- docker version 17.03+.
- kubectl version v1.11.3+.
- Access to a Kubernetes v1.11.3+ cluster.

### To Deploy on the cluster
**Build and push your image to the location specified by `IMG`:**

```sh
make docker-buildx-local PLATFORMS=linux/amd64 REPOSITORY=k3d-registry:5000 IMG=kdex-tech/kdex-host
```

**NOTE:** This image ought to be published in the personal registry you specified.
And it is required to have access to pull the image from the working environment.
Make sure you have the proper permission to the registry if the above commands don’t work.

**Install the CRDs into the cluster:**

```sh
make install
```

**Deploy the Manager to the cluster with the image specified by `IMG`:**

```sh
make deploy IMG=<some-registry>/kdex-host:tag
```

> **NOTE**: If you encounter RBAC errors, you may need to grant yourself cluster-admin
privileges or be logged in as admin.

**Create instances of your solution**
You can apply the samples (examples) from the config/sample:

```sh
kubectl apply -k config/samples/
```

>**NOTE**: Ensure that the samples has default values to test it out.

### To Uninstall
**Delete the instances (CRs) from the cluster:**

```sh
kubectl delete -k config/samples/
```

**Delete the APIs(CRDs) from the cluster:**

```sh
make uninstall
```

**UnDeploy the controller from the cluster:**

```sh
make undeploy
```

### Upgrading

Rollback below v0.28.0 is no longer supported: API-token revocations live only in the `apitoken-revocation-v2` cache class, and the legacy `apitoken-revocation` class that releases before v0.28.0 read is no longer written or read. A replica older than v0.28.0 would not see revocations made since, so upgrade from v0.28.0 or later and never roll back below it ([#259](https://github.com/kdex-tech/host-manager/issues/259)).

With more than one active `http-lookup-auth` Secret, the Secret that vouches for passwords moves from the newest to the first by `namespace/name`; keep exactly one active, or name them so the intended one sorts first (see "Backend Lookup claims are for users", [#235](https://github.com/kdex-tech/host-manager/issues/235)).

During a rolling upgrade from v0.41.x, replicas on the old version write per-key revocations without the 2 s skew margin and without counting them, so the per-subject revocation cap undercounts until those entries expire or the subject is revoked with `all` (safe: it never refuses more); a revoke-all served by an old replica does not compact, so the count falls only at the next `all` a new replica serves; and a mint on an old replica inside a new replica's skew margin is not refused, so its token is revoked on arrival, as before this release ([#261](https://github.com/kdex-tech/host-manager/issues/261), [#250](https://github.com/kdex-tech/host-manager/issues/250)).

## Project Distribution

Following the options to release and provide this solution to the users.

### By providing a bundle with all YAML files

1. Build the installer for the image built and published in the registry:

```sh
make build-installer IMG=<some-registry>/kdex-host:tag
```

**NOTE:** The makefile target mentioned above generates an 'install.yaml'
file in the dist directory. This file contains all the resources built
with Kustomize, which are necessary to install this project without its
dependencies.

2. Using the installer

Users can just run 'kubectl apply -f <URL for YAML BUNDLE>' to install
the project, i.e.:

```sh
kubectl apply -f https://raw.githubusercontent.com/<org>/kdex-host/<tag or branch>/dist/install.yaml
```

### By providing a Helm Chart

1. Build the chart using the optional helm plugin

```sh
kubebuilder edit --plugins=helm/v1-alpha
```

2. See that a chart was generated under 'dist/chart', and users
can obtain this solution from there.

**NOTE:** If you change the project, you need to update the Helm Chart
using the same command above to sync the latest changes. Furthermore,
if you create webhooks, you need to use the above command with
the '--force' flag and manually ensure that any custom configuration
previously added to 'dist/chart/values.yaml' or 'dist/chart/manager/manager.yaml'
is manually re-applied afterwards.

## Backend Lookup claims are for users

The `http-lookup-auth` Secret's `resolve-url` Lookup supplies a **user's**
data-driven backend claims, which the host's `claimMappings` may fold into
`entitlements`. It is never called for an OAuth **client**
(`client_credentials`, or a token exchanged from a client's function access
token): a client's roles and entitlements come from the `KDexRoleBinding`s
that name it (`subjectKinds: [Client]` to narrow a binding to clients), and
nothing else. A `claimMappings` rule that reads a backend claim therefore
grants a client nothing; bind the client instead.

This keeps a client's token independent of the Lookup backend: a Lookup
outage never affects clients, and a Lookup backend that is itself a client
(it mints its own `client_credentials` token to answer a Lookup) never waits
on itself.

A change to any input of a credential's live grants takes effect at the
next request after the host reconciles it, for every credential (cookie,
bearer JWT, PAT), including a change applied out of band (`kubectl apply`,
GitOps). The inputs are:

- the host's `KDexRole`s and `KDexRoleBinding`s;
- the lookup Secrets the host's `secretSelector` selects: the `ldap` Secret,
  every `subject` Secret, and every active `http-lookup-auth` Secret (any
  write to one counts, as does one added, removed or renamed);
- the host's `claimMappings`, and those of every applied
  `KDexHostExtension`.

Every active `http-lookup-auth` Secret (`kdex.dev/active-key: "true"`) is
used, not only the newest. Their lookups run in Secret `namespace/name`
order (so two Secrets with one name in different namespaces never tie), after the
`ldap` lookup and the `subject` Secrets. When two answer the same claim, the
first one in that order wins, and a warning naming the claim key and both
Secrets (never a value or the subject) is logged at most once per 5 s per
key and pair. One invalid active `http-lookup-auth` Secret (missing `url`,
short `shared-secret`, bad `timeout-ms`) still fails the host's reconcile,
as it did before
([#235](https://github.com/kdex-tech/host-manager/issues/235)).

Password login is different: only the first http-lookup Secret in that
order can vouch for it. That lookup's rejection (wrong password, unknown
user, or the backend unreachable, which fails the login with a `500`) ends
the chain, so a user known only to a later http lookup cannot log in with
a password. The later Secrets only add backend claims on the token-bridge
path (token exchange, PATs, JWTs and cookies at the proxy).

This moves the password authority on a host with more than one active
`http-lookup-auth` Secret. Before this release only the newest active
Secret was used at all; now the one that vouches for passwords is the
first by `namespace/name`, no longer the newest, and every other active
Secret is wired too (an invalid one fails the reconcile, and each takes
part in claim merging). Before upgrading, keep exactly one
`kdex.dev/active-key: "true"` `http-lookup-auth` Secret per host, or name
them so the intended one sorts first. A host with a single active Secret
is unaffected.

The backend claims host-manager itself reads to authorize something, today
`provisioned_by` (which client may mint API tokens for a subject it
provisioned, [#237](https://github.com/kdex-tech/host-manager/issues/237)),
are taken only from that same first http lookup, never merged from
another lookup: a later http lookup, the `ldap` lookup or a `subject`
Secret that answers `provisioned_by` is ignored, even when the first
omits it. Absence in the first lookup is authoritative, so a stale or
foreign lookup cannot keep a claimed account mintable by the client that
provisioned it.

If the host cannot write the new grant generation to the shared cache, it
retries on its next reconcile, which it requeues; until then, cached grants
expire within the grant TTL (60 s).

A user's backend claims reach a function's own `claimMappings` the same way
on every path: the token endpoint's mint (token exchange), an API token
(PAT) at the proxy, and a JWT or session cookie at the proxy whose `scope`
allows `entitlements`. So a function rule that grants on, say,
`self.department` grants or refuses one user alike on all three. A JWT
whose scope withholds `entitlements` gets no backend claims. The claims come
from the request's one live grant resolve (no second Lookup), never
overwrite a claim the token carries, and reach a function access token only
through an allowlisted claim or a mapping rule.

A token's OAuth consent still holds: a backend claim in a scope-controlled
identity family (`email`, `email_verified`; the `profile` family such as
`name`, `given_name`, `family_name`, `picture`) reaches a JWT or cookie
caller's context, and so `whoami` and any function access token minted for
it, only when the token's `scope` grants `email` or `profile` respectively,
the same confinement the host applies when it signs the token. A token
exchange from a function access token minted for such a JWT is confined by
the same scope. Every other backend claim (the data claims function rules
read, such as `department`) is unaffected. An API token (PAT) is the user's
own credential, not an OAuth delegation, so it gets the backend's identity
claims unconfined.

Because a PAT carries everything its user holds (all roles and
entitlements, and the backend's `email` and `profile` claims unconfined),
`/-/apitokens/mint` refuses, with the same 403 as a missing grant, a user
JWT whose `scope` withholds any of `roles`, `entitlements`, `email` or
`profile`: an OAuth client the user consented only `openid entitlements`
cannot mint itself a broader credential. A first-party browser session is
granted all of them and mints as before; a `client_credentials` caller
(including the provisioned-subject mint) is governed by its own grants and
is unaffected; a PAT is no identity at the mint endpoint at all.

Operator note: every successful mint is logged at V(1) (`mint succeeded`)
with the caller (`subject`), the PAT's `target`, both kinds, how the caller
authenticated, the `audience`, `action` and `scope` (each cut to 256 bytes),
the expiry and the jti; never the token or the identity claims. `subject`
and `target` are subject ids: if your IdP's `sub` is an email address, it
appears in this log, as it does in the mint's refusal lines.

## API tokens: the audience and act rule

An API token's `aud`, `sub` and `act` name its revocation key, the jti,
`sha256("aud:sub:act")`. `POST /-/apitokens/mint` and the metadata form of
`POST /-/apitokens/revoke` (`{aud, sub, act}`) check them with one shared
rule, so a revoke is never refused for an `aud` or `act` a mint accepted
([#261](https://github.com/kdex-tech/host-manager/issues/261)):

- `aud` must be an audience the host issues tokens for: `scheme://domain`
  for every entry of the host's `spec.routing.domains` (the first is the
  host audience), or one of its oauth2 resource audiences (a Ready,
  oauth2-protected function's issuer + basePath, or the basePath alone).
  The set follows the host: after a domain or function is removed, a key
  minted for it is no longer revocable by self-service metadata, only by
  the `token` form or by revoke-any.
- `act` must be 1 to 128 bytes of `A-Z`, `a-z`, `0-9`, `.`, `_` or `-`.
  It excludes `:`. A UUID and the resource-PAT act `mcp` pass.
- `sub` is at most 1024 bytes; its characters are unchanged.

A refusal is a `400` whose JSON body carries a machine-readable `reason`,
`invalid_aud`, `invalid_act` or `invalid_sub`, and a `message`:
`{"reason": "invalid_act", "message": "..."}`. The refusals that carry a
`reason` in that shape are: these `400`s, `revocation_limit` (`429`),
`revocation_settling` (`503`), `revocation_contended` (`503`) and
`revocation_store_timeout` (`503`), all below. The other refusals of the
API token endpoints stay plain text.

Why: the jti encoding is unescaped, so `(A, "x", "y:ACT")` and
`(A, "x:y", "ACT")` both hashed `A:x:y:ACT`, and subject `x` could revoke
subject `x:y`'s key with a self-service metadata revoke
([#260](https://github.com/kdex-tech/host-manager/issues/260)). With `:`
out of `act` and `aud` from the allowlist, the triple is unambiguous, and a
caller can no longer write revocation entries for arbitrary audiences. The
jti encoding is unchanged, so every live token keeps its key.

Where the rule applies:

- every mint, for yourself or for another subject (`impersonate`, or a
  client minting for a subject it provisioned);
- a metadata revoke of your own subject;
- not the `token` form, which revokes a token the caller already holds, so
  an old token whose `act` holds `:` stays revocable that way;
- not `all`, which takes `sub` only;
- a metadata revoke of another subject (`apitokens:<sub>:revoke-any`) gets
  length caps only: `aud` at most 2048 bytes, `act` at most 128, `sub` at
  most 1024, with no audience allowlist and no `act` charset. A revoker of
  stored keys (knowdrive-site's apikey-revoker) revokes keys whose `aud`
  the host may no longer route and treats any non-2xx as fatal, and a
  caller who may revoke any subject gains nothing from the ambiguity.

Known residual ([#260](https://github.com/kdex-tech/host-manager/issues/260)):
two allowlisted audiences whose triples still collide. Its exact
precondition is all of:

- the host lists both `h` and `h:port` in `spec.routing.domains` (any two
  entries where one is the other plus a `:suffix`: a port such as `h` and
  `h:8443`, or an IPv6 literal such as `[::1]` and `[::1]:80`), so both
  `https://h` and `https://h:port` are allowlisted; and
- a subject is literally named `port:y` (here `8443:y`), next to a subject
  `y`.

Then `(https://h, "8443:y", ACT)` and `(https://h:8443, "y", ACT)` both hash
`https://h:8443:y:ACT`, so a metadata revoke by `8443:y` names `y`'s key on
`https://h:8443`. Only `spec.routing.domains` entries can form such a pair
(a basePath cannot hold `:`), and the CRD does not validate those entries
as hostnames, so nothing refuses such a pair at admission. Since every
revoke takes `apitokens:<sub>:revoke` or `revoke-any` (see "Who may
revoke"), the collision is no longer reachable through
`/-/apitokens/revoke`: the entitlement check refuses a subject id that
holds `:`, so `8443:y` can neither revoke nor mint there, and that
endpoint is the only writer of metadata revocations. It stays documented,
and accepted, in case a future path writes one without that check.

How the `aud` is matched:

- Exactly, byte for byte, against `scheme://` plus the domain as written in
  `spec.routing.domains`, the same way the issuer is built from the first
  entry. There is no case folding and no trailing-dot or port
  normalisation: for a domain listed as `Host.Example` or `host.example.`,
  only that spelling is a valid `aud`, and a client that lowercases it or
  strips the dot gets `400 invalid_aud`. The self-service metadata revoke
  has the same limit; revoke-any does not check the allowlist.
- A wildcard entry such as `*.example.com` matches only literally: the
  allowlist holds `https://*.example.com`, which is never a real origin,
  and refuses `https://a.example.com`, although the host serves it.

Upgrading: a client that minted with a free-form `aud`, an empty `act`, or
an `act` holding other characters now gets `400`. Mint with an audience
above and an `act` the rule accepts.

### Who may revoke

Every form of `POST /-/apitokens/revoke` (metadata, `token` and `all`)
takes an entitlement for the subject whose tokens it revokes, checked the
same way for each: `apitokens:<sub>:revoke` for your own subject (the
self-service grant `{resources: [apitokens], verbs: [revoke]}` gives it),
`apitokens:<sub>:revoke-any` for another's. A self-service revoke spends
the subject's revocation cap (below), so a credential of the subject that
may not revoke (an OAuth token consented only `openid`, a narrow client
token) can no longer fill it and lock the subject out of minting. A user
JWT whose OAuth `scope` withholds any of `roles`, `entitlements`, `email`
or `profile` is refused a self-service revoke with the same `403` that
refuses it a mint. Upgrading: a caller that revoked its own keys without
`apitokens:revoke` now gets `403`; bind it the self-service grant. A
subject whose id holds `:` gets `403` too, as it already did at mint: the
entitlement check refuses such an id.

### The per-subject revocation cap

Every per-key revocation is an entry that lasts at least the revocation
horizon (10 years, or the host's `maxTTL` if longer, and at most 100
years, whatever `ttl` the revoke asks for), so a subject holds at
most **256** self-service ones
([#261](https://github.com/kdex-tech/host-manager/issues/261)). Only a
subject's own revocations count; another principal's revocations of its
keys never push it to the cap:

- A revoke of your own subject (metadata or `token` form) of a key not yet
  revoked, past 256, is refused with `429` and
  `{"reason": "revocation_limit", "message": "..."}`. There is no
  `Retry-After`: retrying does not help.
- A repeat revoke of a key already revoked is never refused and never
  counted twice. A key first revoked by another principal and then by its
  own subject counts toward the cap (the subject spent its quota on it),
  unless the subject is already at the cap.
- A mint (`/-/apitokens/mint`, and the resource-PAT mint at the token
  endpoint) is refused with the same `429` when the subject already holds
  256 self-service revocations. A mint succeeds only below the cap, so the
  key it hands out can always be revoked, for instance by a client that
  cleans up after a failed mint. The token endpoint answers in the RFC 6749
  shape, `{"error": "revocation_limit", ...}`, and it checks before it
  redeems the grant: the authorization code or refresh token is read, not
  spent, so it still works once the subject is below the cap. (The same
  holds for the `503 revocation_settling` below; a revocation that lands
  between the check and the mint is still refused, after redemption.)
- A revoke of another subject (`revoke-any`) is recorded in the target's
  revocations, so `all` compacts it, but it never counts toward the
  target's cap and is never refused. An admin who revokes 300 of a user's
  keys leaves that user free to mint and to revoke.
- `all` (the subject-wide revocation) is not counted. It supersedes every
  per-key revocation of the subject stored at or before it, so it deletes
  those entries and frees the cap. Entries stored after it are kept,
  including any per-key revocation still inside its skew margin (see
  below). This is also the way out for a subject at the cap: entries
  otherwise free up only as they expire. `all` answers once the
  subject-wide revocation is written; the compaction runs after it in the
  background, unaffected by the client hanging up, so the cap frees up
  eventually, typically well under a second after the `200`. A mint right
  after `all` can therefore still get `429 revocation_limit`; retry it
  shortly. The compaction updates at most 8 entries at a time and gives
  them 30 s, then rewrites the count on its own 5 s deadline, so the
  entries it did delete stop counting even when the 30 s ran out. One
  subject compacts at most once at a time (an `all` that arrives meanwhile
  runs it once more afterwards, never more), and a replica compacts at
  most 4 subjects at a time; the others wait their turn in the background,
  never in the request. A failed or panicking compaction is logged and not
  retried, and the replica keeps serving; a later `all` compacts what it
  left.

The count is kept in one key per subject, `revcount:<sha256(sub)>`, in the
revocation cache class: a set of (jti, revocation time, expiry, self or
`revoke-any`), about 16 KiB for 256 entries and 65 KiB at its bound of 1024
(self and `revoke-any` together), updated atomically and pruned of expired
entries on every write. A per-key revoke whose update of that key keeps
losing to concurrent revokes of the same subject (4 tries) revokes nothing
and answers `503` with `Retry-After: 1` and
`{"reason": "revocation_contended", "message": "..."}`, where it used to be
a `500`; retry it. Past the bound, a `revoke-any` is still a
revocation but is no longer counted, so `all` does not compact it; a
self-service revoke within the cap takes the place of the oldest
`revoke-any` entry instead.

Mint now reads the revocation store (the subject's count and the key's own
entry), where before it needed only the signing key. A store outage
therefore fails every mint: `500` (`server_error` at the token endpoint),
or the `503` of the subject-revocation check that a self-mint at
`/-/apitokens/mint` already made before this release.

The revoke and mint endpoints, and the token endpoint's resource-PAT check
before it redeems a grant, give the revocation store at most **5 s** per
request. A store that hangs past that refuses the request with `503`,
`Retry-After: 1` and reason `revocation_store_timeout`
(`{"reason": "revocation_store_timeout", ...}`, or
`{"error": "revocation_store_timeout", ...}` at the token endpoint).
Nothing is minted and the grant is not spent. A revoke that timed out may
still have landed, so retry it; revoking is idempotent. A store that hangs
holds the host's lock for at most those 5 s, rather than until the
connection gives up
([#338](https://github.com/kdex-tech/host-manager/issues/338) tracks
releasing the lock before store I/O).

A subject id containing `:` cannot use self-service revoke (including
`all`) or mint: the entitlements check refuses such names. Revoke such a
subject's tokens by token, or rotate the signing key.

Mixed versions: a replica on v0.41.x or earlier does not maintain the
count, so revocations it serves during a rollout are not counted, and
the count can be low until those entries expire or the subject is revoked
with `all`.

### The revocation skew margin

A per-key revocation (metadata or `token` form, of your own keys or
`revoke-any`) revokes the tokens issued up to its time plus **2 s**
([#250](https://github.com/kdex-tech/host-manager/issues/250)). Replicas
are assumed NTP-synced; the margin covers a token minted, just before the
revoke, on a replica whose clock runs up to 2 s ahead.

A re-mint of the same key (the same `aud`, `sub` and `act`) inside that
margin would be revoked on arrival, so it is refused with `503`, a
`Retry-After` in whole seconds, and
`{"reason": "revocation_settling", "message": "..."}`. Retry after
`Retry-After` and the mint succeeds. The token endpoint's resource-PAT mint
answers `503` with `Retry-After` and `{"error": "revocation_settling", ...}`.

The subject-wide revocation (`all`) gets no margin, so a re-login right
after it is a valid session.

### Lifetime: maxTTL applies at mint

`spec.auth.apiToken.maxTTL` bounds the lifetime the host **mints** an API
token for. It is not a validation rule
([#240](https://github.com/kdex-tech/host-manager/issues/240)):

- A token minted before `maxTTL` was set, or before it was lowered, stays
  valid until its own `exp`. Setting `maxTTL: 2160h` does not shorten a
  token minted earlier for a year.
- `ValidateToken` checks the issuer, the expiry, the audience and the
  revocations. It does not compare a token's `exp - iat` with `maxTTL`.
- The kill switch for older, longer-lived tokens is rotating the API-key
  signing key ([#236](https://github.com/kdex-tech/host-manager/issues/236)):
  once the `api-key` Secret that signed them is gone, every token carrying
  its `kid` is refused. That retires every token the key signed, not only
  the over-long ones. To retire single keys, revoke them.
- A revocation entry lasts `RevocationTTL() = max(horizon, maxTTL)` (the
  horizon is 10 years), so it always outlives every token the host mints
  under the current `maxTTL`. It lasts at most **100 years**, whatever
  `ttl` a revoke asks for, the `exp` a revoked token carries, or `maxTTL`
  is: a longer lifetime overflowed the revocation count and escaped the
  per-subject cap ([#261](https://github.com/kdex-tech/host-manager/issues/261)).
  A token minted for longer than 100 years (on a host with no `maxTTL`)
  is valid again once its revocation expires; set a `maxTTL`.

An opt-in that also enforces `maxTTL` on existing tokens is not
implemented; ask on #240 if you need it.

## Token exchange: which functions may exchange into a function

A function holding a caller's function access token (FAT) may trade it at
`/-/token` (RFC 8693 token exchange, no client credentials) for a token to
another function, if the caller holds that function's grant. The target
`KDexFunction`'s `spec.tokenExchange` limits which functions may do so:

- unset: any function may exchange into it (the default);
- `tokenExchange: {}` or `from: []`: no function may;
- `from: [fn-a, fn-b]`: only those `KDexFunction`s, in the target's
  namespace, may. A listed name that does not exist or is not Ready admits
  nothing: while a listed function rebuilds or rolls out, exchanges from
  its still-valid FATs are refused until it is Ready again (the allowlist
  fails closed).

The host knows the calling function only by its FAT's audience. Functions
served by one backend Service share that audience, so listing one of them
admits every function on that backend. A refused exchange gets the same
`400 invalid_target` answer as an unknown resource or a missing grant, and
is logged at V(1) with the source audience and the target. `tokenExchange`
governs token exchange only: `client_credentials` tokens for a function are
bounded by each client's allowed resources and the function grant (below).
Every token exchange is decided
in one place (`Exchanger.ExchangeForSubject`): the `from` allowlist, the
grant check and the backend-claim consent rule, so no exchange path skips
any of them.

## Tokens that reach a function without the proxy

The host gate requires the function grant, `functions:<basePath>:read`, on
every request it proxies to a function, on top of the operation's own
requirements. Two kinds of token reach a function without passing the proxy
([#276](https://github.com/kdex-tech/host-manager/issues/276)):

- an RFC 8693 exchanged function access token (function to function,
  above);
- a `client_credentials` token minted with a `resource` (direct in-cluster
  calls, such as eum calling blobsqlite, or a load test against a store).

Neither skips the function grant: since
[#332](https://github.com/kdex-tech/host-manager/issues/332), the token
endpoint checks it before it mints either token, through the same
`verifyFunctionAccess` the proxy runs (with no operation requirements, as
the mint names no operation). The entitlements checked are the subject's
re-resolved grants for an exchange, and the client's resolved grants for
`client_credentials`. A caller without the grant is refused at mint, with
the same answer as an unknown resource. A `client_credentials` client
therefore needs the target's `functions:<basePath>:read` as well as the
resource in its allowed resources.

The function then enforces the operation's requirements itself. Functions
generated by fngogen v0.9.0 and later also check the function grant on every
token-verifying operation
([fngogen#34](https://github.com/kdex-tech/fngogen/issues/34)), so a token
minted before a grant was withdrawn is refused there too. Give an operation
the requirements it needs, and give each confidential client the function
grant of every function it calls.

## Per-function ingress NetworkPolicy (off by default)

With `--function-network-policy` (chart value
`functionNetworkPolicy.enabled: true`), each Knative-served `KDexFunction`
(no `spec.backend`) gets a NetworkPolicy, `<function>-ingress`, controlled
by the function and labelled `kdex.dev/managed-network-policy: "true"`. It
selects the function's pods (`kdex.dev/function: <name>`) and admits ingress
only from the namespaces in `--function-network-policy-namespaces`
(`functionNetworkPolicy.namespaces`) on the TCP ports in
`--function-network-policy-ports` (`functionNetworkPolicy.ports`); empty
chart values keep the binary default, see `--help`. Port
8080, the user container's, is refused at startup: it bypasses queue-proxy.
Both namespaces are needed: the activator carries cold and low-traffic
requests, the ingress controller carries the rest under load.

Operator notes:

- The policy admits **every pod** in each listed namespace on every listed
  port, the metrics ports (9090/9091 by default) included, not only the
  activator and the gateway.
- A gateway outside the listed namespaces must be added to them, or its
  requests are refused under load. On k3s, Traefik runs in `kube-system`,
  not `traefik`. Cluster-local (internal) functions are reached through
  the cluster-local gateway's namespace (`kourier-system`, `istio-system`,
  ...), which must be listed too.
- Turning the setting on or off takes effect when host-manager restarts;
  turning it off deletes the policies an earlier run wrote at that start.
- A policy that cannot be written (a NetworkPolicy named
  `<function>-ingress` that host-manager did not write, a Role that
  predates the `networkpolicies` grant) does not stop the function's build
  and deploy: the function gets a `NetworkPolicyFailed` Warning event, its
  `Degraded` condition turns `True` with reason `NetworkPolicyFailed` and a
  fixed message pointing at that event (the error itself is in the event and
  the controller log), `Ready` is left as the function's own reconcile set it
  (the function still serves), and the policy is retried. Once the policy is
  written, `Degraded` clears; a function that becomes service-backed has it
  removed. A `Degraded` the function already has for another reason is not
  replaced. A foreign policy of that name is never changed.

Service-backed functions never get a policy, and a function that becomes
service-backed loses its own. NetworkPolicies are additive, so a broader
allow already in the namespace still admits what this policy does not, and
a caller that reaches the ingress controller can still name a function by
its Knative host; the token layer covers that path.

## Service-backed function conditions

A service-backed `KDexFunction` (`spec.backend.type: Service`) reports:

- `Ready=False` and `Progressing=True` with reason `NoEndpoints` while its
  Service has no ready endpoint; `Status.URL` is kept, so callers get `503`
  rather than `404`. A `Degraded` left by an earlier hard failure is removed,
  since the Service is back.
- `Ready=True` with reason `BackendResolved` once it resolves; `Progressing`
  and `Degraded` are removed.
- `Ready=False` and `Degraded=True` on a hard failure (`ServiceNotFound`,
  `InvalidPort`, `NamespaceNotReferenceable`); `Status.URL` is cleared and
  `Progressing` is removed
  ([#330](https://github.com/kdex-tech/host-manager/issues/330)).

## A backend with an empty ingressPath

A theme, script library, app or host whose backend has an image
(`staticImage`, or a `serverImage` other than the default) but an empty
`ingressPath` is a configuration error. It is skipped: it gets no route, no
Deployment and no Service (any an earlier version created are removed),
and the rest of the host still routes. The host's `Degraded` condition
turns `True` with reason `EmptyIngressPath` and names each skipped CR as
`kind/namespace/name`, once the reconcile gets past waiting for the host's
other backend Deployments. Two such backends no longer fail the host with a
`duplicated path` error
([#187](https://github.com/kdex-tech/host-manager/issues/187)).

`Degraded` is one condition for every cause the host reports while it keeps
serving (route collisions, empty ingressPaths). With one cause it carries
that cause's reason; with several, the reason is `Multiple` and the message
lists each as `<reason>: <message>`, separated by ` | `. Causes with the same
reason are merged into one. Each cause lists at most 10 names, sorted, then
`and N more`; each name is cut to 256 bytes (marked `…`). The whole message
is capped at 4096 bytes, and with several causes each gets an equal share of
that budget, so every cause's reason and summary stay visible however long
another cause's names are.

## A page requirement with an unbindable placeholder

A page has no per-request store identity, so a page (or host-level)
security requirement with a `{placeholder}`, such as
`vector_stores:{vector_store_id}:read`, can never be bound. Such a page
still denies every caller, as before. The host's `Degraded` condition now
also turns `True` with reason `UnbindablePageRequirement`, naming each page
whose own requirement is unbindable. An unbindable host-level requirement
(the fallback of every page without its own security) is reported once, as
host-level, rather than page by page, and only while at least one page
inherits it: with every page declaring its own security, the host-level
requirement denies no one and is not reported, until a page without its
own security is added
([#196](https://github.com/kdex-tech/host-manager/issues/196)).

The condition follows page edits: a KDexPage create, update or delete
reconciles the host, which rebuilds its routes before it reads them, so
fixing a page clears its entry.

## Auth Event Hooks (`http-event-hook` Secret)

The host-manager can notify (advisory) or gate (enforcing) external HTTP
endpoints on auth lifecycle events — login, logout, login-failed, and
session-refresh. One or more Secrets configure the hooks; each hook is a
separate Secret, discovered by the `kdexinternalhost` controller alongside
the `http-lookup-auth` Secret.

A Secret is picked up as an event hook when it:

- is annotated with `kdex.dev/secret-type: http-event-hook`
- is annotated with `kdex.dev/active-key: "true"`

Like `http-lookup-auth` (see "Backend Lookup claims are for users"), **every**
active `http-event-hook` Secret becomes a hook — multiple hooks may run
side by side. When more than one enforcing hook subscribes to the same
event, they are evaluated in Secret-name order (sorted lexicographically).

### Data keys

| key | required | default | meaning |
|---|---|---|---|
| `url` | yes | — | endpoint POSTed for each subscribed event |
| `shared-secret` | yes | — | HMAC-SHA256 key; must be at least 32 raw bytes |
| `events` | yes | — | comma-separated subset of `login`, `logout`, `login-failed`, `session-refresh` |
| `mode` | no | `advisory` | `advisory` or `enforcing`; `enforcing` is only honored for `login`/`logout` — for `login-failed`/`session-refresh` it is silently treated as advisory (both are always fired async) |
| `timeout-ms` | no | `2000` | integer milliseconds; bounds every call to this hook, sync and async |
| `failure-mode` | no | per-event (see below) | `fail-open` or `fail-closed`; only meaningful for enforcing hooks |

### Request contract

```
POST <url>
Content-Type: application/json
X-K-CNAS-Event-Timestamp: <unix-millis>
X-K-CNAS-Event-Signature: hex(hmac-sha256(shared-secret, timestamp + "." + body))
```

The endpoint MUST verify the HMAC over `timestamp + "." + body` (same
convention as the `http-lookup-auth` Secret's `X-K-CNAS-Lookup-*` headers).

Body envelope:

```json
{
  "event": "login",              // login | logout | login-failed | session-refresh
  "timestamp": 1699999999999,    // unix millis, matches the signature timestamp
  "host": "acme.example",        // the KDexHost identity
  "subject": "alice",            // sub (the vouched subject; the typed name only for a login-failed before any credential matched); may be "" for logout when no token could be decoded
  "login_name": "Alice ",        // local logins only: the name as typed, which can differ from subject
  "auth_method": "local",        // local | oidc | ... (omitted when unknown)
  "client_id": "…",              // omitted when not applicable
  "scope": "openid profile …",   // omitted when not applicable
  "claims": { "…": "…" },        // populated for login/session-refresh (minus roles/entitlements, which are broken out below); best-effort/omitted for logout; absent for login-failed
  "roles": ["…"],                // omitted when empty
  "entitlements": ["…"],         // omitted when empty
  "session_id": "…",             // refresh/session id, where available; omitted otherwise
  "reason": "…"                  // login-failed only: why the login failed
}
```

Fields are `omitempty` — a hook only sees the keys that apply to the event
that fired it. For `logout`, identity is recovered best-effort by decoding
the refresh/session token before it is cleared; if no token is available,
`subject` (and the other identity fields) are simply absent and the event
still fires.

`login` and `session-refresh` payloads carry the caller's full claim set
(`claims`/`roles`/`entitlements`), which may include PII such as email or
profile data — a hook endpoint must be trusted and secured accordingly
(TLS, network policy, credential handling for the shared secret) exactly as
if it were an internal identity system.

### Response contract

Read **only** for **enforcing `login`**:

```json
{ "ok": true, "reason": "" }
```

- `ok: false` denies the login; `reason` (default `"denied"` when empty) is
  surfaced as the login failure reason.
- For advisory calls, all async-only events (`login-failed`,
  `session-refresh`), and enforcing `logout`, the response body is ignored —
  only delivery (a 2xx status that decodes) is tracked, and failures are
  logged, never surfaced to the caller.

#### JIT provisioning during the gate

An enforcing `login` hook may **provision the subject** (create its
grants/memberships in the backing store) before returning `ok: true`. Such a
grant is reflected in the **first** minted token, not only after a later
refresh: once the gate passes, the login path re-resolves the subject's live
backend claims (the `resolve-url` Lookup → `claimMappings` → `entitlements`, the
same enrichment the refresh path applies) and mints from the enriched context.
This applies to both the password (`LoginLocal`) and OIDC-callback
(`ExchangeToken`) login paths. The re-resolve runs **only** when an enforcing
`login` hook is configured, so deployments without one are unaffected. The hook
does **not** return grants in its response — provisioning is delivered through
the backing store the Lookup already reads, keeping the `{ ok, reason }`
contract above unchanged. (First-time provisioning is reflected immediately;
re-provisioning an already-resolved subject within the resolve cache window
lags to the next refresh.)

### Advisory vs. enforcing, and failure modes

- **Advisory** hooks fire in a background goroutine, best-effort, bounded by
  `timeout-ms`. A failure (timeout, dial error, non-2xx, decode failure) is
  logged and never affects the auth flow. `login-failed` and
  `session-refresh` are *always* dispatched this way, regardless of a hook's
  configured `mode`.
- **Enforcing `login`** hooks run inline on the login path, sequentially in
  Secret-name order, short-circuiting on the first `ok: false`; every
  enforcing hook must return `ok: true` for the login to proceed
  (`ErrLoginHookDenied`). On a transport/timeout/decode failure, the
  effective `failure-mode` decides: **default is `fail-closed`** (deny the
  login with a generic reason) — only an explicit `failure-mode:
  fail-open` on that hook's Secret allows the login through when the hook is
  unreachable.
- **Subject-Secret logins are exempt from enforcing `login` hooks.** A
  subject authenticated by a `kdex.dev/secret-type: subject` Secret (a
  KDexSubject, e.g. a break-glass admin) is a static, operator-authored
  account: enforcing `login` hooks are not called for it, regardless of
  `failure-mode`, and neither is the post-gate re-resolve (there is no gate to
  have provisioned anything). This keeps break-glass login working while the
  user manager behind a fail-closed hook is down. The exemption is logged at
  default verbosity (`login exempt from enforcing login hooks`, logger
  `auth-event-hook`); advisory `login` and `login-failed` hooks still fire.
  Subjects from every other source (`http-lookup-auth`, LDAP) remain gated.
- **Enforcing `logout`** hooks run as sequential *barriers*, each bounded by
  its own `timeout-ms`, but **never refuse the logout** — a failure (or an
  `ok: false` response) is logged and logout proceeds regardless of
  `failure-mode`. Advisory `logout` hooks fire async afterward.

## Request Sniffer (deprecated)

The Request Sniffer is a development aid: on a `devMode` host, a request to
an API path no function serves, from a caller allowed to create functions,
is analysed and turned into a draft
`KDexFunction` (with a 303 to the "API Workbench" at
`/-/sniffer/inspect/{uuid}`, which shows the inferred OpenAPI fragment), and
`/-/sniffer/docs` documents the headers it understands.

`KDexHost.spec.devMode: true` enables it. The sniffer is **deprecated** and
will be removed in the next minor release
([#335](https://github.com/kdex-tech/host-manager/issues/335)). `devMode`
itself stays: its dev keys and dev OIDC are unaffected by the removal.

Until then:

- The controller logs one line per process when it first reconciles a
  `devMode` host: `DEPRECATED: devMode enables the Request Sniffer, which is
  deprecated and will be removed in the next minor release
  (kdex-tech/host-manager#335). ...`
- Every `/-/sniffer/*` response, the 303 that announces a draft
  `KDexFunction`, and the `404` a caller without `functions:create` gets
  where the sniffer would have answered (the one that carries
  `X-KDex-Sniffer-Suppressed`), carries `Deprecation: @1797984000` (an RFC
  9745 date, 2026-12-23T00:00:00Z, when the sniffer was deprecated) and
  `Link: <https://github.com/kdex-tech/host-manager/issues/335>; rel="deprecation"`.
- The workbench and docs pages carry the same browser security headers as
  every host page (`X-Frame-Options: SAMEORIGIN`,
  `Content-Security-Policy: frame-ancestors 'self'`, `nosniff`,
  `Referrer-Policy`) (#253). The workbench HTML-escapes every value it
  shows from the analysed request (its method and path, quotes included),
  the lint messages and the spec fragment.

## Contributing
// TODO(user): Add detailed information on how you would like others to contribute to this project

**NOTE:** Run `make help` for more information on all potential `make` targets

More information can be found via the [Kubebuilder Documentation](https://book.kubebuilder.io/introduction.html)

## License

Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

