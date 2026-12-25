# `kdex dev` — Local Function Development Design Spec

**Date:** 2026-10-28, revised 2026-12-25 for the Request Sniffer's removal (#335), the token-exchange hardening (#331, #332, #334) and fngogen becoming `fngen` (kdex-tech/fngogen#33)
**Status:** Draft, pending implementation plan
**Repo:** kdex-tech/host-manager (in-tree, under the unified `kdex` CLI)
**Amends:** [2026-05-31-kdex-unified-cli-design.md](2026-05-31-kdex-unified-cli-design.md). It promotes `kdex preview --fn` from v2 into v1 and makes it a first-class subcommand.
**Contract:** [kdex-crds `FUNCTION_CONTRACT.md`](https://github.com/kdex-tech/kdex-crds/blob/main/FUNCTION_CONTRACT.md) (the host side of that contract is what this command emulates)

## 1. Why

Developer velocity on platforms like Cloudflare Workers comes mostly from rarely needing to deploy. `wrangler dev` runs your code locally, behind the platform's real request handling, with emulated bindings, and reloads on save. You deploy to share work, not to test it.

KDex has no equivalent today. A function only sees real requests behind host-manager, because host-manager owns:
- routing by `basePath`;
- the entitlement gate and `x-entitlement-binding`;
- `claimMappings`;
- minting the Function Access Token (FAT);
- the PASETO bridge;
- token exchange.

So every iteration that touches auth or routing needs a cluster round trip: build, push, deployer Job, Knative rollout. The `kdex preview` design deliberately stubs exactly these routes with `501`s (2026-05-19 spec §6). It is a page and theme tool, not a function tool.

`kdex dev` closes that gap.

> **Edit a handler or the function's `spec.api`, and within about 2 seconds `curl` or the browser hits it through a local host-manager that authenticates, gates, binds, mints the FAT and proxies, exactly as the cluster would.**

## 2. Scope

### In scope (v1)
- A local host built from CRs on disk (the `preview` foundation), with the **function routes live**: proxy, `/-/openapi`, login, `/-/token`, `/-/apitokens/*`, `/.well-known/{jwks,pks}.json`.
- Local identities from `subject` Secrets and KDexRole/KDexRoleBinding CRs in `--crs`.
- Running a function locally from a directory: codegen on `spec.api` change, rebuild and restart on source change.
- Attaching an already-running function by URL, e.g. one under a debugger.
- `spec.env` resolved from Secrets and ConfigMaps in `--crs`. `secretKeyRef` and `configMapKeyRef` work.
- Function-to-function calls: token exchange (with each target's `spec.tokenExchange.from`) and `client_credentials` with a `resource`, both addressed by `basePath` (§5.5).

### Out of scope (v1, named to prevent creep)
- Knative semantics: scale-to-zero, cold starts, concurrency, revisions and traffic.
- `spec.volumes`, `serviceAccountName` and workload identity. These are reported as **not emulated** at startup. Use local credentials.
- `spec.backend.type=Service` functions, except through `--fn <name>=url:…`.
- The per-function ingress NetworkPolicy (#333).
- Bindings (KV/SQL/objects/queues/cron). These are a later design. When they land, `kdex dev` is where their local emulation goes.
- Building or pushing images, and deploying (`kdex deploy`, a later spec).

## 3. CLI shape

```
kdex dev
  --crs <dir>                       # required; KDexHost, KDexFunction(s), pages, Secrets, roles…
  --host <name>                     # required if --crs holds >1 KDexHost
  --addr :8080                      # the local host's address; also its ISSUER
  --fn <name>=<dir>                 # repeatable; run function <name> from source in <dir>
  --fn <name>=url:<http://…>        # repeatable; attach an already-running function
  --config <path>                   # optional kdex-dev.yaml (flags win)
  # everything `kdex preview` accepts (--theme, --app, --missing-app) also applies
```

`kdex-dev.yaml` mirrors the flags. It adds a per-function `run:` for runtimes without a built-in driver (§5.3):

```yaml
host: knowdrive
functions:
  tenancy-service:   { dir: functions/tenancy-service }        # Go: built-in driver
  billing:           { dir: functions/billing, run: "npm run dev" }
  search:            { url: "http://127.0.0.1:9000" }          # attached
```

On startup `kdex dev` prints:
- the host URL;
- the local users (subject and roles);
- each function's state and URL;
- what is **not** emulated for the CRs it loaded (§7);
- the dev OAuth client's id and secret;
- a ready-to-paste `curl` that gets a token with the password grant and calls the first function.

## 4. Architecture

```
            ┌───────────────────────── kdex dev (one process) ─────────────────────────┐
  browser / │  CR loader ─▶ fake client ◀── reconcilers (preview foundation)           │
  curl ────▶│                   │                                                     │
            │                   ▼                                                     │
            │   HostHandler (UNCHANGED): mux, auth, gate+binding, FAT mint, proxy ────┼──▶ function process
            │     cache: InMemoryCacheManager   keys: LoadOrGenerateKeyPair           │    (AUDIENCE = its URL,
            │                   ▲                                                     │     JWKS_URL → this host)
            │   fnrunner ───────┘ writes KDexFunction.status {State: Ready, URL}      │
            │     ├─ codegen (fngogen local pipeline, library) on spec.api change     │
            │     ├─ build + start/restart on source change                           │
            │     └─ watchers (fsnotify, debounced)                                   │
            └─────────────────────────────────────────────────────────────────────────┘
```

**The key observation: the host code runs unchanged.**
- The host mounts every non-`internal` function whose `status.state` is `Ready` (`internal/host/host.go`).
- The proxy targets `status.url` and mints the FAT with `aud = status.url` (`internal/host/proxy.go`, `fatAudienceFor`).
- So if the function process gets `AUDIENCE = status.url`, routing, the gate, binding, `claimMappings`, FAT minting, the PASETO bridge and token exchange all work with **no dev-mode branches in host code**.
- `kdex dev` only has to replace the KDexFunction reconciler (build, deploy and observe) with a local runner that writes the same status the deployer and observer would.

This is the main difference from `preview`. `preview` stubs the proxy, openapi, login and apitoken routes. `kdex dev` registers them for real.

`kdex dev` does not use `KDexHost.spec.devMode`. That field enabled the Request Sniffer, which is deprecated and removed in the next minor (#335). `kdex dev` is a mode of the CLI, not of the host, so #335 is free to deprecate the field. The Sniffer's removal leaves `DesignMiddleware`'s compression duty in place; `kdex dev` relies on that like any host.

### 4.1 Host services, locally
| Concern | Cluster | `kdex dev` |
|---|---|---|
| Session/caps/grant cache | Valkey | `cache.NewCacheManager("", …)`, the existing in-memory manager |
| Signing keys (JWT, PASETO) | `jwt-keys` Secret | Same loader. With no Secret in `--crs`, `LoadOrGenerateKeyPair` generates one per run |
| Identities | OIDC / LDAP / `subject` Secrets / http-lookup | `subject` Secrets in `--crs` (`sub`, `email`, `password`, other keys become claims) plus KDexRoleBinding. An `oidc-client` Secret in `--crs` enables real OIDC if the developer wants it |
| `ISSUER` | `<scheme>://<domains[0]>` | `http://localhost<addr>`. The loaded KDexHost's `routing` is overridden in memory and never written back |
| Token endpoint | `/-/token` | Same. The password grant gives `curl` a token with no browser. It needs an OAuth client, so `kdex dev` provisions an ephemeral dev client (an `auth-client` Secret in the fake client) unless `--crs` defines one, and prints its id and secret |

### 4.2 Why reuse the in-process host instead of a purpose-built emulator
An emulator would be a third implementation of the gate, binding, FAT projection and token exchange, after host-manager and the generators. The FUNCTION_CONTRACT work found that two copies of the one-off document builder had already drifted. Running the real `HostHandler` makes local behaviour equal cluster behaviour by construction. The cost is that `kdex dev` lives in host-manager's tree and inherits its dependencies, which the CLI spec already accepts for `preview`.

## 5. The function runner (`internal/preview/fnrunner`)

The KDexFunction reconciler is registered in **no-op mode**, as `preview` already plans (2026-05-19 §6). The runner owns every function in `--crs`.

### 5.1 Per-function state machine
| Mapping | Behaviour | `status` written |
|---|---|---|
| `--fn name=<dir>` | Codegen if needed, then build, start on a free port, wait for TCP accept | `Pending` → `Ready`, `url=http://127.0.0.1:<port>` |
| `--fn name=url:<u>` | Probe `u`, print the env the process must have (§5.2) | `Ready`, `url=<u>` |
| unmapped | Not run | `Pending`, Detail `not running locally: map it with --fn`. As in the cluster, a non-Ready function is not mounted, so its paths 404; the startup banner lists it |
| build/start failure | Previous process keeps serving if there is one; error printed and sent to the browser overlay | unchanged if a previous process exists, else `Pending` with Detail = the error |

**Zero-downtime swap.**
1. Start the new process on a **new** port.
2. When it accepts connections, update `status.url`. The host re-mounts on the status change, exactly as it does for a new Knative URL: `functionHostWatchPredicate` passes `Status.URL` changes through to the host reconcile (kdex-tech/host-manager#116).
3. Stop the old process with `SIGTERM`, honouring `SHUTDOWN_GRACE_SECONDS`.

Because the audience is the URL, the new process's `AUDIENCE` and the FATs minted for it change together. A request in flight to the old process carries a FAT for the old audience, so it still verifies there. (One exception, for exchanges out of the old process, is in §11.)

### 5.2 Environment given to the process
This is exactly FUNCTION_CONTRACT §4, with local values:
- **`AUDIENCE`** = `status.url`.
- **`ISSUER`** = the local host URL.
- **`JWKS_URL`** = `<host>/.well-known/jwks.json`.
- **`FUNCTION_BASEPATH`** = `spec.api.basePath`. A secured generated function refuses to start without it, because its function grant is `functions:<basePath>:read` (FUNCTION_CONTRACT §6.2).
- **`PKS_URL` / `PASETO_TOKEN_PREFIX`**, as the deployer injects them. Generated functions no longer read them, but the env matches the cluster's.
- **`FUNCTION_*`** identity.
- **`PORT`** = the allocated port.
- **`spec.env`**, resolved against Secrets and ConfigMaps in the fake client. An unresolved `secretKeyRef` fails the start, naming the missing key. It is never silently empty.

For `url:` mode the runner prints this block as `export …` lines, since the developer starts that process.

The host is up before any function starts, so a generated function finds the JWKS at once. It would answer 503 to token-bearing calls until it loads it anyway (FUNCTION_CONTRACT §3), so a function attached before the host is ready recovers on its own.

### 5.3 Drivers
- **Go (built in).** Detected by `go.mod` plus `cmd/` in `<dir>`. Build with `go build -o <tmp>/fn ./cmd`, run the binary, rebuild on `*.go` changes (debounced 250ms). Build errors go to the terminal and the overlay.
- **Custom.** `run:` in `kdex-dev.yaml` (e.g. `npm run dev`). The runner starts it with the §5.2 env and restarts it on `spec.api` or `spec.env` changes. Source watching is left to the command's own watcher (tsx, nodemon).
- **nodejs (later).** A built-in driver once fngen's nodejs backend lands (kdex-tech/fngogen#33 phase 3). That backend replaces fnnodejsgen, and it must pass the same conformance suite as Go.

### 5.4 Codegen on `spec.api` change
- **Trigger.** When a KDexFunction's `spec.api` changes in `--crs`, the runner renders the one-off document with `kdex.dev/crds/openapi` (`NewOneOffBuilder().BuildOneOff`, the same builder host-manager uses).
- **Generation.** The runner runs the `fngogen local` pipeline (kdex-tech/fngogen#17) in `<dir>`:
  - the prepare step (`core.PrepareSpecFile`): SSE raw handlers and the scheme rewrite;
  - ogen in-process, at the version fngogen pins;
  - `core.Build` → `golang.Render`.

  This is byte-identical to the in-cluster codegen Job. `cmd/custom*.go` is never overwritten, so an operation added or retyped in the spec becomes a **compile error** in the author's handler. That is the "stubs always map back to `spec.api`" guarantee, surfaced inside the dev loop.
- **Prerequisite.** That pipeline is `cmd/local.go` over fngen's `internal/core` and `internal/backend/*`, which `kdex` cannot import from another module. fngen must expose it as a public package (e.g. `github.com/kdex-tech/fngen/local`, taking a language) so `kdex` links it; the CLI spec requires no PATH-installed tools. The same package lets `kdex codegen <lang>` wrap fngen instead of re-implementing it (§9). It fits #33's own plan, where `fngen local` serves every backend.

### 5.5 Calling other functions
Handlers name a target by **`resource=<basePath>`**, never by URL (FUNCTION_CONTRACT §8). The host maps the `basePath` to the target's current `status.url`. So the same handler code works in the cluster and locally, across every local swap, with no extra environment variable.
- **Token exchange.** `POST /-/token` with `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` runs the real exchanger:
  - the target's function-grant check;
  - its `spec.tokenExchange.from` allowlist;
  - the refusal of `internal` targets and of attenuated FATs.
- **Direct calls.** `client_credentials` with a `resource` work against a confidential client defined in `--crs`, internal targets included.

## 6. Using it

```sh
kdex dev --crs k8s/dev --fn tenancy-service=functions/tenancy-service
# → host on http://localhost:8080, users: alice (admin), bob (viewer)
# → tenancy-service Ready at http://127.0.0.1:41733 (Go, watching)

TOKEN=$(curl -s localhost:8080/-/token -u kdex-dev:<printed-secret> \
  -d grant_type=password -d username=alice -d password=dev | jq -r .access_token)
curl -H "Authorization: Bearer $TOKEN" localhost:8080/api/v1/tenancy/stores/s1
```

Editing `functions/tenancy-service/cmd/custom.go` rebuilds and swaps. Editing the KDexFunction YAML regenerates `api/` and `cmd/{main,default}.go`, then rebuilds. Calling as `bob` exercises the host's real denial contract: the gate checks the function grant and the operation's requirements before proxying. The function's own 403 `{"error_message":"forbidden"}` is reachable on the paths that skip the gate, so it can be exercised locally with an exchanged or `client_credentials` token (§5.5).

## 7. Fidelity

| Behaviour | Local | Notes |
|---|---|---|
| Routing by `basePath`, path not stripped | **real** | host mux + proxy |
| Entitlement gate, `x-entitlement-binding`, denial contract | **real** | |
| `claimMappings` (host + function), FAT projection | **real** | |
| PASETO API tokens, PAT bridge | **real** | `/-/apitokens/mint` works locally |
| Token exchange (`/-/token`, RFC 8693), `tokenExchange.from`, the target function-grant check | **real** | targets named by `basePath` (§5.5); see §11 for a swap edge case |
| `client_credentials` with `resource` | **real** | needs a confidential client in `--crs` |
| `internal: true` | **real** | not mounted on the host and never an exchange target; reachable at its local URL with a `client_credentials` token |
| Undeclared path (404) / method (405) under `basePath` | **real** | |
| Pages/themes/apps composition | **real** | the `preview` foundation |
| Knative scaling, cold start, revisions | absent | |
| Volumes, service account / workload identity | absent | reported at startup per function |
| Per-function NetworkPolicy (#333), cross-namespace Service backends | absent | |

## 8. Changes required

| Repo | Change |
|---|---|
| host-manager | `internal/preview/fnrunner` (new). `kdex dev` subcommand. Function routes registered rather than stubbed when running under `dev`. KDexFunction reconciler no-op mode (already planned for `preview`). In-memory cache and generated keys wired for the dev manager. |
| fngogen / fngen | Land `fngogen local` (kdex-tech/fngogen#17), then expose its pipeline as a public, language-aware package; keep the CLI as a thin wrapper. |
| kdex-crds | None. `kdex.dev/crds/openapi` (kdex-tech/kdex-crds#28) already provides the shared one-off builder. (#335's deprecation of `spec.devMode` is unrelated: `kdex dev` does not use it.) |

## 9. Effect on the unified CLI plan

- **Phase 0(b) (ogen-as-library spike) is answered.** `fngogen local` (kdex-tech/fngogen#17) drives fngogen's pinned ogen (v1.27.0) in-process, and its output is byte-identical to the in-cluster codegen Job's on the oauth2, SSE, optional-auth and placeholder-binding fixtures.
- **Don't re-implement codegen in `kdex`.** The CLI spec plans `kdex codegen go` as a fresh port with a parity harness (§5, §8). Since then fngogen has become the single generator for every language (fngen, #33), with a shared core and an HTTP conformance suite. Recommended instead: `kdex codegen <lang>` calls fngen's public local package. Parity then holds by construction, a new language arrives as an fngen backend, and the CLI spec's "cluster cutover" phase disappears. This is a proposal for the CLI spec's owners, not a decision made here.
- **Ordering.** `kdex dev` builds on the preview MVP (CLI phases 0–2). Insert it as phases 2a–2d below, ahead of preview kustomize and config (CLI phase 4). Function iteration is the larger velocity win.

## 10. Phasing

| Phase | Scope | Exit criterion |
|---|---|---|
| **2a. Real host routes + attach** | Register the function routes for real under `dev`. In-memory cache, generated keys, `subject` users. `--fn name=url:` only. | A hand-started fngogen function, given the printed env, serves a gated operation through `localhost:8080` with a password-grant token. A user without the entitlement gets the cluster's denial. |
| **2b. Go runner** | Build, start, swap, rebuild on `*.go` change. | Saving `custom.go` serves the new behaviour in under 2s, with no failed requests during the swap. |
| **2c. Codegen on spec change** | fngen's public local package. Regenerate on `spec.api` edit. | Adding an operation in the CR produces a compile error in `custom.go` naming the missing method; implementing it serves it. |
| **2d. Custom `run:`, then nodejs** | Generic driver for other runtimes; a built-in nodejs driver once fngen's nodejs backend lands. | A function generated by fngen's nodejs backend runs and passes the same gated `curl` as 2a. |

## 11. Open questions

- **Exchanges out of a process being swapped out.** A target with `spec.tokenExchange.from` identifies the calling function by its FAT's **audience**, which locally is the loopback URL. After a swap flips `status.url`, the old process's FATs carry an audience that no longer names the function, so its in-flight exchanges into an allowlisted target are refused. Targets without `from` are unaffected. Options:
  - accept it (the window is the old process's drain);
  - keep the port stable per function and swap processes behind it (2b would need a local front proxy).

  Decide in 2b.
- **Status writes under the fake client.** The runner writes `status`, which the host's watch picks up. The preview phase-0 spike must confirm the status subresource behaves under the fake client, as it does for the other reconcilers.
- **Shared `--crs` with the cluster.** Teams keep CRs in `k8s/<env>/`. Overriding `routing` in memory is enough for the host. KDexFunction `origin` (git source, image) is ignored locally. Confirm no other field makes a cluster CR unusable as-is.
- **Drafting `spec.api`.** The Request Sniffer was KDex's only aid for drafting `spec.api` from example requests, and it is being removed (#335). `kdex dev` does not replace it. A `kdex init` that scaffolds a KDexFunction CR with a starter `spec.api` (bearer alternatives, the function grant, `x-entitlement-binding` examples) belongs in the CLI's setup work, not here.

Resolved since the first draft:
- **Token exchange target audience.** Handlers name the target by `resource=<basePath>`, which the host maps to its current address (#332), so loopback URLs changing on every swap don't matter and no `FUNCTION_AUDIENCE_<NAME>` variable is needed (§5.5).
- **Conformance checks.** A `kdex dev --check` mode is unnecessary. fngogen's HTTP conformance suite already probes every generator backend with the contract's cases (FUNCTION_CONTRACT §11).
