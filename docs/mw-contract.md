# IAM Middleware Contract

## Introduction

IAM Middleware is a shared Go library that every API service embeds to enforce
access. It is the request-time half of the authorization model: the IAM API
owns the records ([`contract.md`](contract.md)), `ds-go-policy` owns matching
and effect resolution ([`policy/iam-policy-contract.md`](policy/iam-policy-contract.md)),
and the middleware owns **resolving the caller's policy set, keeping it fresh,
and turning a decision into an HTTP verdict**. There is no standalone PDP
service: the policy set is fetched from the IAM API (or resolved in-process,
inside ds-iam itself — see [Data plane](#data-plane)), compiled once, cached
in process, and evaluated locally. The engine is a pure function of
`(policies, request)`, so a remote PDP could replace local evaluation later
without touching a single service call site.

The middleware sits after authentication and before the handler. It consumes
what is already in the request context — the verified `sub` and tenant — and
what only the service knows: the action, the resource CRN, and the context
attributes. It never verifies tokens, never builds CRNs, and never authors
policy. One library, one behavior, in every service.

## Surface

**The resolver middleware** runs on every protected route. It resolves the
principal and captures the caller's `Authorization` header in the request
context, for the fetcher to exchange. It does no I/O and makes no decision.

**`Decide`** is the point check, called in the handler at the moment the
resource CRN is known:

```go
decision := iam.Decide(ctx, iam.Request{
    Action:   "file:getFile",
    Resource: resourceCRN,
    Context:  map[string]string{"owner_id": ownerID},
})
if !decision.Allowed {
    return httperror.Forbidden(...)   // decision.Reason carries the matched sid or "implicit deny"
}
```

An `ask` statement on an allowed request sets `decision.Ask`: the request may
run only after a person approves it. `Allowed` is then false, so a handler that
does not handle approval refuses it.

`Decide` keeps no approval state, so it answers `Ask` again after a person
approves. A resumed call runs `Decide` again: a deny refuses it, and an ask runs
only with an approval the service has matched to the same principal, action,
resource and request.

**Package `approval`** is that match, shared by every service that can wait for
an answer. `Gate.Admit` decides a call and, on an ask, either takes the one use
of the approval the caller names or was given for the same call in the same
conversation, finds a consent that covers the call, or records the ask in
ds-config and returns `*Required`. It calls ds-config as the
caller, with the `Authorization` header the resolver captured
(`iam.Authorization`). It keeps no approval state: ds-config does.

**`Constrain`** is the list-shaped check: it returns the surviving allow/deny
patterns for an action, which a storage adapter (e.g. `sqlfilter`) turns into
a WHERE clause. Point checks and list filters share one matcher, so they can
never disagree. A list endpoint must never loop `Decide` over rows.

`Constrain` ignores `ask` statements. An action that may need approval must be
checked with `Decide`, never scoped through `Constrain` alone.

The first `Decide` or `Constrain` call loads the compiled policy set for
`(tenant, sub)` from cache or the policy source. Later checks in the same
request reuse that set. Routes that make no authorization checks do not load
policies.

An agent is held to two sets: the policy bound to its run's version, and its
run's accountable's. `Decide` returns the stricter outcome of the two (deny over
ask over allow) and `Constrain` returns their intersection. The accountable's
set is resolved and cached for that agent alone, so the policy source answers
for each agent and may refuse one.

**`Guard[Result]`** binds an `Action` to point checks and constraint conversion.
Its `Require(ctx, req)` method calls `Decide` with the guard's action, replacing
`req.Action` and preserving all other request fields. It returns `nil` for an
allow, wraps `iam.ErrAccessDenied` for a denial or an ask, and returns decision
errors unchanged. `Require` does not need a converter.

Its `Constrain(ctx)` method calls `Constrain` without request attributes, then
converts the complete constraints into a query scope or other result. The
converter enforces the allow/deny constraints, including when no allow matches.
Policy resolution failures skip conversion; converter results pass through unchanged.

**`adapter/principal`** reads the authenticated identity from standard
`context.Context` through `requestctx.GetPrincipal` and converts it to
`iam.Principal` for `Config.Principal`. It does not require an Echo context.

**`adapter/gormscope`** binds a SQL predicate to the supplied GORM query, keeping
the predicate grouped with other query restrictions. `Via(mapping)` translates
constraints through `sqlfilter.Where` and delegates to `Bind(sql, args...)`.
Services retain their mappings and custom predicate preparation. `Scope` is an
alias of `func(*gorm.DB) *gorm.DB`.

The adapter returns `iam.ErrAccessDenied` for a closed SQL filter. This shared
sentinel represents a permission denial and maps to 403; invalid input and SQL
translation failures remain separate errors. Custom converters can return the
same sentinel. It does not change `Decide`, which reports ordinary denials as
`Allowed: false` with no error.

## Data plane

The middleware never talks to storage directly; it resolves policy sets
through one small seam:

```go
// PolicyFetcher returns the engine documents in force for (tenant, principal),
// plus a strong tag over the set. When the offered etag still matches, the
// source answers NotModified: no documents, no recompile.
type PolicyFetcher interface {
    FetchPolicies(ctx context.Context, tenantID, principalID, authorization, etag string) (FetchResult, error)
}
```

Everything above the seam — cache, ages, compile, `Decide`, `Constrain` — is
fetcher-agnostic. Two implementations exist, and choosing one is the only
per-service wiring difference.

**The HTTP fetcher** is the default, used by every service except ds-iam. It
reads exactly one IAM endpoint:

```text
GET {iam}/principal/{principal_id}/policies/
```

`principal_id` is the token `sub`, verbatim. The IAM API resolves the grant
path — active memberships → active groups → bindings → active policies,
tenant-owned or managed public — and returns ready-to-compile engine documents
(`id`, `version`, `statements`). The middleware performs no joins and no
placeholder handling: the reserved `aic` tenant token is matched natively by
the engine at evaluation time.

The response carries a strong `ETag` over the set's policy ids and
modification times; revalidation is `If-None-Match`, and a `304` costs no body
and no recompile. An empty set is a valid answer (`200`, `policies: []`) and
is cached like any other — absence of grants is default-deny, not an error.
The caller's own token names the service and is not passed on. The fetcher's
credential, which is required, exchanges it for a token addressed to the IAM
API (RFC 8693): the same subject, with the service in `act`. The IAM API's
tenant scoping then applies unchanged; the `tenantID` argument is unused,
because the token already scopes the tenant. This is the same for a user, an
app and an agent.

A service still on v1 of this module passes the caller's own token on instead,
which the IAM API accepts from a user or an app while it is served on the old
domain.

**The in-process fetcher** exists because ds-iam enforces access with the same
middleware, and the service calling itself over HTTPS would be a needless hop
and a circular dependency — an overload would degrade resolution, which would
add load. ds-iam owns the tables and already owns the resolution logic, so its
fetcher is a thin adapter over `PrincipalService.EffectivePolicies` — the same
code path the HTTP endpoint serves, so the two fetchers cannot disagree on
what a principal's set is. It resolves from `tenantID` directly and ignores
`authorization`; the tag is computed with the same id + modified-time hash the
endpoint uses for its `ETag`. Nothing else changes: the compiled set is still
cached with the same ages, because the cost being amortized is
`engine.Compile`, not the fetch.

## Cache

A policy set is slow-changing data read on every request, and the expensive
step is `engine.Compile` — parsing CRN patterns and validating condition
operators — not the fetch. The cache therefore holds the **compiled** set,
keyed by `(tenant, principal)`, with the `ETag` and a fetch timestamp. A
compiled set is a Go object graph; this tier does not move out of process, and
two service replicas simply cache independently.

Each entry has two ages:

- **TTL** (order of minutes): past it, the entry must be revalidated against
  the policy source before use. An unchanged set (`304`, or a matching tag)
  resets the clock without a recompile.
- **Max-stale** (order of tens of minutes): the hard bound. Past it, the entry
  is unusable even if the policy source is down.

Within the TTL every request is a pure cache hit, so the correctness property
— **revocation lag** — is bounded by the TTL. A grant that appears late is
harmless; a revoked grant that survives is not, which is why the TTL is short.

**Change events** shorten the lag to the time an event takes to arrive. ds-iam
publishes every change to a member, group, binding, agent or policy, and
`adapter/events.Apply` turns one into `Invalidate(tenant)`, or
`InvalidateAll()` for a policy, which the platform may have published to every
tenant. Invalidation is by tenant and never narrower: which principals a
change reaches is ds-iam's to know. A set put out of date is kept only to be
revalidated — an unchanged one costs a `304` — and answers nothing until the
source has confirmed it, an outage included. Replicas cache independently, so
each reads the topic with a consumer group of its own. Events are published
best effort, which is why the TTL stays: it bounds what a lost event costs.

Compilation takes an optional `ServiceID`. When set, the set is narrowed at
compile — after the fetch, above the fetcher seam, so it applies to either
source — to the statements this service can act on: each statement keeps only
its actions scoped to that service (`file` keeps `file:getFile` and `file:*`) or
unscoped (`*`), and statements — then policies — left with no action are
dropped. The file service compiles `file:getFile` but never `state:getJobs`. A
service only ever decides its own actions, so a dropped one could never have
matched a request; this trims the compiled set without changing a verdict. It is
a consumer concern, not a source one, so it lives with `Compile` and the raw
cache still holds the source's exact bytes and `ETag`. `Constrain` applies the
same boundary to allow and deny resource patterns, retaining the configured
service and `*`. Left unset, the whole set is unchanged.

## Failure policy

Decisions fail closed; availability degrades before correctness does.

| Situation | Behavior |
|---|---|
| Set resolved, statement denies or nothing matches | `403`, reason logged (`sid` and policy id, or implicit deny) |
| Set resolved, an allow and an ask match and no deny does | `Decision.Ask`, logged as `iam: ask` with the `sid` and policy id. The service waits for approval, or refuses with `403` |
| Set resolved, a conditional or row-specific deny cannot be evaluated for a create | Service returns `ErrPolicyNotEnforceable`; refusal details stay in logs |
| Policy source refuses the principal (`403` with `code: principal_refused`): an agent suspended, or not held to its run's accountable | `403`, and the cached set is dropped so no later outage serves it |
| Any other `403` on the way to the policy source: a firewall, or a set the caller may not read | An outage, as below: it is not the source's answer about the principal |
| The caller's token cannot be exchanged, or the policy source refuses the exchanged one (`401`) | `401` |
| Policy source unreachable, cached entry within max-stale and not put out of date by a change | Serve from stale cache; revalidation retries on a short cooldown |
| Policy source unreachable, no entry, past max-stale, or out of date | `503` — an outage, not a denial, and callers must be able to tell them apart |
| Policy set fails to compile | The whole set is refused (`503`) and logged loudly — excluding only the bad document could drop a `deny` and silently widen access. The IAM API's 422 validation makes this a should-never invariant, not a live path |

The middleware never fails open: there is no configuration that turns an
unresolved policy set into an allow.

Rollout risk is managed by environment, not by a mode switch: each service is
deployed against dev before prod, so enforcement is exercised end to end
before it guards production traffic.

## Configuration

| Key | Meaning | Default |
|---|---|---|
| `iam_base_url` | IAM API prefix, e.g. `https://…/api/iam/v1` (HTTP fetcher only) | — (required) |
| `credential` | Exchanges the caller's token for one addressed to the IAM API (HTTP fetcher only) | — (required) |
| `cache_life_window` | How long the service-owned cache retains entries (for bigcache, its `LifeWindow`); must be at least `cache_max_stale`, refused at startup otherwise | — (required) |
| `cache_ttl` | Revalidation age of a cached set | `60s` |
| `cache_max_stale` | Hard bound for serving when the policy source is unreachable | `30m` |
| `fetch_timeout` | Budget for one data-plane call | `3s` |

## Deviations from the governance draft

Two places where this contract deliberately departs from the governance
draft, with the reasoning on record:

- **No shadow mode.** Rollout risk is managed by environment: each service is
  deployed against dev before prod, so enforcement is exercised end to end
  before it guards production traffic. Denials are logged at `Info` with
  action and reason, which provides the observability shadow mode existed for.
- **Compile failure refuses the whole set.** The draft excludes the failing
  document; excluding a `deny` document would silently widen access — the one
  direction an authorization system must never fail. The IAM API's 422
  validation makes the case should-never either way, so the stricter behavior
  costs nothing.

## Ownership

| Concern | Owner |
|---|---|
| Token verification, `sub` and tenant in context | Auth middleware (upstream) |
| Building the canonical CRN and context attributes | The service, at the call site |
| Fetching, caching, and compiling the policy set | **IAM Middleware** |
| Matching and effect resolution (`Compile`, `Decide`, `Constrain`) | `ds-go-policy` |
| The records and the data-plane endpoint | IAM API |

The seam to remember: the service knows *what is being touched*, the
middleware knows *what the caller may touch*, and neither can do the other's
job.
