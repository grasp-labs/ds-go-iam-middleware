# ds-go-iam-middleware

![Build](https://github.com/grasp-labs/ds-go-iam-middleware/actions/workflows/ci.yml/badge.svg)
[![Go Report Card](https://goreportcard.com/badge/github.com/grasp-labs/ds-go-iam-middleware)](https://goreportcard.com/report/github.com/grasp-labs/ds-go-iam-middleware)
[![codecov](https://codecov.io/gh/grasp-labs/ds-go-iam-middleware/branch/main/graph/badge.svg)](https://codecov.io/gh/grasp-labs/ds-go-iam-middleware)
[![GitHub release](https://img.shields.io/github/v/release/grasp-labs/ds-go-iam-middleware)](https://github.com/grasp-labs/ds-go-iam-middleware/releases)
![License](https://img.shields.io/github/license/grasp-labs/ds-go-iam-middleware?cacheSeconds=60)

Echo middleware that authorizes requests against the IAM service.

Policy semantics live in [ds-go-policy](https://github.com/grasp-labs/ds-go-policy). This module resolves the principal, fetches and caches their policies, and exposes the decision to handlers through `context.Context`.

## Wiring

```go
import (
    "github.com/grasp-labs/ds-go-echo-middleware/v4/middleware/exchange"
    "github.com/grasp-labs/ds-go-echo-middleware/v4/middleware/exchange/awsidentity"
    "github.com/grasp-labs/ds-go-iam-middleware/v2/adapter/principal"
    "github.com/grasp-labs/ds-go-iam-middleware/v2/iam"
)

idp, err := exchange.New(cfg.Issuer(), cfg.ClientID(), awsidentity.Assertion(awsCfg), nil)
if err != nil {
    return err
}
fetcher, err := iam.NewHTTPFetcher(cfg.IAMURL(), func(ctx context.Context, auth string) (string, error) {
    return idp.Authorization(ctx, auth, cfg.IAMResourceID())
}, nil)
if err != nil {
    return err // no IAM URL, or no credential: the service does not start
}
authz, err := iam.New(iam.Config{
    Fetcher:         fetcher,
    Cache:           app.Cache,       // your *bigcache.BigCache
    CacheLifeWindow: cacheLifeWindow, // the LifeWindow app.Cache was built with
    Principal:       principal.ResolvePrincipal,
})
if err != nil {
    return err
}
e.Use(authz.Handler())
```

### From v1

v1 keeps working for a service that has not moved; v2 is imported as `github.com/grasp-labs/ds-go-iam-middleware/v2` and needs ds-go-echo-middleware v4.

| v1 | v2 |
| -- | -- |
| `&iam.HTTPFetcher{BaseURL: …}`, which passed the caller's own token on to IAM when it had no `Credential`, and for an app | `iam.NewHTTPFetcher(url, credential, client)`, which fails without a credential and exchanges every caller's token |
| `Evict`, `EvictVersion` | `Invalidate(tenantID)`, `InvalidateAll()`, and `adapter/events` |
| `iam.KindApp` | gone: an app is no exception |
| `principal.ResolvePrincipal` read ds-go-echo-middleware v3's principal | reads v4's only |

`Principal` is `func(context.Context) (iam.Principal, error)` — read the ID and tenant from whatever your auth middleware already put in the context. This package never validates credentials.

An agent (`Kind == iam.KindAgent`) must carry its run's `Accountable` principal and `Version`, or it is refused as `ErrNoPrincipal`. Its own set is bound to that version and cached apart from every other version's. Its accountable's set is cached for that agent alone: IAM answers for each agent, and may refuse one. It is held to both policy sets: `Decide` returns the stricter outcome of the two (deny over ask over allow), and `Constrain` returns their intersection (`engine.Intersect`). An intersection the engine cannot express exactly fails with `ErrPolicyNotEnforceable` instead of widening.

`ServiceID` is an optional opt-in: set it in `Config` (e.g. `ServiceID: "file"`) and compilation keeps actions for this service or `*`, while `Constrain` keeps allow and deny resource patterns for this service or `*`. The file service compiles `file:getFile` but drops `state:getJobs`. It sits above the fetcher seam, so it works for either policy source; left unset, the whole set is unchanged.

`CacheLifeWindow` is required and must be at least `MaxStale` (default 30m). Serving through an IAM outage reads cache entries up to `MaxStale` old, and a cache that evicts sooner would silently shorten that tolerance to its own window — so `New` refuses the mismatch at startup instead. Pass the same constant your cache was built from; if your API's cache keeps the common 10-minute window, either raise it to 30m or set `MaxStale` to 10m deliberately.

`Handler` captures the request's `Authorization` header. The token in it names this service, and `NewHTTPFetcher` does not pass it on: when the principal's policies are fetched, the fetcher's credential exchanges it for one addressed to the IAM API (RFC 8693), with the service's `act` grant, so the IAM API's own tenant scoping applies. This holds for a user, an app and an agent alike. A credential error whose `TokenRejected()` returns true is `ErrTokenRejected`; any other is an outage, served from cache within `MaxStale`.

With [ds-go-echo-middleware](https://github.com/grasp-labs/ds-go-echo-middleware) v4, use `principal.ResolvePrincipal` as shown above. It reads the normalized identity from standard `context.Context` through `requestctx.GetPrincipal`, preserves the subject verbatim, and converts the tenant UUID to a string. A missing identity, empty subject, or zero tenant returns `iam.ErrNoPrincipal`. It reads only the normalized principal; legacy claims alone do not satisfy it.

The adapter does not authenticate requests or fetch policies. Order the stack accordingly: request id, authentication, then `authz.Handler()`. Services using another authentication implementation can continue supplying their own `Config.Principal` callback.

## Handlers

```go
resource, err := crn.Build(tenantID, ownerID, "file", "", "file", path)
if err != nil {
    return httperror.BadRequest(err)
}

d := iam.Decide(ctx, iam.Request{
    Action:   "file:getFile",
    Resource: resource,
    Context:  map[string]string{"owner_id": ownerID},
})

switch {
case errors.Is(d.Err, iam.ErrNoPrincipal), errors.Is(d.Err, iam.ErrTokenRejected):
    return httperror.Unauthorized()
case errors.Is(d.Err, iam.ErrNoMiddleware), errors.Is(d.Err, iam.ErrPrincipalRejected):
    return httperror.Internal(d.Err)
case d.Err != nil:
    return httperror.Unavailable(d.Err)
case !d.Allowed:
    return httperror.Forbidden(d.Reason) // matched Sid, or "implicit deny"
}
```

`Decide` returns no error, so no error path can be mistaken for permission.

An `ask` statement on an allowed request gives `d.Ask`: the request may run only after a person approves it. `Allowed` is then false, so the switch above refuses it. A handler that can wait for approval checks `d.Ask` before `!d.Allowed`.

`Decide` keeps no approval state, so it answers `Ask` again after a person approves. A resumed call runs `Decide` again: a deny refuses it, and an ask runs only with an approval the service has matched to the same principal, action, resource and request. Package `approval` does that.

## Approvals

Package `approval` is what a service does when a rule says ask. ds-config keeps the asks, their answers and the consents, and every request to it is made as the caller, with the `Authorization` header `Handler` captured (`iam.Authorization`).

```go
gate := approval.New(configURL, httpClient) // once

admission, err := gate.Admit(ctx,
    approval.Question{Action: "tools:invokeTool", Resources: crns, Context: attrs, ConsentKey: "tools:consent"},
    approval.Call{Tool: tool, Paths: paths, InputArgs: approval.Shown(schema, input), ParametersHash: approval.Hash(input)},
    session, // the conversation, as the caller sent it
    ref,     // the approval the call is repeated under, as the caller sent it
)
var required *approval.Required
switch {
case errors.As(err, &required):
    // Nothing ran. Answer with required.ID and required.Consentable.
case err != nil:
    // approval.ErrDenied, approval.ErrNoApproval, *approval.ConfigError, or iam's own.
}
ref, failure := run() // ref: what the call left behind, a job or a file
_ = admission.Settle(ctx, approval.Ending{ResultRef: ref, ErrorClass: class(failure), ErrorDetail: detail(failure)})
```

| The rules say | `Admit` |
|---|---|
| allow | admits the call. ds-config is not asked. |
| deny | `ErrDenied`. |
| ask, with `ref` | takes the one use approval `ref` holds for this tool and these arguments. ds-config refuses any other. A call with an `OperationKey` may be made again under both, as often as ds-config allows. `Settle` reports how the call ended. |
| ask, covered by a consent | admits the call. |
| ask, repeated in the same conversation once approved | takes the approval's one use, as with `ref`. |
| ask | records the ask and returns `*Required`. |

A consent skips the question only when the rule lets it: the ask must stop applying once `ConsentKey` reads `given`.

```json
{"effect": "ask", "actions": ["tools:invokeTool"], "resources": ["crn:aic:*:tools:*:send:**"],
 "conditions": {"StringNotEquals": {"tools:consent": "given"}}}
```

An ask without that condition is asked every time, and costs no consent lookup. A consent that was found is reused for as long as ds-config's `Cache-Control` allows; one that was not is looked up again on the next call.

`AdmitAll` decides several calls together and records one ask for the calls that wait and address the same thing, so every ask has people who may answer it. `Decide` answers allow, ask or deny without asking ds-config.

## List endpoints

A list or search has no concrete resource to point `Decide` at, and looping it over rows checks only what the query already returned. `Constrain` is the list-shaped half: it reduces the policy set to the allow/deny patterns that survive for the action, and an adapter from ds-go-policy turns them into a filter the storage layer enforces.

```go
import "github.com/grasp-labs/ds-go-policy/adapter/sqlfilter"

cons, err := iam.Constrain(ctx, "file:listFiles", nil)
if err != nil {
    return mapIAMError(err) // same buckets as a Decide error; do not run the query
}

where, args, err := sqlfilter.Where(cons, sqlfilter.Mapping{
    Tenant:     "tenant_id",
    Type:       "type",
    Resource:   sqlfilter.ResourceColumn{Path: "path"},
    Conditions: map[string]string{"status": "status"}, // row attribute -> column
})
if err != nil {
    return httperror.Internal(err) // pattern the adapter cannot express: fail closed
}

db.Where(where, args...).Find(&files)
```

Unlike `Decide`, `Constrain` returns an error — a filter has no fail-closed zero value, and an unresolved policy set must abort the query rather than return an empty (or worse, unfiltered) result. Point checks and list filters share one matcher in ds-go-policy, so they can never disagree.

`Constrain` ignores `ask` statements. An action that may need approval must be checked with `Decide`, never scoped through `Constrain` alone.

The buckets matter more than the sentinels. A request that could not be decided must not read as a denial: `403` says "you may not", `503` says "we could not tell", and a caller retrying the first forever is a bug you will not see in the logs.

| Error | Status | Meaning |
|---|---|---|
| `ErrAccessDenied` | 403 | The guard or converter refused access, or IAM refuses the principal (`Constrain`; `Decide` reports it as a denial). |
| `ErrPolicyNotEnforceable` | — | A resolved policy has constraints the service cannot safely enforce. Independent of `ErrAccessDenied`. |
| `ErrNoPrincipal` | 401 | The request was never identified. |
| `ErrTokenRejected` | 401 | The IdP would not exchange the caller's token, or IAM refused the exchanged one — usually expired since our own auth check. |
| `ErrNoMiddleware` | 500 | `Decide` ran on a route that skipped `Handler`. A wiring bug. |
| `ErrPrincipalRejected` | 500 | IAM will not accept the principal id. Permanent; retrying cannot fix it. |
| `ErrPolicySourceUnavailable` | 503 | Transport failure, `429`, or `5xx` — and no cached set young enough to serve stale. |
| `ErrPolicySetMismatch` | 503 | IAM answered with another principal's set. |
| `ErrPolicyResolution` | 503 fallback | `Decide` and `Constrain` wrap policy fetch, decode, and compile failures. Check the specific errors above first; causes remain available through `errors.Is` and `errors.As`. |

## Declarative guards

`Guard[Result]` binds an action to point checks and a service-owned converter.
`Require(ctx, req)` calls `Decide` with the guard's action, preserving other request
fields. It returns `nil` for an allow, wraps `ErrAccessDenied` for a denial or an
ask, and returns decision errors unchanged. It does not use `Convert`.

`Constrain(ctx)` calls `Constrain` with no request attributes, then passes the
complete constraints to `Convert`.
The converter enforces the allow/deny patterns and produces the service's query
scope or other result, including when no allow matches.

Services can supply their own converters and specialize the guard in their
`authz` package with `type Guard = iam.Guard[repo.Scope]`.

Set `Action` and, for `Constrain`, a non-nil `Convert`. Do not modify shared
guards. A policy resolution failure skips conversion and returns the result's
zero value and the error from `Constrain`. Converter results and errors pass
through unchanged. Use `Constrain` directly when request attributes are needed; keep
checks on proposed write values and service-specific tracing in the service.

## GORM scopes

`adapter/gormscope` provides the shared SQL-to-GORM converter. The service owns
the `sqlfilter.Mapping`, including its resource columns, condition allowlist, and
publication rules:

```go
import (
    "github.com/grasp-labs/ds-go-iam-middleware/v2/adapter/gormscope"
    "github.com/grasp-labs/ds-go-iam-middleware/v2/iam"
)

var listGuard = iam.Guard[gormscope.Scope]{
    Action:  "config:listDataset",
    Convert: gormscope.Via(datasetMapping),
}

scope, err := listGuard.Constrain(ctx)
if err != nil {
    return err // map errors.Is(err, iam.ErrAccessDenied) to 403
}
db.Scopes(scope).Find(&datasets)
```

`Scope` is an alias of `func(*gorm.DB) *gorm.DB`. Services can use the same alias
for their repository scopes. Apply the scope to counts and writes as well as
reads, alongside any additional service restrictions.

For a service that assembles its own predicate, `Bind` applies the completed SQL
to the supplied query:

```go
scope, err := gormscope.Bind(where, args...)
```

Check SQL generation errors before calling `Bind`. SQL must come from trusted
code; values go through the heterogeneous `args ...any`. Both helpers group the
predicate so additional filters cannot widen an `OR` grant. They return
`iam.ErrAccessDenied` for the closed clause identified by `sqlfilter.IsClosed`.
Empty SQL is rejected as invalid input, and translation errors pass through
unchanged. `Bind` does not parse or validate arbitrary SQL.

Custom converters and point-check wrappers can use the same `iam.ErrAccessDenied`
for permission denials. Policy-loading failures wrap `ErrPolicyResolution` and
their original cause. Ordinary `Decide` denials still have `Allowed: false` and
`Err: nil`.

For a create refused because a conditional or row-specific deny cannot be
evaluated, return `iam.ErrPolicyNotEnforceable`. Preserve diagnostic causes with
`errors.Join`.

## How it works

Two cache layers. `Cache` (bigcache) holds raw policy JSON, keyed by principal. An in-process map holds `*engine.Compiled`, keyed by a content hash of the response. The second layer is not an optimisation: `Cache` stores bytes, so without it every cache *hit* would re-run `Unmarshal` and `engine.Compile`. The hash rather than the `ETag` is deliberate — that map is shared by every principal in the process, and equal bytes are safe to share where equal validators would not be.

Lazy. `Handler` does no I/O. Policies load on the first `Decide` or `Constrain`, so routes that authorize nothing cost nothing and survive an IAM outage.

Deduplicated. Cold lookups for the same principal collapse via `singleflight`, detached from the request so a client disconnect cannot cancel a fetch others are waiting on.

Fail closed. No principal, a token IAM refuses, IAM unreachable, policies that will not compile — all give `Allowed: false` with `Err` set. There is no configuration that turns an unresolved policy set into an allow.

Fail static. When the IAM service is unreachable, a set fetched less than `MaxStale` ago (default 30m) keeps answering: availability degrades before correctness does, and only for principals who already held a set. A failed revalidation starts a short cooldown so an outage costs one fetch round trip per principal per cooldown, not one per request. Past `MaxStale` the outage surfaces as `ErrPolicySourceUnavailable` — a `503`, not a `403`. A `401` or `422` from IAM, or its refusal of the principal, is an answer about the caller, never papered over with a stale set.

Refused. IAM refuses a principal with a `403` whose `code` is `principal_refused` (`iam.CodePrincipalRefused`): an agent that is suspended, or not held to the accountable its run names. That is a denial, and what was cached for the principal is dropped, so no later outage brings it back. Any other `403` is not IAM's answer about the principal — a firewall in front of it, a set the caller may not read — and is an outage like a `5xx`.

Checked. The policy set echoes the principal it belongs to, and a set naming anyone else is refused rather than compiled.

Told of changes. `Invalidate(tenantID)` puts every set cached for a tenant out of date, and `InvalidateAll()` every tenant's. A set that is out of date is revalidated before it answers again (an unchanged one costs a `304`), and it is never served through an outage. `adapter/events` calls them from ds-iam's change events:

```go
events.Apply(authz, event) // event: a models.EventJson read from ds-iam's resource-changed topic
```

Each process caches on its own, so each must read every event: give the consumer a group of the process's own. An event that is lost or late costs no more than the `TTL`.

Revocation lag is the time an event takes to arrive, and at most `TTL` (default 60s), while IAM is reachable. During an outage it can grow to `MaxStale` for a principal whose set was already cached and that no event has put out of date — the price of staying up.

## Testing handlers

```go
ctx, err := iam.NewTestContext(context.Background(),
    iam.Principal{ID: "user-1", TenantID: tenantID}, policyJSON)
```

## License

Apache 2.0
