package iam

import (
	"context"
	"errors"
	"sync"

	"github.com/grasp-labs/ds-go-policy/crn"
	"github.com/grasp-labs/ds-go-policy/engine"
)

type Request struct {
	// Action is "{service}:{operationId}", e.g. "file:getFile".
	Action string

	// Resource is typed, not a string, so a handler cannot pass a wildcard
	// resource that would match a wildcard Allow. Build it with crn.Build.
	Resource crn.CRN

	// ResourcePublished reports that the row Resource names carries the
	// platform's publication marker, the single-resource counterpart of
	// sqlfilter.Mapping.Published. Publication is the grant, so an allow for the
	// action suffices and no pattern need name the row; without this a point read
	// would refuse a row the equivalent list returns.
	//
	// Set it from the stored row, never from client input.
	ResourcePublished bool

	// Context supplies request attributes that policy conditions test.
	Context map[string]string
}

type Decision struct {
	Allowed bool

	// Ask reports that the request may run only after a person approves it.
	// Allowed is then false, so a caller that does not handle approval refuses
	// the request.
	Ask bool

	// Reason is the matching statement's Sid, or "implicit deny".
	Reason string

	// PolicyID is the ID of the policy holding that statement, which a Sid
	// alone does not identify. Empty when no statement decided.
	PolicyID string

	// Err is set when no decision could be reached: no principal, the token
	// refused by IAM, IAM unreachable, policies that will not compile. Allowed
	// is then false. A principal IAM refuses is a decision, not an error: it
	// is denied, with Err nil.
	//
	// An unreachable policy source is an outage rather than a denial, so it
	// must not reach the caller as 403. The three buckets:
	//
	//	switch {
	//	case errors.Is(d.Err, iam.ErrNoPrincipal),
	//		errors.Is(d.Err, iam.ErrTokenRejected):
	//		return httperror.Unauthorized()
	//	case errors.Is(d.Err, iam.ErrNoMiddleware),
	//		errors.Is(d.Err, iam.ErrPrincipalRejected):
	//		return httperror.Internal(d.Err)
	//	case d.Err != nil:
	//		return httperror.Unavailable(d.Err)
	//	case !d.Allowed:
	//		return httperror.Forbidden(d.Reason)
	//	}
	Err error
}

// ctxKey is private, so nothing outside this package can forge the value.
type ctxKey struct{}

// holder is the per-request state Handler puts in the context. Policies load on
// the first Decide, so a route that authorizes nothing does no I/O and is
// unaffected by an IAM outage.
type holder struct {
	mw        *Middleware
	principal Principal
	err       error

	// authorization is the caller's Authorization header, which the fetcher
	// exchanges for a token of its own when their policies are fetched.
	authorization string

	mu          sync.Mutex
	set         *engine.Compiled
	accountable *engine.Compiled
}

// newContext resolves the principal and attaches the per-request state.
//
// Handler and NewTestContext both go through here, so a context built for a
// test behaves exactly like a served one. A missing principal is recorded
// rather than rejected, so this need not know which routes are public — it
// surfaces as ErrNoPrincipal from the first Decide.
//
// A principal without a tenant is refused the same way: the tenant scopes the
// cache key, so accepting an empty one would let two tenants' entries collide.
// So is an agent without an accountable principal, whose policies bound it, or
// without the version its own policy is bound to.
func (m *Middleware) newContext(ctx context.Context, authorization string) context.Context {
	h := &holder{mw: m, authorization: authorization}
	h.principal, h.err = m.cfg.Principal(ctx)
	p := h.principal
	if h.err == nil && (p.ID == "" || p.TenantID == "" || p.Kind == KindAgent && (p.Accountable == "" || p.Version < 1)) {
		h.err = ErrNoPrincipal
	}
	return context.WithValue(ctx, ctxKey{}, h)
}

// load returns the principal's policy set and, for an agent, the accountable
// principal's (nil otherwise).
func (h *holder) load(ctx context.Context) (set, accountable *engine.Compiled, err error) {
	if h.err != nil {
		return nil, nil, h.err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.principal
	agent := p.Kind == KindAgent
	if h.set == nil {
		own := subject{tenantID: p.TenantID, principalID: p.ID}
		if agent {
			own.version = p.Version
		}
		set, err := h.mw.load(ctx, own, h.authorization)
		if err != nil {
			return nil, nil, unresolved(err)
		}
		h.set = set
	}
	if agent && h.accountable == nil {
		held := subject{tenantID: p.TenantID, principalID: p.Accountable, agentID: p.ID}
		accountable, err := h.mw.load(ctx, held, h.authorization)
		if err != nil {
			return nil, nil, unresolved(err)
		}
		h.accountable = accountable
	}
	return h.set, h.accountable, nil
}

// unresolved marks a failure to load policies. The source refusing the
// principal is not one: it is a denial.
func unresolved(err error) error {
	if errors.Is(err, ErrAccessDenied) {
		return err
	}
	return errors.Join(ErrPolicyResolution, err)
}

// reasonRefused is the reason of a denial that no statement decided.
const reasonRefused = "principal refused"

// Decide answers one authorization question for the principal on ctx.
//
// It returns no error: every failure is a Decision with Allowed false, so no
// error path can be mistaken for permission.
func Decide(ctx context.Context, req Request) Decision {
	h, ok := ctx.Value(ctxKey{}).(*holder)
	if !ok {
		return Decision{Reason: ErrNoMiddleware.Error(), Err: ErrNoMiddleware}
	}

	set, accountable, err := h.load(ctx)
	if errors.Is(err, ErrAccessDenied) {
		h.mw.cfg.Logger.InfoContext(ctx, "iam: denied",
			"principal_id", h.principal.ID, "action", req.Action, "reason", reasonRefused, "error", err)
		return Decision{Reason: reasonRefused}
	}
	if err != nil {
		h.mw.cfg.Logger.ErrorContext(ctx, "iam: cannot authorize",
			"principal_id", h.principal.ID, "action", req.Action, "error", err)
		return Decision{Reason: err.Error(), Err: err}
	}

	// Tenant is required: it resolves the platform ("aic") token and confines every
	// pattern to the caller's tenant, exactly as it does for Constrain below. Omit
	// it and no pattern matches, so every decision is an implicit deny.
	r := engine.Request{
		Action:            req.Action,
		Resource:          req.Resource,
		ResourcePublished: req.ResourcePublished,
		Tenant:            h.principal.TenantID,
		Context:           req.Context,
	}
	d := set.Decide(r)
	// An agent is held to its accountable's set too, and the stricter outcome
	// wins. Its own deny is already the strictest.
	if accountable != nil && (d.Allowed || d.Ask) {
		if a := accountable.Decide(r); strictness(a) > strictness(d) {
			a.Reason = "accountable: " + a.Reason
			d = a
		}
	}
	// Info, not Debug: the deny rate is the signal watched during a rollout,
	// and it must be visible at a production log level. Volume is bounded by
	// the 403 rate, not the request rate. An ask is logged apart, so it does
	// not count as a denial.
	switch {
	case d.Ask:
		h.mw.cfg.Logger.InfoContext(ctx, "iam: ask",
			"principal_id", h.principal.ID, "action", req.Action, "reason", d.Reason, "policy_id", d.PolicyID)
	case !d.Allowed:
		h.mw.cfg.Logger.InfoContext(ctx, "iam: denied",
			"principal_id", h.principal.ID, "action", req.Action, "reason", d.Reason, "policy_id", d.PolicyID)
	}
	return Decision{Allowed: d.Allowed, Ask: d.Ask, Reason: d.Reason, PolicyID: d.PolicyID}
}

// strictness orders outcomes by how much they restrict: allow, ask, deny.
func strictness(d engine.Decision) int {
	switch {
	case d.Allowed:
		return 0
	case d.Ask:
		return 1
	}
	return 2
}

// Constrain is the list-shaped check: it reduces the principal's policy set to
// the allow/deny resource patterns that survive for action, for a storage
// adapter (e.g. ds-go-policy/adapter/sqlfilter) to turn into a query filter.
// Point checks and list filters share one matcher, so a list endpoint must
// never loop Decide over rows.
//
// attrs supplies the request attributes that are already known (the same kind
// of values Decide takes in Request.Context); a statement whose condition on
// such an attribute fails is dropped up front. Conditions on attributes that
// live on the rows themselves stay attached to the returned patterns for the
// adapter to translate.
//
// Unlike Decide this returns an error, because a filter has no fail-closed
// zero value: empty Constraints means "nothing visible", which is only correct
// when the policy set actually resolved. On error, map it exactly like a
// Decide error (401/500/503) and do not run the query. A principal IAM
// refuses is ErrAccessDenied (403).
func Constrain(ctx context.Context, action string, attrs map[string]string) (engine.Constraints, error) {
	h, ok := ctx.Value(ctxKey{}).(*holder)
	if !ok {
		return engine.Constraints{}, ErrNoMiddleware
	}

	set, accountable, err := h.load(ctx)
	if errors.Is(err, ErrAccessDenied) {
		h.mw.cfg.Logger.InfoContext(ctx, "iam: denied",
			"principal_id", h.principal.ID, "action", action, "reason", reasonRefused, "error", err)
		return engine.Constraints{}, err
	}
	if err != nil {
		h.mw.cfg.Logger.ErrorContext(ctx, "iam: cannot constrain",
			"principal_id", h.principal.ID, "action", action, "error", err)
		return engine.Constraints{}, err
	}

	// The principal's tenant resolves any platform ("aic") patterns, so the
	// adapter only ever sees concrete tenants.
	constraints := set.Constrain(action, h.principal.TenantID, attrs)
	if accountable != nil {
		constraints, err = engine.Intersect(constraints, accountable.Constrain(action, h.principal.TenantID, attrs))
		if err != nil {
			return engine.Constraints{}, errors.Join(ErrPolicyNotEnforceable, err)
		}
	}
	if h.mw.cfg.ServiceID != "" {
		constraints = scopeToService(constraints, h.mw.cfg.ServiceID)
	}
	return constraints, nil
}

// scopeToService drops resource patterns another service owns, keeping only
// those for serviceID or the wildcard service. It mirrors filterByService on
// the resource side: a trim for the query adapter, not a change to any verdict.
func scopeToService(constraints engine.Constraints, serviceID string) engine.Constraints {
	return constraints.Filter(func(match engine.ResourceMatch) bool {
		service := match.Pattern.Service()
		return service == serviceID || service == crn.Wildcard
	})
}

// Authorization returns the caller's Authorization header as Handler received
// it, or "" outside a request it served. A service sends it on when it calls
// another service as the caller.
func Authorization(ctx context.Context) string {
	h, ok := ctx.Value(ctxKey{}).(*holder)
	if !ok {
		return ""
	}
	return h.authorization
}

// PrincipalFromContext returns the principal Handler resolved for this request.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	h, ok := ctx.Value(ctxKey{}).(*holder)
	if !ok || h.err != nil {
		return Principal{}, false
	}
	return h.principal, true
}
