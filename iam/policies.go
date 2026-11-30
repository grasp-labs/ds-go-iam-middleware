package iam

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/grasp-labs/ds-go-policy/engine"
	"github.com/grasp-labs/ds-go-policy/policy"
)

const cachePrefix = "iam:pol:v1:"
const versionedCachePrefix = "iam:agt:v1:"
const accountableCachePrefix = "iam:acc:v1:"
const compiledCacheMax = 256

// subject is one policy set to resolve: a principal's own, one version of an
// agent's, or an agent's accountable's.
type subject struct {
	tenantID    string
	principalID string // whose set the source is asked for
	version     int    // above 0: principalID is an agent, and this its version
	agentID     string // set: principalID is this agent's accountable
}

// key keeps the three kinds under their own prefixes, so no principal id can
// collide with an agent's version or with what an agent may read.
//
// An accountable's set is keyed by the agent held to it: the source answers
// for that agent, and what one agent or the accountable itself was given says
// nothing of another. The agent id carries its length, so no pair of ids
// reads as another pair.
func (s subject) key() string {
	switch {
	case s.agentID != "":
		return accountableCachePrefix + s.tenantID + ":" + strconv.Itoa(len(s.agentID)) + ":" + s.agentID + ":" + s.principalID
	case s.version > 0:
		return versionedCachePrefix + s.tenantID + ":" + strconv.Itoa(s.version) + ":" + s.principalID
	}
	return cachePrefix + s.tenantID + ":" + s.principalID
}

// changes counts the policy changes this process was told of, per tenant and
// for all of them. A cached set carries the count it was fetched under, and
// one fetched under an earlier count may be out of date.
type changes struct {
	mu      sync.RWMutex
	all     uint64
	tenants map[string]uint64
}

func (c *changes) of(tenantID string) uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock() //nolint:errcheck
	return c.all + c.tenants[tenantID]
}

// Invalidate puts every policy set cached for a tenant out of date: each is
// fetched afresh before it answers again, and none is served through an
// outage. Call it when the tenant's members, groups, agents or policies
// change, with the tenant id as Principal.TenantID has it; adapter/events
// does so from ds-iam's change events. TTL bounds the lag of a change this
// process is not told of.
func (m *Middleware) Invalidate(tenantID string) {
	m.changes.mu.Lock()
	defer m.changes.mu.Unlock() //nolint:errcheck
	if m.changes.tenants == nil {
		m.changes.tenants = make(map[string]uint64)
	}
	m.changes.tenants[tenantID]++
}

// InvalidateAll is Invalidate for every tenant: a policy the platform
// publishes is held in all of them.
func (m *Middleware) InvalidateAll() {
	m.changes.mu.Lock()
	defer m.changes.mu.Unlock() //nolint:errcheck
	m.changes.all++
}

// Evict puts a principal's cached policy set out of date.
//
// Deprecated: use Invalidate, which Evict calls for the whole tenant: the set
// also answers for the agents the principal is accountable for.
func (m *Middleware) Evict(tenantID, _ string) error {
	m.Invalidate(tenantID)
	return nil
}

// EvictVersion puts the cached policy set of an agent's version out of date.
//
// Deprecated: use Invalidate, which EvictVersion calls for the whole tenant.
func (m *Middleware) EvictVersion(tenantID, _ string, _ int) error {
	m.Invalidate(tenantID)
	return nil
}

// revalidateCooldown is how long a stale entry is served without retrying the
// policy source after a failed revalidation. During an outage, one principal
// costs one fetch round trip per cooldown instead of one per request.
const revalidateCooldown = 5 * time.Second

type cacheEntry struct {
	FetchedAt time.Time `json:"t"`
	ETag      string    `json:"e,omitempty"`

	// FailedAt is when a revalidation of this entry last failed; the zero
	// value means the last fetch succeeded. It starts the cooldown above.
	FailedAt time.Time `json:"f,omitzero"`

	// Changes is the tenant's change count the set was fetched under.
	Changes uint64 `json:"c,omitempty"`

	// Hash keys the compiled set. It is taken once, when the bytes arrive,
	// because Raw does not survive the cache round trip byte for byte —
	// encoding/json compacts a RawMessage on the way out — so hashing it again
	// later would not agree with itself. Doing it here also keeps the hash off
	// the per-request path.
	Hash string          `json:"h,omitempty"`
	Raw  json.RawMessage `json:"p,omitempty"`
}

type PolicySet struct {
	PrincipalID string          `json:"principal_id"`
	Policies    []policy.Policy `json:"policies"`
}

func (m *Middleware) load(ctx context.Context, s subject, authorization string) (*engine.Compiled, error) {
	key := s.key()
	prev, cached := m.read(key)
	now := m.cfg.Now()

	// A set fetched before the tenant's policies last changed is kept only to
	// be revalidated: it answers nothing until the source has confirmed it.
	count := m.changes.of(s.tenantID)
	current := cached && prev.Changes == count
	age := now.Sub(prev.FetchedAt)
	if current && age < m.cfg.TTL {
		return m.compile(ctx, prev, s.principalID)
	}

	// A revalidation failed a moment ago; within the cooldown the entry is
	// served as it stands rather than paying another fetch round trip.
	if current && age < m.cfg.MaxStale && now.Sub(prev.FailedAt) < revalidateCooldown {
		return m.compile(ctx, prev, s.principalID)
	}

	// Concurrent misses for one set share a single fetch, made with the first
	// caller's credential. Same principal, same scope, so any of the waiting
	// requests' tokens would have produced the same set. A request that
	// comes after a change does not share a fetch begun before it.
	entry, err, _ := m.group.Do(key+"#"+strconv.FormatUint(count, 10), func() (any, error) {
		return m.fetch(ctx, key, s, authorization, prev, count)
	})
	if err == nil {
		return m.compile(ctx, entry.(cacheEntry), s.principalID)
	}

	// The source refuses the principal. What is cached for it goes, so that
	// no later outage can bring it back.
	if errors.Is(err, ErrAccessDenied) {
		if dropErr := m.cfg.Cache.Delete(key); cached && dropErr != nil {
			m.cfg.Logger.WarnContext(ctx, "iam: dropping cache entry", "principal_id", s.principalID, "error", dropErr)
		}
		return nil, err
	}

	// An unreachable policy source degrades availability before correctness:
	// a set fetched less than MaxStale ago still answers, and the request
	// that finds it older than that gets the outage, not a denial. Only
	// outages qualify — a 401 or 422 is an answer about this caller and must
	// surface no matter what is cached — and only a set no change has put
	// out of date.
	if current && errors.Is(err, ErrPolicySourceUnavailable) && age < m.cfg.MaxStale {
		m.cfg.Logger.WarnContext(ctx, "iam: serving stale policy set",
			"principal_id", s.principalID, "age", age.String(), "error", err)
		prev.FailedAt = now
		m.write(ctx, key, prev)
		return m.compile(ctx, prev, s.principalID)
	}
	return nil, err
}

func (m *Middleware) fetch(ctx context.Context, key string, s subject, authorization string, prev cacheEntry, count uint64) (cacheEntry, error) {
	// Detached from the request: other requests may be waiting on this fetch,
	// so one client disconnecting must not cancel it. Keep the initiating
	// request's context values to correlate fetch logs.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), m.cfg.Timeout)
	defer cancel() //nolint:errcheck

	res, err := m.cfg.Fetcher.FetchPolicies(ctx, s.tenantID, s.principalID, authorization, prev.ETag)
	if err != nil {
		return cacheEntry{}, fmt.Errorf("iam: fetching policies for %s: %w", s.principalID, err)
	}

	// The count is the one read before the fetch began: a change that came
	// while it ran leaves the entry out of date.
	entry := cacheEntry{
		FetchedAt: m.cfg.Now(), ETag: res.ETag, Raw: res.Raw, Hash: contentKey(res.Raw), Changes: count,
	}
	if res.NotModified {
		entry.Raw, entry.Hash = prev.Raw, prev.Hash
	}
	m.write(ctx, key, entry)
	return entry, nil
}

// compile turns cached bytes into a compiled policy set.
//
// The compiled form is cached separately, keyed by content: Cache stores bytes,
// so without this every cache hit would re-run Unmarshal and engine.Compile,
// which is the expensive half.
//
// The key is a content hash rather than the ETag because this map is shared by
// every principal in the process: equal bytes are safe to share, but two
// principals presenting one ETag would not be.
func (m *Middleware) compile(ctx context.Context, e cacheEntry, principalID string) (*engine.Compiled, error) {
	if set, ok := m.compiled.get(e.Hash); ok {
		return set, nil
	}

	var policySet PolicySet
	if err := json.Unmarshal(e.Raw, &policySet); err != nil {
		return nil, fmt.Errorf("iam: decoding policy set: %w", err)
	}

	// The response echoes the principal it belongs to. A mismatch means the set
	// came from somewhere other than the request we made.
	if policySet.PrincipalID != principalID {
		m.cfg.Logger.ErrorContext(ctx, "iam: policy set principal mismatch",
			"requested", principalID, "returned", policySet.PrincipalID)
		return nil, ErrPolicySetMismatch
	}

	policies := policySet.Policies
	if m.cfg.ServiceID != "" {
		policies = filterByService(policies, m.cfg.ServiceID)
	}
	set, err := engine.Compile(policies)
	if err != nil {
		return nil, fmt.Errorf("iam: compiling policies: %w", err)
	}
	m.compiled.put(e.Hash, &set)
	return &set, nil
}

// filterByService drops everything the named service cannot act on: each
// statement keeps only its actions scoped to serviceID ("file:getFile",
// "file:*") or unscoped ("*"), statements left with no action are removed, and
// policies left with no statement follow. A service only decides its own
// actions, so a dropped one could never have matched — this trims the compiled
// set, it does not change a verdict. The compiled cache is per-Middleware and
// ServiceID is fixed for its lifetime, so the content hash still keys it
// unambiguously.
func filterByService(in []policy.Policy, serviceID string) []policy.Policy {
	prefix := serviceID + ":"
	out := make([]policy.Policy, 0, len(in))
	for _, p := range in {
		statements := make([]policy.Statement, 0, len(p.Statements))
		for _, s := range p.Statements {
			actions := make([]string, 0, len(s.Actions))
			for _, a := range s.Actions {
				if a == "*" || strings.HasPrefix(a, prefix) {
					actions = append(actions, a)
				}
			}
			if len(actions) == 0 {
				continue
			}
			s.Actions = actions
			statements = append(statements, s)
		}
		if len(statements) == 0 {
			continue
		}
		p.Statements = statements
		out = append(out, p)
	}
	return out
}

func (m *Middleware) read(key string) (cacheEntry, bool) {
	b, err := m.cfg.Cache.Get(key)
	if err != nil {
		return cacheEntry{}, false
	}
	var e cacheEntry
	if err := json.Unmarshal(b, &e); err != nil {
		return cacheEntry{}, false
	}
	return e, true
}

func (m *Middleware) write(ctx context.Context, key string, e cacheEntry) {
	b, err := json.Marshal(e)
	if err != nil {
		m.cfg.Logger.ErrorContext(ctx, "iam: encoding cache entry", "error", err)
		return
	}
	if err := m.cfg.Cache.Set(key, b); err != nil {
		m.cfg.Logger.WarnContext(ctx, "iam: writing cache entry", "error", err)
	}
}

// compiledCache holds compiled policy sets keyed by content. Its working set is
// the distinct policy documents in play, which is small, so it resets wholesale
// instead of carrying eviction metadata.
type compiledCache struct {
	mu sync.RWMutex
	m  map[string]*engine.Compiled
}

func newCompiledCache() *compiledCache {
	return &compiledCache{m: make(map[string]*engine.Compiled)}
}

func (c *compiledCache) get(key string) (*engine.Compiled, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock() //nolint:errcheck
	set, ok := c.m[key]
	return set, ok
}

func (c *compiledCache) put(key string, set *engine.Compiled) {
	c.mu.Lock()
	defer c.mu.Unlock() //nolint:errcheck
	if len(c.m) >= compiledCacheMax {
		c.m = make(map[string]*engine.Compiled)
	}
	c.m[key] = set
}

// contentKey is collision-resistant because it gates which compiled set a
// principal receives from the shared map: two documents hashing alike would
// hand one principal the other's policies. It runs only when bytes arrive
// from a fetch, never on the per-request path.
func contentKey(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
