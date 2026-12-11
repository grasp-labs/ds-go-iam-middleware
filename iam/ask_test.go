package iam

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// effectSet is the policy set of principal: one policy, named after the
// principal, with one statement per effect. Each statement covers every file
// action over every file and is named after its effect.
func effectSet(principal string, effects ...string) string {
	statements := make([]string, len(effects))
	for i, effect := range effects {
		statements[i] = fmt.Sprintf(`{"sid":%q,"effect":%q,"actions":["file:*"],"resources":["crn:aic:*:file::file:**"]}`, effect, effect)
	}
	return fmt.Sprintf(`{"principal_id":%q,"policies":[{"id":"%s-policy","version":"1.0.0","statements":[%s]}]}`,
		principal, principal, strings.Join(statements, ","))
}

func updateFile(t *testing.T) Request {
	t.Helper()
	return Request{Action: "file:updateFile", Resource: resource(t, "projectx/app.json")}
}

// An ask is reported as its own outcome and never as allowed.
func TestDecideAsk(t *testing.T) {
	for _, tc := range []struct {
		name    string
		effects []string
		want    Decision
	}{
		{"allow", []string{"allow"}, Decision{Allowed: true, Reason: "allow", PolicyID: "user-1-policy"}},
		{"allow and ask", []string{"allow", "ask"}, Decision{Ask: true, Reason: "ask", PolicyID: "user-1-policy"}},
		{"ask and deny", []string{"allow", "ask", "deny"}, Decision{Reason: "deny", PolicyID: "user-1-policy"}},
		{"ask without allow", []string{"ask"}, Decision{Reason: "implicit deny"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, err := NewTestContext(t.Context(),
				Principal{ID: "user-1", TenantID: tenantID}, []byte(effectSet("user-1", tc.effects...)))
			if err != nil {
				t.Fatal(err)
			}
			if got := Decide(ctx, updateFile(t)); got != tc.want {
				t.Errorf("Decide = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// An agent gets the stricter outcome of its own set and its accountable's:
// deny over ask over allow.
func TestAgentAskBoundByAccountable(t *testing.T) {
	for _, tc := range []struct {
		name               string
		agent, accountable []string
		want               Decision
	}{
		{"both allow", []string{"allow"}, []string{"allow"}, Decision{Allowed: true, Reason: "allow", PolicyID: "agent-1-policy"}},
		{"accountable asks", []string{"allow"}, []string{"allow", "ask"}, Decision{Ask: true, Reason: "accountable: ask", PolicyID: "alice-policy"}},
		{"agent asks", []string{"allow", "ask"}, []string{"allow"}, Decision{Ask: true, Reason: "ask", PolicyID: "agent-1-policy"}},
		{"both ask", []string{"allow", "ask"}, []string{"allow", "ask"}, Decision{Ask: true, Reason: "ask", PolicyID: "agent-1-policy"}},
		{"agent asks, accountable denies", []string{"allow", "ask"}, []string{"allow", "deny"}, Decision{Reason: "accountable: deny", PolicyID: "alice-policy"}},
		{"agent asks, accountable holds no allow", []string{"allow", "ask"}, []string{"ask"}, Decision{Reason: "accountable: implicit deny"}},
		{"agent denied, accountable asks", []string{"ask"}, []string{"allow", "ask"}, Decision{Reason: "implicit deny"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := principalFetcher{
				"agent-1": effectSet("agent-1", tc.agent...),
				"alice":   effectSet("alice", tc.accountable...),
			}.context(t, Principal{ID: "agent-1", TenantID: tenantID, Kind: KindAgent, Accountable: "alice", Version: 1})
			if got := Decide(ctx, updateFile(t)); got != tc.want {
				t.Errorf("Decide = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// Require cannot wait for approval, so it refuses an ask.
func TestGuardRequireRefusesAsk(t *testing.T) {
	ctx, err := NewTestContext(t.Context(),
		Principal{ID: "user-1", TenantID: tenantID}, []byte(effectSet("user-1", "allow", "ask")))
	if err != nil {
		t.Fatal(err)
	}
	err = Guard[struct{}]{Action: "file:updateFile"}.Require(ctx, updateFile(t))
	if want := "iam: access denied: action file:updateFile: ask"; !errors.Is(err, ErrAccessDenied) || err.Error() != want {
		t.Errorf("Require = %v, want %q wrapping ErrAccessDenied", err, want)
	}
}

// The deny rate is watched during a rollout, so an ask must not add to it.
func TestAskIsNotLoggedAsDenied(t *testing.T) {
	m, h := newLoggingTestMiddleware(t, effectSet("user-1", "allow", "ask"))
	ctx := m.newContext(context.WithValue(t.Context(), logContextKey{}, "request-1"), "Bearer test")
	Decide(ctx, updateFile(t))
	h.requireCorrelated(t, "iam: ask")
	if slices.Contains(h.messages, "iam: denied") {
		t.Errorf("ask logged as a denial: %v", h.messages)
	}
}
