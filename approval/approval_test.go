package approval_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/grasp-labs/ds-go-policy/crn"
	"github.com/labstack/echo/v4"

	"github.com/grasp-labs/ds-go-iam-middleware/v2/approval"
	"github.com/grasp-labs/ds-go-iam-middleware/v2/iam"
)

const (
	tenantID   = "11111111-1111-4111-8111-111111111111"
	approvalID = "0f4e8a52-5a0e-4d0e-9a55-1c6f3b0c7a11"
	session    = "3b6f0c1e-9d2a-4f7b-8c11-2a5e7d9f0a01"
	token      = "Bearer the-callers-token"

	// The rules of these tests: every tool is allowed, and one statement more.
	everyTool = `{"sid":"UseTools","effect":"allow","actions":["tools:invokeTool"],"resources":["crn:aic:*:tools:*:*:**"]}`

	// Asks before send, unless the caller has consented.
	askSend = everyTool + `,{"sid":"AskSend","effect":"ask","actions":["tools:invokeTool"],
		"resources":["crn:aic:*:tools:*:send:**"],"conditions":{"StringNotEquals":{"tools:consent":"given"}}}`

	// Asks before send, every time.
	askSendEveryTime = everyTool + `,{"sid":"AskSend","effect":"ask","actions":["tools:invokeTool"],
		"resources":["crn:aic:*:tools:*:send:**"]}`

	// Asks before a write under vault, and refuses one under billing.
	askVaultDenyBilling = everyTool + `,
		{"sid":"AskVault","effect":"ask","actions":["tools:invokeTool"],"resources":["crn:aic:*:tools:*:write:vault/**"]},
		{"sid":"NoBilling","effect":"deny","actions":["tools:invokeTool"],"resources":["crn:aic:*:tools:*:write:billing/**"]}`
)

// as runs do as a request of user-1's, who holds statements.
func as(t *testing.T, statements string, do func(ctx context.Context)) {
	t.Helper()
	asUser(t, "user-1", statements, do)
}

func asUser(t *testing.T, user, statements string, do func(ctx context.Context)) {
	t.Helper()
	m, err := iam.New(iam.Config{
		Fetcher:         iam.StaticFetcher(`{"principal_id":"` + user + `","policies":[{"id":"p","version":"1.0.0","statements":[` + statements + `]}]}`),
		Cache:           iam.NewMapCache(),
		CacheLifeWindow: iam.DefaultCacheMaxStale,
		Principal: func(context.Context) (iam.Principal, error) {
			return iam.Principal{ID: user, TenantID: tenantID}, nil
		},
		Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	e := echo.New()
	e.Use(m.Handler())
	e.GET("/", func(c echo.Context) error {
		do(c.Request().Context())
		return nil
	})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", token)
	e.ServeHTTP(httptest.NewRecorder(), req)
}

// question is a call to tool that addresses paths.
func question(t *testing.T, tool string, paths ...string) approval.Question {
	t.Helper()
	q := approval.Question{Action: "tools:invokeTool", ConsentKey: "tools:consent"}
	for _, path := range paths {
		resource, err := crn.Build(tenantID, "", "tools", "", tool, path)
		if err != nil {
			t.Fatal(err)
		}
		q.Resources = append(q.Resources, resource)
	}
	return q
}

func send(t *testing.T) (approval.Question, approval.Call) {
	t.Helper()
	input := map[string]any{"to": "channels/email/a@b.c"}
	return question(t, "send", "channels/email/a@b.c"),
		approval.Call{Tool: "send", Paths: []string{"channels/email/a@b.c"}, InputArgs: input, ParametersHash: approval.Hash(input)}
}

// dsConfig is ds-config as a Gate reaches it. It records every request and
// answers as the test set it up.
type dsConfig struct {
	*httptest.Server
	mu       sync.Mutex
	requests []request
	consents map[string]bool // tool in session ("" is always) → a consent covers it
	status   map[string]int  // path suffix → the status it is answered with
	approved bool            // an ask is answered with approvalID, which a person has approved
}

type request struct {
	path, query, auth string
	body              map[string]any
}

func newConfig(t *testing.T) (*dsConfig, *approval.Gate) {
	t.Helper()
	cfg := &dsConfig{consents: map[string]bool{}, status: map[string]int{}}
	cfg.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		cfg.mu.Lock()
		defer cfg.mu.Unlock()
		cfg.requests = append(cfg.requests, request{r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"), body})

		for suffix, status := range cfg.status {
			if strings.HasSuffix(r.URL.Path, suffix) {
				w.WriteHeader(status)
				return
			}
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/covering/"):
			q := r.URL.Query()
			if cfg.consents[q.Get("tool")+" in "+q.Get("session_id")] {
				w.Header().Set("Cache-Control", "private, max-age=60")
				_, _ = w.Write([]byte(`{"data":[{"id":"c1"}]}`))
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write([]byte(`{"data":[]}`))
		case strings.HasSuffix(r.URL.Path, "/governance-approval/") && cfg.approved:
			_, _ = w.Write([]byte(`{"id":"` + approvalID + `","status":"approved"}`))
		case strings.HasSuffix(r.URL.Path, "/governance-approval/"):
			asks := 0
			for _, sent := range cfg.requests {
				if sent.path == r.URL.Path {
					asks++
				}
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"` + nthApproval(asks) + `","status":"pending"}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(cfg.Close)
	return cfg, approval.New(cfg.URL+"/", cfg.Client())
}

// nthApproval is the id ds-config answers its nth ask with, counted from 1:
// approvalID with n as its last digit, so the first is approvalID.
func nthApproval(n int) string {
	return approvalID[:len(approvalID)-1] + strconv.Itoa(n)
}

// sent is the requests ds-config received whose path ends in suffix.
func (cfg *dsConfig) sent(suffix string) []request {
	cfg.mu.Lock()
	defer cfg.mu.Unlock()
	var out []request
	for _, r := range cfg.requests {
		if strings.HasSuffix(r.path, suffix) {
			out = append(out, r)
		}
	}
	return out
}

func TestDecideHoldsTheStrictestAnswer(t *testing.T) {
	for _, tc := range []struct {
		name  string
		paths []string
		want  approval.Outcome
	}{
		{"allowed", []string{"files/a.md"}, approval.Allowed},
		{"one of them asked", []string{"files/a.md", "vault/key"}, approval.Asked},
		{"one of them denied", []string{"vault/key", "billing/plan", "files/a.md"}, approval.Denied},
		{"addresses nothing", nil, approval.Denied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			as(t, askVaultDenyBilling, func(ctx context.Context) {
				if got, err := approval.Decide(ctx, question(t, "write", tc.paths...)); got != tc.want || err != nil {
					t.Errorf("Decide = %v, %v, want %v", got, err, tc.want)
				}
			})
		})
	}
}

func TestWhenTheRulesCannotBeReadNothingIsAdmitted(t *testing.T) {
	cfg, gate := newConfig(t)
	q, call := send(t)
	if _, err := gate.Admit(t.Context(), q, call, session, approvalID); err == nil || errors.Is(err, approval.ErrDenied) {
		t.Errorf("Admit = %v, want the error of iam.Decide", err)
	}
	if outcomes, required, err := gate.AdmitAll(t.Context(), []approval.Item{{Question: q, Call: call}}, session); err == nil || outcomes != nil || required != nil {
		t.Errorf("AdmitAll = %v, %v, %v, want an error alone", outcomes, required, err)
	}
	if len(cfg.sent("")) != 0 {
		t.Errorf("ds-config was asked: %v", cfg.sent(""))
	}
}

func TestAnAllowedCallAsksConfigNothing(t *testing.T) {
	cfg, gate := newConfig(t)
	as(t, askSend, func(ctx context.Context) {
		// A reference is not read for a call the rules allow.
		admission, err := gate.Admit(ctx, question(t, "cat", "files/a.md"), approval.Call{Tool: "cat"}, session, "not-an-id")
		if err != nil || admission.ApprovalRef() != "" {
			t.Fatalf("Admit = %+v, %v", admission, err)
		}
		if err := admission.Settle(ctx, approval.Ending{ErrorClass: "internal", ErrorDetail: "boom"}); err != nil {
			t.Error(err)
		}
	})
	if len(cfg.sent("")) != 0 {
		t.Errorf("ds-config was asked: %v", cfg.sent(""))
	}
}

func TestADeniedCallIsRefused(t *testing.T) {
	cfg, gate := newConfig(t)
	as(t, askVaultDenyBilling, func(ctx context.Context) {
		_, err := gate.Admit(ctx, question(t, "write", "billing/plan"), approval.Call{Tool: "write"}, session, approvalID)
		if !errors.Is(err, approval.ErrDenied) {
			t.Errorf("Admit = %v, want ErrDenied", err)
		}
	})
	if len(cfg.sent("")) != 0 {
		t.Errorf("ds-config was asked: %v", cfg.sent(""))
	}
}

func TestAnAskedCallWaitsForAPerson(t *testing.T) {
	for _, tc := range []struct {
		name, statements, session string
		consentable               bool
		lookups                   int
		wantSession               any
	}{
		{"a consent may skip it", askSend, session, true, 1, session},
		{"asked every time", askSendEveryTime, session, false, 0, session},
		{"a session that is no conversation", askSend, "chat-7", true, 1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, gate := newConfig(t)
			q, call := send(t)
			as(t, tc.statements, func(ctx context.Context) {
				_, err := gate.Admit(ctx, q, call, tc.session, "")
				var required *approval.Required
				if !errors.As(err, &required) || *required != (approval.Required{ID: approvalID, Consentable: tc.consentable}) {
					t.Fatalf("Admit = %v, want an approval required", err)
				}
			})
			lookups := cfg.sent("/covering/")
			if len(lookups) != tc.lookups {
				t.Fatalf("consent lookups = %v, want %d", lookups, tc.lookups)
			}
			if tc.lookups == 1 && strings.Contains(lookups[0].query, "session_id") != (tc.wantSession != nil) {
				t.Errorf("lookup query = %q", lookups[0].query)
			}
			asks := cfg.sent("/llm/governance-approval/")
			if len(asks) != 1 {
				t.Fatalf("asks = %v, want one", asks)
			}
			want := map[string]any{
				"calls": []any{map[string]any{
					"tool": "send", "paths": []any{"channels/email/a@b.c"},
					"input_args": map[string]any{"to": "channels/email/a@b.c"}, "parameters_hash": call.ParametersHash,
				}},
				"consentable": tc.consentable,
			}
			if tc.wantSession != nil {
				want["session_id"] = tc.wantSession
			}
			if !reflect.DeepEqual(asks[0].body, want) || asks[0].auth != token {
				t.Errorf("ask = %+v, want %v as the caller", asks[0], want)
			}
		})
	}
}

func TestAConsentSkipsTheQuestion(t *testing.T) {
	for _, tc := range []struct {
		name, consent, session string
		covered                bool
	}{
		{"given for always", "send in ", "", true},
		{"given for this conversation", "send in " + session, session, true},
		{"given for another tool", "write in ", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, gate := newConfig(t)
			cfg.consents[tc.consent] = true
			q, call := send(t)
			as(t, askSend, func(ctx context.Context) {
				for range 2 {
					admission, err := gate.Admit(ctx, q, call, tc.session, "")
					if (err == nil) != tc.covered || admission.ApprovalRef() != "" {
						t.Fatalf("Admit = %+v, %v, want covered %v", admission, err, tc.covered)
					}
				}
			})
			// A consent that was found is not looked up again; one that was not is.
			if want := map[bool]int{true: 1, false: 2}[tc.covered]; len(cfg.sent("/covering/")) != want {
				t.Errorf("consent lookups = %d, want %d", len(cfg.sent("/covering/")), want)
			}
			if got := len(cfg.sent("/llm/governance-approval/")); (got == 0) != tc.covered {
				t.Errorf("asks = %d", got)
			}
		})
	}
}

// A consent that was found is remembered for its caller, tool and
// conversation alone.
func TestARememberedConsentCoversNoOtherCall(t *testing.T) {
	const other = "3b6f0c1e-9d2a-4f7b-8c11-2a5e7d9f0a02"
	cfg, gate := newConfig(t)
	cfg.consents["send in "+session] = true
	q, call := send(t)
	admit := func(user, tool, session string) error {
		var err error
		asUser(t, user, askSend, func(ctx context.Context) {
			c := call
			c.Tool = tool
			_, err = gate.Admit(ctx, q, c, session, "")
		})
		return err
	}
	if err := admit("user-1", "send", session); err != nil {
		t.Fatal(err)
	}
	cfg.consents = map[string]bool{}
	if err := admit("user-1", "send", session); err != nil {
		t.Fatalf("a remembered consent: %v", err)
	}
	for _, tc := range [][3]string{{"user-2", "send", session}, {"user-1", "post", session}, {"user-1", "send", other}, {"user-1", "send", ""}} {
		var required *approval.Required
		if err := admit(tc[0], tc[1], tc[2]); !errors.As(err, &required) {
			t.Errorf("%v: Admit = %v, want an approval required", tc, err)
		}
	}
}

func TestAConsentDoesNotSkipAnAskMadeEveryTime(t *testing.T) {
	cfg, gate := newConfig(t)
	cfg.consents["send in "] = true
	q, call := send(t)
	as(t, askSendEveryTime, func(ctx context.Context) {
		var required *approval.Required
		if _, err := gate.Admit(ctx, q, call, "", ""); !errors.As(err, &required) {
			t.Errorf("Admit = %v, want an approval required", err)
		}
	})
}

func TestWhenConsentsCannotBeLookedUp(t *testing.T) {
	q, call := send(t)
	t.Run("a caller who may not look them up is asked", func(t *testing.T) {
		cfg, gate := newConfig(t)
		cfg.status["/covering/"] = http.StatusForbidden
		as(t, askSend, func(ctx context.Context) {
			var required *approval.Required
			if _, err := gate.Admit(ctx, q, call, "", ""); !errors.As(err, &required) || !required.Consentable {
				t.Errorf("Admit = %v, want an approval required", err)
			}
		})
	})
	t.Run("a failing ds-config admits nothing", func(t *testing.T) {
		cfg, gate := newConfig(t)
		cfg.status["/covering/"] = http.StatusBadGateway
		as(t, askSend, func(ctx context.Context) {
			var failed *approval.ConfigError
			if _, err := gate.Admit(ctx, q, call, "", ""); !errors.As(err, &failed) || failed.Status != http.StatusBadGateway {
				t.Errorf("Admit = %v, want ds-config's failure", err)
			}
		})
		if len(cfg.sent("/llm/governance-approval/")) != 0 {
			t.Error("an ask was recorded")
		}
	})
	t.Run("a ds-config that cannot be reached admits nothing", func(t *testing.T) {
		cfg, gate := newConfig(t)
		cfg.Close()
		as(t, askSend, func(ctx context.Context) {
			var failed *approval.ConfigError
			if _, err := gate.Admit(ctx, q, call, "", ""); !errors.As(err, &failed) || failed.Status != 0 {
				t.Errorf("Admit = %v, want ds-config's failure", err)
			}
		})
	})
}

func TestACallRepeatedUnderAnApprovalTakesItsUse(t *testing.T) {
	cfg, gate := newConfig(t)
	q, call := send(t)
	as(t, askSend, func(ctx context.Context) {
		admission, err := gate.Admit(ctx, q, call, session, approvalID)
		if err != nil || admission.ApprovalRef() != approvalID {
			t.Fatalf("Admit = %+v, %v", admission, err)
		}
		// The request is over before the call's end is reported.
		ended, cancel := context.WithCancel(ctx)
		cancel()
		if err := admission.Settle(ended, approval.Ending{ErrorClass: "upstream", ErrorDetail: strings.Repeat("x", 600)}); err != nil {
			t.Fatal(err)
		}
		if err := admission.Settle(ended, approval.Ending{ErrorDetail: "ignored"}); err != nil {
			t.Fatal(err)
		}
		if err := admission.Settle(ended, approval.Ending{ResultRef: "/channels/messages/m1"}); err != nil {
			t.Fatal(err)
		}
	})
	if len(cfg.sent("/covering/"))+len(cfg.sent("/llm/governance-approval/")) != 0 {
		t.Error("a claimed call looked a consent up or asked again")
	}
	used := map[string]any{"tool": "send", "parameters_hash": call.ParametersHash}
	claims := cfg.sent("/" + approvalID + "/claim/")
	if len(claims) != 1 || !reflect.DeepEqual(claims[0].body, used) || claims[0].auth != token {
		t.Errorf("claims = %+v, want one of %v as the caller", claims, used)
	}
	settled := cfg.sent("/" + approvalID + "/settle/")
	if len(settled) != 3 || settled[0].auth != token {
		t.Fatalf("settled = %+v, want three as the caller", settled)
	}
	failed := map[string]any{"tool": "send", "parameters_hash": call.ParametersHash,
		"error_class": "upstream", "error_detail": strings.Repeat("x", 500) + "… (600 characters)"}
	left := map[string]any{"tool": "send", "parameters_hash": call.ParametersHash, "result_ref": "/channels/messages/m1"}
	if !reflect.DeepEqual(settled[0].body, failed) || !reflect.DeepEqual(settled[1].body, used) || !reflect.DeepEqual(settled[2].body, left) {
		t.Errorf("settled = %v, then %v, then %v", settled[0].body, settled[1].body, settled[2].body)
	}
}

func TestACallsOperationKeyIsInItsClaimAndItsSettlement(t *testing.T) {
	cfg, gate := newConfig(t)
	q, call := send(t)
	call.OperationKey = "toolu_1"
	as(t, askSend, func(ctx context.Context) {
		admission, err := gate.Admit(ctx, q, call, session, approvalID)
		if err != nil {
			t.Fatal(err)
		}
		if err := admission.Settle(ctx, approval.Ending{}); err != nil {
			t.Fatal(err)
		}
	})
	want := map[string]any{"tool": "send", "parameters_hash": call.ParametersHash, "operation_key": "toolu_1"}
	for _, step := range []string{"claim", "settle"} {
		if sent := cfg.sent("/" + approvalID + "/" + step + "/"); len(sent) != 1 || !reflect.DeepEqual(sent[0].body, want) {
			t.Errorf("%s = %+v, want one of %v", step, sent, want)
		}
	}
}

func TestAnApprovedCallRepeatedWithoutItsReferenceTakesItsUse(t *testing.T) {
	q, call := send(t)
	cfg, gate := newConfig(t)
	as(t, askSend, func(ctx context.Context) {
		var required *approval.Required
		if _, err := gate.Admit(ctx, q, call, "", ""); !errors.As(err, &required) {
			t.Fatalf("Admit = %v, want an approval required", err)
		}
		if len(cfg.sent("/claim/")) != 0 {
			t.Fatal("a pending approval was claimed")
		}

		cfg.approved = true
		admission, err := gate.Admit(ctx, q, call, "", "")
		if err != nil || admission.ApprovalRef() != approvalID {
			t.Fatalf("Admit = %+v, %v, want it to run under %s", admission, err, approvalID)
		}

		// The same call made twice at once: the other one took the use.
		cfg.status["/claim/"] = http.StatusConflict
		var refused *approval.ConfigError
		if _, err := gate.Admit(ctx, q, call, "", ""); !errors.As(err, &refused) || refused.Status != http.StatusConflict {
			t.Errorf("Admit = %v, want ds-config's 409", err)
		}
	})
	used := map[string]any{"tool": "send", "parameters_hash": call.ParametersHash}
	if claims := cfg.sent("/" + approvalID + "/claim/"); len(claims) != 2 || !reflect.DeepEqual(claims[0].body, used) {
		t.Errorf("claims = %+v, want two of %v", claims, used)
	}
}

func TestAReferenceThatCannotBeUsed(t *testing.T) {
	q, call := send(t)
	t.Run("not an id", func(t *testing.T) {
		cfg, gate := newConfig(t)
		as(t, askSend, func(ctx context.Context) {
			if _, err := gate.Admit(ctx, q, call, "", "../consent"); !errors.Is(err, approval.ErrNoApproval) {
				t.Errorf("Admit = %v, want ErrNoApproval", err)
			}
		})
		if len(cfg.sent("")) != 0 {
			t.Errorf("ds-config was asked: %v", cfg.sent(""))
		}
	})
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusGone} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			cfg, gate := newConfig(t)
			cfg.status["/claim/"] = status
			as(t, askSend, func(ctx context.Context) {
				admission, err := gate.Admit(ctx, q, call, "", approvalID)
				var refused *approval.ConfigError
				if !errors.As(err, &refused) || refused.Status != status || admission.ApprovalRef() != "" {
					t.Errorf("Admit = %+v, %v, want ds-config's %d", admission, err, status)
				}
			})
		})
	}
}

func TestWithNowhereToAskAnAskIsARefusal(t *testing.T) {
	q, call := send(t)
	as(t, askSend, func(ctx context.Context) {
		var gate approval.Gate
		if _, err := gate.Admit(ctx, q, call, "", approvalID); !errors.Is(err, approval.ErrDenied) {
			t.Errorf("Admit = %v, want ErrDenied", err)
		}
		outcomes, required, err := gate.AdmitAll(ctx, []approval.Item{{Question: q, Call: call}}, "")
		if err != nil || required != nil || !slices.Equal(outcomes, []approval.Outcome{approval.Denied}) {
			t.Errorf("AdmitAll = %v, %v, %v, want denied", outcomes, required, err)
		}
		if _, err := gate.Admit(ctx, question(t, "cat", "files/a.md"), approval.Call{Tool: "cat"}, "", ""); err != nil {
			t.Errorf("an allowed call: %v", err)
		}
	})
}

func TestCallsThatAddressTheSameThingAreAskedAboutOnce(t *testing.T) {
	// send asks unless consented, a write under vault asks every time.
	const rules = askSend + `,{"sid":"AskVault","effect":"ask","actions":["tools:invokeTool"],"resources":["crn:aic:*:tools:*:write:vault/**"]},
		{"sid":"NoBilling","effect":"deny","actions":["tools:invokeTool"],"resources":["crn:aic:*:tools:*:write:billing/**"]}`
	item := func(tool, path, hash string) approval.Item {
		return approval.Item{Question: question(t, tool, path), Call: approval.Call{Tool: tool, Paths: []string{path}, ParametersHash: hash}}
	}
	cat, bill, secret := item("cat", "files/a.md", "c"), item("write", "billing/plan", "b"), item("write", "vault/key", "s")
	mail, again, slack := item("send", "channels/email/a@b.c", "m1"), item("send", "channels/email/a@b.c", "m2"), item("send", "channels/slack/x", "m3")
	post := item("post", "channels/slack/x", "p")
	post.Question = slack.Question // asked as send is, and covered by no consent

	type ask struct {
		hashes      []string // of the calls it lists
		consentable bool
	}
	for _, tc := range []struct {
		name     string
		items    []approval.Item
		consents []string
		want     []approval.Outcome
		asks     []ask
		waits    []int // per item, the ask it waits for, counted from 1; 0 when it does not wait
	}{
		{"none waits", []approval.Item{cat, mail}, []string{"send in " + session},
			[]approval.Outcome{approval.Allowed, approval.Allowed}, nil, nil},
		{"those that wait are listed", []approval.Item{cat, mail, post}, []string{"send in " + session},
			[]approval.Outcome{approval.Allowed, approval.Allowed, approval.Asked}, []ask{{[]string{"p"}, true}}, []int{0, 0, 1}},
		{"an ask for each thing addressed", []approval.Item{mail, secret, slack, again}, nil,
			[]approval.Outcome{approval.Asked, approval.Asked, approval.Asked, approval.Asked},
			[]ask{{[]string{"m1", "m2"}, true}, {[]string{"s"}, false}, {[]string{"m3"}, true}}, []int{1, 2, 3, 1}},
		{"one refused", []approval.Item{mail, bill, cat}, nil,
			[]approval.Outcome{approval.Asked, approval.Denied, approval.Allowed}, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, gate := newConfig(t)
			for _, consent := range tc.consents {
				cfg.consents[consent] = true
			}
			as(t, rules, func(ctx context.Context) {
				outcomes, required, err := gate.AdmitAll(ctx, tc.items, session)
				if err != nil || !slices.Equal(outcomes, tc.want) || len(required) != len(tc.waits) {
					t.Fatalf("AdmitAll = %v, %v, %v, want %v", outcomes, required, err, tc.want)
				}
				for i, n := range tc.waits {
					var want *approval.Required
					if n > 0 {
						want = &approval.Required{ID: nthApproval(n), Consentable: tc.asks[n-1].consentable}
					}
					if !reflect.DeepEqual(required[i], want) {
						t.Errorf("required[%d] = %+v, want %+v", i, required[i], want)
					}
				}
			})
			var asks []ask
			for _, sent := range cfg.sent("/llm/governance-approval/") {
				a := ask{consentable: sent.body["consentable"].(bool)}
				for _, c := range sent.body["calls"].([]any) {
					a.hashes = append(a.hashes, c.(map[string]any)["parameters_hash"].(string))
				}
				if sent.body["session_id"] != session {
					t.Errorf("an ask names session %v", sent.body["session_id"])
				}
				asks = append(asks, a)
			}
			if !reflect.DeepEqual(asks, tc.asks) {
				t.Errorf("asks = %+v, want %+v", asks, tc.asks)
			}
		})
	}
}

func TestHashIdentifiesTheArguments(t *testing.T) {
	decode := func(raw string) map[string]any {
		var input map[string]any
		if err := json.Unmarshal([]byte(raw), &input); err != nil {
			t.Fatal(err)
		}
		return input
	}
	same := approval.Hash(decode(`{"a":1,"b":{"c":[1,2],"d":"x"}}`))
	if got := approval.Hash(decode(`{"b":{"d":"x","c":[1,2]},"a":1}`)); got != same {
		t.Error("the order of keys changed the hash")
	}
	if got := approval.Hash(decode(`{"a":1,"b":{"c":[2,1],"d":"x"}}`)); got == same {
		t.Error("other arguments hash alike")
	}
	if approval.Hash(nil) != approval.Hash(map[string]any{}) {
		t.Error("no arguments and empty arguments hash apart")
	}
}

func TestWhatThePersonAnsweringIsShown(t *testing.T) {
	schema := map[string]any{"properties": map[string]any{"token": map[string]any{"format": "password"}}}
	many := make([]any, 60)
	for i := range many {
		many[i] = "e"
	}
	input := map[string]any{
		"token": "s3cret", "n": 7.0,
		"body": map[string]any{"text": strings.Repeat("é", 501), "list": many},
	}
	want := map[string]any{
		"token": approval.Masked, "n": 7.0,
		"body": map[string]any{"text": strings.Repeat("é", 500) + "… (501 characters)", "list": append(slices.Clone(many[:50]), "… (60 entries)")},
	}
	if got := approval.Shown(schema, input); !reflect.DeepEqual(got, want) {
		t.Errorf("Shown = %v", got)
	}
	if input["token"] != "s3cret" || len(input["body"].(map[string]any)["list"].([]any)) != 60 {
		t.Error("Shown changed the input")
	}

	fields := map[string]any{}
	for i := range 200 {
		fields[strings.Repeat("k", i+1)] = strings.Repeat("v", 500)
	}
	if got := approval.Shown(nil, fields); !reflect.DeepEqual(got, map[string]any{"omitted": "the arguments are too large to show"}) {
		t.Errorf("Shown of large arguments = %v", got)
	}
}
