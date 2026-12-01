package events_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/grasp-labs/ds-event-stream-go-sdk/models"
	"github.com/grasp-labs/ds-go-policy/crn"
	"github.com/labstack/echo/v4"

	"github.com/grasp-labs/ds-go-iam-middleware/v2/adapter/events"
	"github.com/grasp-labs/ds-go-iam-middleware/v2/iam"
)

// countingFetcher answers every principal with an empty set and counts.
type countingFetcher struct{ calls int }

func (f *countingFetcher) FetchPolicies(_ context.Context, _, principalID, _, _ string) (iam.FetchResult, error) {
	f.calls++
	return iam.FetchResult{Raw: []byte(`{"principal_id":"` + principalID + `","policies":[]}`)}, nil
}

type tenantKey struct{}

// decide authorizes one request of user-1 in tenant, as a served one is.
func decide(t *testing.T, m *iam.Middleware, tenant uuid.UUID) {
	t.Helper()
	resource, err := crn.Build(tenant.String(), uuid.NewString(), "file", "", "file", "a.json")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(req.Context(), tenantKey{}, tenant))
	handler := m.Handler()(func(c echo.Context) error {
		if d := iam.Decide(c.Request().Context(), iam.Request{Action: "file:getFile", Resource: resource}); d.Err != nil {
			t.Fatal(d.Err)
		}
		return nil
	})
	if err := handler(echo.New().NewContext(req, httptest.NewRecorder())); err != nil {
		t.Fatal(err)
	}
}

// A change is confined to its tenant when the event allows it, and reaches
// every tenant when it does not. The action catalogue changes no policy set.
func TestApply(t *testing.T) {
	changed, other := uuid.New(), uuid.New()
	event := func(tenant uuid.UUID, resourceType string) models.EventJson {
		return models.EventJson{TenantId: tenant, Metadata: map[string]string{"resource_type": resourceType}}
	}

	for name, tc := range map[string]struct {
		event       models.EventJson
		wantFetches int // of the two tenants' sets, how many are fetched again
	}{
		"member":           {event(changed, "member"), 1},
		"group":            {event(changed, "group"), 1},
		"group policy":     {event(changed, "groupPolicy"), 1},
		"agent":            {event(changed, "agent"), 1},
		"agent policy":     {event(changed, "agentPolicy"), 1},
		"a type not known": {event(changed, "role"), 1},
		"no type":          {models.EventJson{TenantId: changed}, 1},
		"policy":           {event(changed, "policy"), 2},
		"no tenant":        {event(uuid.Nil, "member"), 2},
		"action":           {event(changed, "action"), 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := &countingFetcher{}
			m, err := iam.New(iam.Config{
				Fetcher:         f,
				Cache:           iam.NewMapCache(),
				CacheLifeWindow: iam.DefaultCacheMaxStale,
				Principal: func(ctx context.Context) (iam.Principal, error) {
					return iam.Principal{ID: "user-1", TenantID: ctx.Value(tenantKey{}).(uuid.UUID).String()}, nil
				},
				Logger: slog.New(slog.DiscardHandler),
			})
			if err != nil {
				t.Fatal(err)
			}

			decide(t, m, changed)
			decide(t, m, other)
			before := f.calls
			events.Apply(m, tc.event)
			decide(t, m, changed)
			decide(t, m, other)
			if got := f.calls - before; got != tc.wantFetches {
				t.Errorf("sets fetched again = %d, want %d", got, tc.wantFetches)
			}
		})
	}
}
