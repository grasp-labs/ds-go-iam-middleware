package iam

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// forIAM is a credential that marks the token it was given as exchanged.
func forIAM(_ context.Context, authorization string) (string, error) {
	return authorization + "-for-iam", nil
}

func newTestFetcher(t *testing.T, baseURL string, credential Credential) PolicyFetcher {
	t.Helper()
	f, err := NewHTTPFetcher(baseURL, credential, nil)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestNewHTTPFetcherNeedsAURLAndACredential(t *testing.T) {
	if _, err := NewHTTPFetcher("", forIAM, nil); err == nil {
		t.Error("no URL: want an error")
	}
	if _, err := NewHTTPFetcher("https://iam.example", nil, nil); err == nil {
		t.Error("no credential: want an error")
	}
}

// The fetcher must hit the contract's one endpoint with the exchanged
// credential and validator, and map each documented status to its verdict.
func TestHTTPFetcherRequestShape(t *testing.T) {
	var got *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Clone(context.Background())
		w.Header().Set("ETag", `"v7"`)
		_, _ = w.Write([]byte(`{"principal_id":"user@example.com","policies":[]}`))
	}))
	defer srv.Close()

	f := newTestFetcher(t, srv.URL+"/", forIAM) // trailing slash must not double up
	res, err := f.FetchPolicies(context.Background(), tenantID, "user@example.com", "Bearer tok", `"v6"`)
	if err != nil {
		t.Fatal(err)
	}

	if want := "/principal/user@example.com/policies/"; got.URL.Path != want {
		t.Errorf("path = %q, want %q", got.URL.Path, want)
	}
	if h := got.Header.Get("Authorization"); h != "Bearer tok-for-iam" {
		t.Errorf("Authorization = %q, want the exchanged credential, never the caller's token", h)
	}
	if h := got.Header.Get("If-None-Match"); h != `"v6"` {
		t.Errorf("If-None-Match = %q, want the stored validator", h)
	}
	if res.ETag != `"v7"` || res.NotModified || len(res.Raw) == 0 {
		t.Errorf("result = %+v, want fresh body with new ETag", res)
	}
}

// rejectedErr is how a credential source marks the caller's token as the cause.
type rejectedErr struct{}

func (rejectedErr) Error() string       { return "refused" }
func (rejectedErr) TokenRejected() bool { return true }

// NewHTTPFetcher exchanges every caller's token. The deprecated literal keeps
// what a service that has not moved relies on: the caller's header passed on
// when there is no credential, and for an app.
func TestHTTPFetcherAuthorization(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"principal_id":"p","policies":[]}`))
	}))
	defer srv.Close()

	user := context.Background()
	app, err := NewTestContext(user, Principal{ID: "client:etl", TenantID: tenantID, Kind: KindApp}, nil)
	if err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		fetcher PolicyFetcher
		ctx     context.Context
		want    string
	}{
		"new, user":                       {newTestFetcher(t, srv.URL, forIAM), user, "Bearer tok-for-iam"},
		"new, app":                        {newTestFetcher(t, srv.URL, forIAM), app, "Bearer tok-for-iam"},
		"deprecated, no credential":       {&HTTPFetcher{BaseURL: srv.URL + "/"}, user, "Bearer tok"},
		"deprecated, credential, user":    {&HTTPFetcher{BaseURL: srv.URL, Credential: forIAM}, user, "Bearer tok-for-iam"},
		"deprecated, credential, app":     {&HTTPFetcher{BaseURL: srv.URL, Credential: forIAM}, app, "Bearer tok"},
		"deprecated, its own HTTP client": {&HTTPFetcher{BaseURL: srv.URL, Client: srv.Client()}, user, "Bearer tok"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := tc.fetcher.FetchPolicies(tc.ctx, tenantID, "p", "Bearer tok", ""); err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("Authorization = %q, want %q", got, tc.want)
			}
		})
	}
}

// A credential that fails sends nothing to the policy source: the caller's
// token is at fault, or the IdP is out.
func TestHTTPFetcherCredentialFailure(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer srv.Close()

	for _, tc := range []struct {
		err  error
		want error
	}{
		{rejectedErr{}, ErrTokenRejected},
		{errors.New("idp down"), ErrPolicySourceUnavailable},
	} {
		f := newTestFetcher(t, srv.URL, func(context.Context, string) (string, error) { return "", tc.err })
		_, err := f.FetchPolicies(context.Background(), tenantID, "user@example.com", "Bearer tok", "")
		if !errors.Is(err, tc.want) {
			t.Errorf("credential error %v: got %v, want %v", tc.err, err, tc.want)
		}
	}
	if called {
		t.Error("the policy source was called without a credential")
	}
}

func TestHTTPFetcherStatusMapping(t *testing.T) {
	tests := []struct {
		name   string
		status int
		want   error // nil means success
	}{
		{"not modified", http.StatusNotModified, nil},
		{"unauthorized", http.StatusUnauthorized, ErrTokenRejected},
		{"unprocessable", http.StatusUnprocessableEntity, ErrPrincipalRejected},
		{"server error", http.StatusInternalServerError, ErrPolicySourceUnavailable},
		{"load shed", http.StatusTooManyRequests, ErrPolicySourceUnavailable},
		{"undocumented", http.StatusTeapot, ErrPolicySourceUnavailable},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()

			f := newTestFetcher(t, srv.URL, forIAM)
			res, err := f.FetchPolicies(context.Background(), tenantID, "user-1", "Bearer tok", `"v1"`)
			if tc.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				if !res.NotModified || res.ETag != `"v1"` {
					t.Errorf("304 result = %+v, want NotModified with the offered validator", res)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// A 403 is a refusal of the principal only when the IAM API names it one.
// Any other is not its answer about the principal, and is an outage: nothing
// cached is dropped for it.
func TestHTTPFetcherForbidden(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		want error
	}{
		"the IAM API refuses the principal": {`{"code":"principal_refused","message":"…"}`, ErrAccessDenied},
		"the IAM API denies the read":       {`{"code":"forbidden","message":"…"}`, ErrPolicySourceUnavailable},
		"a firewall in front of it":         {`<html><body>403 Forbidden</body></html>`, ErrPolicySourceUnavailable},
		"no body":                           {"", ErrPolicySourceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			f := newTestFetcher(t, srv.URL, forIAM)
			_, err := f.FetchPolicies(context.Background(), tenantID, "agent-1", "Bearer tok", "")
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
			if tc.want != ErrAccessDenied && errors.Is(err, ErrAccessDenied) {
				t.Errorf("err = %v, must not be a denial", err)
			}
		})
	}
}

// A request without an Authorization header has no token to exchange: the
// caller is to authenticate, whatever the credential would have said.
func TestHTTPFetcherWithoutAHeader(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer srv.Close()

	f := newTestFetcher(t, srv.URL, func(context.Context, string) (string, error) {
		called = true
		return "", errors.New("idp down")
	})
	if _, err := f.FetchPolicies(context.Background(), tenantID, "user-1", "", ""); !errors.Is(err, ErrTokenRejected) {
		t.Errorf("err = %v, want ErrTokenRejected", err)
	}
	if called {
		t.Error("the credential or the policy source was called without a token")
	}
}

// A dead endpoint is an outage, not a denial.
func TestHTTPFetcherTransportError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Close() // nothing listens anymore

	f := newTestFetcher(t, srv.URL, forIAM)
	if _, err := f.FetchPolicies(context.Background(), tenantID, "user-1", "Bearer tok", ""); !errors.Is(err, ErrPolicySourceUnavailable) {
		t.Fatalf("err = %v, want ErrPolicySourceUnavailable", err)
	}
}

// An oversized response is refused rather than read into memory.
func TestHTTPFetcherResponseTooLarge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", maxResponseSize+1)))
	}))
	defer srv.Close()

	f := newTestFetcher(t, srv.URL, forIAM)
	if _, err := f.FetchPolicies(context.Background(), tenantID, "user-1", "Bearer tok", ""); !errors.Is(err, ErrPolicySourceUnavailable) {
		t.Fatalf("err = %v, want ErrPolicySourceUnavailable", err)
	}
}
