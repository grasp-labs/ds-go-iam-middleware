package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// PolicyFetcher is the data-plane seam: everything above it — cache, ages,
// compile, Decide, Constrain — is fetcher-agnostic. HTTPFetcher is the default
// for every service; ds-iam, which owns the tables, adapts its own resolution
// service instead of calling itself over HTTP.
type PolicyFetcher interface {
	// FetchPolicies retrieves the policy set in force for (tenantID,
	// principalID). authorization is the caller's Authorization header value:
	// the HTTP source exchanges it for a token addressed to it, and an in-process
	// source that resolves from tenantID directly may ignore it, as the HTTP
	// source ignores tenantID (the token scopes the tenant). etag, when
	// non-empty, asks the source to answer NotModified if the set is
	// unchanged.
	//
	// An error that wraps ErrAccessDenied says the source refuses the
	// principal: nothing cached answers for it afterwards.
	FetchPolicies(ctx context.Context, tenantID, principalID, authorization, etag string) (FetchResult, error)
}

type FetchResult struct {
	Raw         []byte
	ETag        string
	NotModified bool
}

// maxResponseSize bounds one policy set response. Real sets are kilobytes;
// the cap only ensures a misbehaving endpoint cannot exhaust memory.
const maxResponseSize = 8 << 20 // 8 MiB

// maxErrorSize bounds how much of an error response is read for its code.
const maxErrorSize = 4 << 10

// CodePrincipalRefused is the `code` of the IAM API's 403 when it refuses the
// principal: an agent that is suspended, or not held to the accountable its
// run names. No other 403 is a refusal.
const CodePrincipalRefused = "principal_refused"

// Credential turns the caller's Authorization header into the one sent to the
// policy source: the caller's token exchanged for one addressed to the policy
// source (RFC 8693). The token the service received is addressed to the
// service, not to the policy source. An error whose TokenRejected method
// returns true is ErrTokenRejected; any other is an outage.
type Credential func(ctx context.Context, authorization string) (string, error)

type exchangingFetcher struct {
	baseURL    string
	credential Credential
	client     *http.Client
}

// NewHTTPFetcher returns the fetcher for the IAM API at baseURL, called with
// what credential makes of the caller's token, whoever the caller is. A nil
// client is http.DefaultClient.
func NewHTTPFetcher(baseURL string, credential Credential, client *http.Client) (PolicyFetcher, error) {
	baseURL = strings.TrimRight(baseURL, "/")
	if baseURL == "" || credential == nil {
		return nil, errors.New("iam: the IAM API's URL and a credential are required")
	}
	if client == nil {
		client = http.DefaultClient
	}
	return &exchangingFetcher{baseURL: baseURL, credential: credential, client: client}, nil
}

func (f *exchangingFetcher) FetchPolicies(ctx context.Context, _, principalID, authorization, etag string) (FetchResult, error) {
	exchanged, err := exchange(ctx, f.credential, authorization)
	if err != nil {
		return FetchResult{}, err
	}
	return get(ctx, f.client, f.baseURL, principalID, exchanged, etag)
}

// HTTPFetcher is the fetcher of a service that has not moved to
// NewHTTPFetcher: it passes the caller's own token on to the IAM API.
//
// Deprecated: use NewHTTPFetcher, which never does.
type HTTPFetcher struct {
	BaseURL string
	Client  *http.Client

	// Credential, when set, is called as a Credential is, except for an app
	// principal. Nil passes the caller's header on unchanged.
	Credential func(ctx context.Context, authorization string) (string, error)
}

func (f *HTTPFetcher) FetchPolicies(ctx context.Context, _, principalID, authorization, etag string) (FetchResult, error) {
	p, _ := PrincipalFromContext(ctx)
	if f.Credential != nil && authorization != "" && p.Kind != KindApp {
		var err error
		if authorization, err = exchange(ctx, f.Credential, authorization); err != nil {
			return FetchResult{}, err
		}
	}
	client := f.Client
	if client == nil {
		client = http.DefaultClient
	}
	return get(ctx, client, strings.TrimRight(f.BaseURL, "/"), principalID, authorization, etag)
}

func exchange(ctx context.Context, credential Credential, authorization string) (string, error) {
	if authorization == "" {
		return "", fmt.Errorf("%w: the request carried none", ErrTokenRejected)
	}
	exchanged, err := credential(ctx, authorization)
	var rejected interface{ TokenRejected() bool }
	switch {
	case errors.As(err, &rejected) && rejected.TokenRejected():
		return "", fmt.Errorf("%w: %w", ErrTokenRejected, err)
	case err != nil:
		return "", fmt.Errorf("%w: credential: %w", ErrPolicySourceUnavailable, err)
	}
	return exchanged, nil
}

func get(ctx context.Context, client *http.Client, baseURL, principalID, authorization, etag string) (FetchResult, error) {
	endpoint := baseURL + "/principal/" + url.PathEscape(principalID) + "/policies/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return FetchResult{}, err
	}
	req.Header.Set("Accept", "application/json")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := client.Do(req)
	if err != nil {
		return FetchResult{}, fmt.Errorf("%w: %w", ErrPolicySourceUnavailable, err)
	}
	defer resp.Body.Close() //nolint:errcheck

	// The statuses below are the ones the IAM OpenAPI spec documents for this
	// endpoint. Each maps to a different verdict for the caller, so they must
	// not collapse into one error.
	switch resp.StatusCode {
	case http.StatusOK:
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
		if err != nil {
			return FetchResult{}, fmt.Errorf("%w: reading policy set: %w", ErrPolicySourceUnavailable, err)
		}
		if len(raw) > maxResponseSize {
			return FetchResult{}, fmt.Errorf("%w: policy set response exceeds %d bytes", ErrPolicySourceUnavailable, maxResponseSize)
		}
		return FetchResult{Raw: raw, ETag: resp.Header.Get("ETag")}, nil

	case http.StatusNotModified:
		// A 304 confirms the validator we sent is still current; the response
		// carries no body and need not repeat the ETag.
		return FetchResult{NotModified: true, ETag: etag}, nil

	case http.StatusUnauthorized:
		return FetchResult{}, ErrTokenRejected

	case http.StatusUnprocessableEntity:
		return FetchResult{}, ErrPrincipalRejected

	case http.StatusForbidden:
		// The IAM API names its refusal of a principal. Any other 403 is not
		// that answer — a firewall in front of it, a set this caller may not
		// read — and must not cost the principal what is cached.
		var body struct {
			Code string `json:"code"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, maxErrorSize)).Decode(&body) == nil && body.Code == CodePrincipalRefused {
			return FetchResult{}, fmt.Errorf("%w: the policy source refuses the principal", ErrAccessDenied)
		}
		fallthrough

	default:
		// 429 is documented load shedding and 5xx is an outage; both are "try
		// again later", as is anything the spec does not list.
		return FetchResult{}, fmt.Errorf("%w: policy endpoint returned %s", ErrPolicySourceUnavailable, resp.Status)
	}
}
