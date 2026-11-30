package iam

import (
	"context"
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
	// principalID). authorization is the caller's Authorization header value,
	// forwarded so the policy source applies its own access control — an
	// in-process source that resolves from tenantID directly may ignore it, as
	// the HTTP source ignores tenantID (the bearer scopes the tenant). etag,
	// when non-empty, asks the source to answer NotModified if the set is
	// unchanged.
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

type HTTPFetcher struct {
	BaseURL string
	Client  *http.Client

	// Credential, when set, turns the caller's Authorization header into the
	// one sent to the policy source: the caller's token exchanged for one
	// addressed to the policy source (RFC 8693), which a token addressed only
	// to this service is not. An error whose TokenRejected method returns true
	// is ErrTokenRejected; any other is an outage. Nil forwards the caller's
	// header unchanged, as does an app principal: the IdP exchanges only user
	// and agent tokens.
	Credential func(ctx context.Context, authorization string) (string, error)
}

func (f *HTTPFetcher) FetchPolicies(ctx context.Context, _, principalID, authorization, etag string) (FetchResult, error) {
	endpoint := strings.TrimRight(f.BaseURL, "/") + "/principal/" + url.PathEscape(principalID) + "/policies/"

	p, _ := PrincipalFromContext(ctx)
	if f.Credential != nil && authorization != "" && p.Kind != KindApp {
		exchanged, err := f.Credential(ctx, authorization)
		var rejected interface{ TokenRejected() bool }
		switch {
		case errors.As(err, &rejected) && rejected.TokenRejected():
			return FetchResult{}, fmt.Errorf("%w: %w", ErrTokenRejected, err)
		case err != nil:
			return FetchResult{}, fmt.Errorf("%w: credential: %w", ErrPolicySourceUnavailable, err)
		}
		authorization = exchanged
	}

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

	client := f.Client
	if client == nil {
		client = http.DefaultClient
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

	default:
		// 429 is documented load shedding and 5xx is an outage; both are "try
		// again later", as is anything the spec does not list.
		return FetchResult{}, fmt.Errorf("%w: policy endpoint returned %s", ErrPolicySourceUnavailable, resp.Status)
	}
}
