package approval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/grasp-labs/ds-go-iam-middleware/v2/iam"
)

// covered reports whether a consent of the caller's covers their call to tool
// in session. A caller who may not look consents up is covered by none.
//
// It is the one request made for every asked call a consent may skip, so a
// lookup that found a consent is reused for as long as ds-config says it may
// be. One that found none is not: a consent given with an answer counts on
// the next call.
func (g *Gate) covered(ctx context.Context, tool, session string) (bool, error) {
	key := caller(ctx) + "\x00" + tool + "\x00" + session
	if g.consents.holds(key) {
		return true, nil
	}
	query := url.Values{"tool": {tool}, "limit": {"1"}}
	if session != "" {
		query.Set("session_id", session)
	}
	var found struct {
		Data []json.RawMessage `json:"data"`
	}
	header, err := g.do(ctx, http.MethodGet, "/llm/governance-consent/covering/?"+query.Encode(), nil, &found)
	var refused *ConfigError
	switch {
	case errors.As(err, &refused) && refused.Status == http.StatusForbidden:
		return false, nil
	case err != nil:
		return false, err
	case len(found.Data) == 0:
		return false, nil
	}
	g.consents.keep(key, maxAge(header))
	return true, nil
}

// ask records calls as ones the caller wants to make and returns the
// approval's id. Asked again while an earlier ask stands, ds-config answers
// with that one, and approved reports that a person has said yes to it.
func (g *Gate) ask(ctx context.Context, calls []Call, session string, consentable bool) (id string, approved bool, err error) {
	body := struct {
		Calls       []Call  `json:"calls"`
		SessionID   *string `json:"session_id,omitempty"`
		Consentable bool    `json:"consentable"`
	}{Calls: calls, Consentable: consentable}
	if session != "" {
		body.SessionID = &session
	}
	var asked struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if _, err := g.do(ctx, http.MethodPost, "/llm/governance-approval/", body, &asked); err != nil {
		return "", false, err
	}
	if asked.ID == "" {
		return "", false, &ConfigError{Op: "POST /llm/governance-approval/", Message: "the ask was recorded without an id"}
	}
	return asked.ID, asked.Status == "approved", nil
}

// used names a listed call to ds-config.
type used struct {
	Tool           string `json:"tool"`
	ParametersHash string `json:"parameters_hash"`
	OperationKey   string `json:"operation_key,omitempty"`
}

// claim takes the one use approval id holds for the call. ds-config refuses an
// approval that is not the caller's, not approved, used, expired, or that does
// not list this tool with these arguments. It admits a used one again under the
// operation key it was used under, a bounded number of times.
func (g *Gate) claim(ctx context.Context, id string, c Call) error {
	_, err := g.do(ctx, http.MethodPost, "/llm/governance-approval/"+id+"/claim/", used{c.Tool, c.ParametersHash, c.OperationKey}, nil)
	return err
}

// settleTimeout bounds the report of how a claimed call ended.
const settleTimeout = 10 * time.Second

// settle reports how a claimed call ended. The request may be over by now,
// cancelled or timed out, and the report is still owed: without it the
// approval reads as running forever.
func (g *Gate) settle(ctx context.Context, id string, c Call, e Ending) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), settleTimeout)
	defer cancel()

	body := struct {
		used
		ResultRef   string  `json:"result_ref,omitempty"`
		ErrorClass  *string `json:"error_class,omitempty"`
		ErrorDetail *string `json:"error_detail,omitempty"`
	}{used: used{c.Tool, c.ParametersHash, c.OperationKey}, ResultRef: e.ResultRef}
	if e.ErrorClass != "" {
		detail := cutText(e.ErrorDetail)
		body.ErrorClass, body.ErrorDetail = &e.ErrorClass, &detail
	}
	_, err := g.do(ctx, http.MethodPost, "/llm/governance-approval/"+id+"/settle/", body, nil)
	return err
}

// maxRefusal bounds how much of a refusal's body is kept.
const maxRefusal = 16 << 10

// do sends one request to ds-config as the caller and decodes a 2xx body into
// out. Any other outcome is a *ConfigError.
func (g *Gate) do(ctx context.Context, method, path string, in, out any) (http.Header, error) {
	failed := func(why string, err error) (http.Header, error) {
		return nil, &ConfigError{Op: method + " " + path, Message: why + err.Error()}
	}
	var body io.Reader
	if in != nil {
		encoded, err := json.Marshal(in)
		if err != nil {
			return failed("encode request: ", err)
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.base+path, body)
	if err != nil {
		return failed("build request: ", err)
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if authorization := iam.Authorization(ctx); authorization != "" {
		req.Header.Set("Authorization", authorization)
	}

	resp, err := g.http.Do(req)
	if err != nil {
		return failed("", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		refusal, _ := io.ReadAll(io.LimitReader(resp.Body, maxRefusal))
		return nil, &ConfigError{Op: method + " " + path, Status: resp.StatusCode, Message: strings.TrimSpace(string(refusal))}
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return failed("decode response: ", err)
		}
	}
	return resp.Header, nil
}

// caller identifies who a lookup was made for: the principal and, for an
// agent, the person accountable for it, since an agent is covered by what
// that person gave it.
func caller(ctx context.Context) string {
	p, _ := iam.PrincipalFromContext(ctx)
	return p.TenantID + "\x00" + p.ID + "\x00" + p.Accountable
}

// maxAge is how long a response says it may be reused, from Cache-Control.
func maxAge(h http.Header) time.Duration {
	for _, directive := range strings.Split(h.Get("Cache-Control"), ",") {
		if seconds, ok := strings.CutPrefix(strings.TrimSpace(directive), "max-age="); ok {
			if n, err := strconv.Atoi(seconds); err == nil && n > 0 {
				return time.Duration(n) * time.Second
			}
		}
	}
	return 0
}

// maxConsents bounds the lookups remembered at once.
const maxConsents = 50_000

// consents remembers the lookups that found a consent, each until it may no
// longer be reused. A withdrawal therefore takes effect within that time.
type consents struct {
	mu    sync.Mutex
	until map[string]time.Time
}

func (c *consents) holds(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Before(c.until[key])
}

func (c *consents) keep(key string, d time.Duration) {
	if d <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.until == nil || len(c.until) >= maxConsents {
		// Forgetting costs a lookup and never a wrong answer.
		c.until = map[string]time.Time{}
	}
	c.until[key] = time.Now().Add(d)
}
