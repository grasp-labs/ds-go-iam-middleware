// Package approval is what a service does when a rule says ask.
//
// The rules answer a call with allow, ask or deny (iam.Decide). An ask means a
// person must say yes before the call runs, unless the caller has consented in
// advance and the rule lets a consent skip the question. The asks, their
// answers and the consents are kept by ds-config, and every request to it is
// made as the caller, with the caller's own token.
//
//	admission, err := gate.Admit(ctx, question, call, session, ref)
//	var required *approval.Required
//	switch {
//	case errors.As(err, &required):
//		// Nothing ran. Answer with required.ID; the caller repeats the call
//		// under it once a person has said yes.
//	case err != nil:
//		// Refused, or the rules or ds-config could not be read.
//	}
//	ref, failure := run()
//	admission.Settle(ctx, approval.Ending{ResultRef: ref, ErrorClass: class(failure), ErrorDetail: detail(failure)})
package approval

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/grasp-labs/ds-go-policy/crn"

	"github.com/grasp-labs/ds-go-iam-middleware/v2/iam"
)

// Outcome is what the rules say of a call.
type Outcome int

const (
	Denied Outcome = iota // the zero value, so an Outcome nobody set refuses
	Asked
	Allowed
)

func (o Outcome) String() string {
	return [...]string{"denied", "asked", "allowed"}[o]
}

// given is the value of Question.ConsentKey when a consent covers the call.
const given = "given"

// Question is a call as the rules are asked about it.
type Question struct {
	// Action is "{service}:{operationId}".
	Action string

	// Resources is what the call addresses. The rules are asked about each one
	// and the strictest answer holds. A call that addresses nothing is denied.
	Resources []crn.CRN

	// Context is the condition keys the service supplies.
	Context map[string]string

	// ConsentKey is the condition key that reads "given" when the caller's
	// consent covers the call, "tools:consent" in ds-tools. An ask whose
	// condition is that the key is not "given" may be skipped by a consent;
	// any other ask is asked every time.
	ConsentKey string
}

// Decide asks the rules about q, the caller having consented to nothing.
func Decide(ctx context.Context, q Question) (Outcome, error) {
	return q.decide(ctx, false)
}

func (q Question) decide(ctx context.Context, consented bool) (Outcome, error) {
	attrs := q.Context
	if consented {
		attrs = maps.Clone(q.Context)
		if attrs == nil {
			attrs = map[string]string{}
		}
		attrs[q.ConsentKey] = given
	}
	if len(q.Resources) == 0 {
		return Denied, nil
	}
	outcome := Allowed
	for _, resource := range q.Resources {
		switch d := iam.Decide(ctx, iam.Request{Action: q.Action, Resource: resource, Context: attrs}); {
		case d.Err != nil:
			return Denied, d.Err
		case d.Ask:
			outcome = Asked
		case !d.Allowed:
			return Denied, nil
		}
	}
	return outcome, nil
}

// ErrDenied reports that the rules refuse the call.
var ErrDenied = errors.New("approval: the rules refuse the call")

// ErrNoApproval reports a reference that is not an approval's id.
var ErrNoApproval = errors.New("approval: the reference is not an approval id")

// Required is the error of a call that waits for a person. Nothing ran.
type Required struct {
	// ID is the approval ds-config recorded. Once it is given, the caller
	// repeats the call, with ID as the reference or in the same conversation.
	ID string

	// Consentable reports that the rule lets a consent skip the question, so
	// the person may be offered to say yes for more than this once.
	Consentable bool
}

func (r *Required) Error() string {
	return "approval: the call waits for a person's approval " + r.ID
}

// Gate admits calls. The zero Gate has no ds-config to ask, and refuses every
// call the rules ask about.
type Gate struct {
	base     string
	http     *http.Client
	consents consents
}

// New returns a Gate whose asks, answers and consents are kept by the
// ds-config at baseURL, its API root. hc readdresses the caller's token to
// ds-config where the platform requires that.
func New(baseURL string, hc *http.Client) *Gate {
	return &Gate{base: strings.TrimRight(baseURL, "/"), http: hc}
}

// Admission is a call that may run now.
type Admission struct {
	gate *Gate
	ref  string
	call Call
}

// ApprovalRef is the approval the call runs under, or "" when it runs by the
// rules or by a consent.
func (a Admission) ApprovalRef() string { return a.ref }

// Ending is how a call that ran under an approval ended.
type Ending struct {
	// ResultRef names what the call left behind, where that can be named: the
	// job it started, the message it queued, the file it made.
	ResultRef string

	// ErrorClass and ErrorDetail are set when the call failed. A call with no
	// ErrorClass is done.
	ErrorClass, ErrorDetail string
}

// Settle reports how a call that ran under an approval ended. It is owed once
// the call has returned, whatever became of the request, so it does not stop
// when ctx does. It does nothing for a call that ran under no approval.
func (a Admission) Settle(ctx context.Context, e Ending) error {
	if a.ref == "" {
		return nil
	}
	return a.gate.settle(ctx, a.ref, a.call, e)
}

// Admit decides whether the caller's call runs now.
//
// session is the conversation the call is made in and ref the approval it is
// repeated under, both as the caller sent them, and either may be empty. A
// session that is not a UUID is no conversation. ref is read only when the
// rules ask: it takes the one use the approval holds for this call. Without
// ref, the same call repeated in the same conversation takes the use of the
// approval it was given.
//
// The error is ErrDenied when the rules refuse the call, *Required when a
// person must answer first, ErrNoApproval or a *ConfigError when ref cannot be
// used, a *ConfigError when ds-config fails, and iam's own when the rules
// could not be read.
func (g *Gate) Admit(ctx context.Context, q Question, c Call, session, ref string) (Admission, error) {
	switch outcome, err := g.decide(ctx, q); {
	case err != nil:
		return Admission{}, err
	case outcome == Denied:
		return Admission{}, ErrDenied
	case outcome == Allowed:
		return Admission{}, nil
	}

	if ref == "" {
		session = conversation(session)
		consentable, covered, err := g.consent(ctx, q, c.Tool, session)
		if err != nil || covered {
			return Admission{}, err
		}
		id, approved, err := g.ask(ctx, []Call{c}, session, consentable)
		if err != nil {
			return Admission{}, err
		}
		if !approved {
			return Admission{}, &Required{ID: id, Consentable: consentable}
		}
		ref = id
	}

	if uuid.Validate(ref) != nil {
		return Admission{}, ErrNoApproval
	}
	if err := g.claim(ctx, ref, c); err != nil {
		return Admission{}, err
	}
	return Admission{gate: g, ref: ref, call: c}, nil
}

// Item is one of several calls asked about together.
type Item struct {
	Question Question
	Call     Call
}

// AdmitAll decides calls that are about to be made one after another, and asks
// about those that wait for a person: once for the calls that address the
// same thing. Who may answer an ask follows from what its calls address, so
// calls that address different things never share one.
//
// outcomes[i] is the answer for items[i]: Allowed when it may run now, by the
// rules or by a consent. When any is Denied nothing is asked. Otherwise
// required[i] is the approval an Asked items[i] waits for, and the call is
// then made under it: Admit with required[i].ID as ref. required is nil when
// none waits.
func (g *Gate) AdmitAll(ctx context.Context, items []Item, session string) (outcomes []Outcome, required []*Required, err error) {
	outcomes = make([]Outcome, len(items))
	denied := false
	for i, item := range items {
		if outcomes[i], err = g.decide(ctx, item.Question); err != nil {
			return nil, nil, err
		}
		denied = denied || outcomes[i] == Denied
	}
	if denied {
		return outcomes, nil, nil
	}

	session = conversation(session)
	type ask struct {
		required *Required
		calls    []Call
	}
	var asks []*ask
	addressed := map[string]*ask{}
	required = make([]*Required, len(items))
	for i, item := range items {
		if outcomes[i] != Asked {
			continue
		}
		skippable, covered, err := g.consent(ctx, item.Question, item.Call.Tool, session)
		if err != nil {
			return nil, nil, err
		}
		if covered {
			outcomes[i] = Allowed
			continue
		}
		key := item.Call.address()
		a := addressed[key]
		if a == nil {
			a = &ask{required: &Required{Consentable: true}}
			addressed[key], asks = a, append(asks, a)
		}
		a.calls = append(a.calls, item.Call)
		a.required.Consentable = a.required.Consentable && skippable
		required[i] = a.required
	}
	if len(asks) == 0 {
		return outcomes, nil, nil
	}
	for _, a := range asks {
		if a.required.ID, _, err = g.ask(ctx, a.calls, session, a.required.Consentable); err != nil {
			return nil, nil, err
		}
	}
	return outcomes, required, nil
}

// decide is Decide, an ask being a refusal where there is nowhere to ask.
func (g *Gate) decide(ctx context.Context, q Question) (Outcome, error) {
	outcome, err := q.decide(ctx, false)
	if outcome == Asked && g.base == "" {
		outcome = Denied
	}
	return outcome, err
}

// consent reports whether the rule behind an ask lets a consent skip the
// question, and whether the caller has one that covers the call.
//
// The rule does when the call is allowed once consent is supplied. Only then
// is ds-config asked for a consent, so an ask that is asked every time costs
// no lookup.
func (g *Gate) consent(ctx context.Context, q Question, tool, session string) (consentable, covered bool, err error) {
	if consented, err := q.decide(ctx, true); err != nil || consented != Allowed {
		return false, false, err
	}
	covered, err = g.covered(ctx, tool, session)
	return true, covered, err
}

// conversation is session when it names a conversation, and "" otherwise.
func conversation(session string) string {
	if uuid.Validate(session) != nil {
		return ""
	}
	return session
}

// ConfigError is ds-config refusing a request, or failing to answer it.
type ConfigError struct {
	// Op is the request: its method and path.
	Op string

	// Status is ds-config's HTTP status, or 0 when it gave no answer that
	// could be read. Of an approval used as a reference: 403 is not the
	// caller's or does not list the call, 404 unknown, 409 not approved or
	// already used, 410 expired.
	Status int

	// Message is the body ds-config refused with, or why it gave no answer.
	Message string
}

func (e *ConfigError) Error() string {
	if e.Status == 0 {
		return fmt.Sprintf("approval: ds-config: %s: %s", e.Op, e.Message)
	}
	return fmt.Sprintf("approval: ds-config: %s → %d: %s", e.Op, e.Status, e.Message)
}
