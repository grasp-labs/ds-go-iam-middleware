// Package principal adapts authenticated identities from request contexts for IAM.
package principal

import (
	"context"

	"github.com/google/uuid"
	requestctxv3 "github.com/grasp-labs/ds-go-echo-middleware/v3/middleware/requestctx"
	"github.com/grasp-labs/ds-go-echo-middleware/v4/middleware/requestctx"
	"github.com/grasp-labs/ds-go-iam-middleware/iam"
)

// ResolvePrincipal reads the identity established by authentication for use as
// iam.Config.Principal. It requires a nonempty subject and a nonzero tenant UUID;
// missing or incomplete identities return iam.ErrNoPrincipal. It does not parse
// tokens, read legacy claims, or fetch policies.
//
// The identity is the one ds-go-echo-middleware v4 established, or v3 for a
// service that has not moved to v4 yet.
func ResolvePrincipal(ctx context.Context) (iam.Principal, error) {
	var (
		p      iam.Principal
		tenant uuid.UUID
	)
	if v4, ok := requestctx.GetPrincipal(ctx); ok {
		p, tenant = iam.Principal{ID: v4.ID, Kind: v4.Kind}, v4.TenantID
		if v4.Run != nil {
			p.Accountable, p.Version = v4.Run.Accountable, v4.Run.Version
		}
	} else if v3, ok := requestctxv3.GetPrincipal(ctx); ok {
		p, tenant = iam.Principal{ID: v3.ID, Kind: v3.Kind}, v3.TenantID
		if v3.Run != nil {
			p.Accountable, p.Version = v3.Run.Accountable, v3.Run.Version
		}
	}
	if p.ID == "" || tenant == uuid.Nil {
		return iam.Principal{}, iam.ErrNoPrincipal
	}
	p.TenantID = tenant.String()
	return p, nil
}
