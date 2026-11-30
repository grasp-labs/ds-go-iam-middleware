// Package principal adapts authenticated identities from request contexts for IAM.
package principal

import (
	"context"

	"github.com/google/uuid"
	"github.com/grasp-labs/ds-go-echo-middleware/v3/middleware/requestctx"
	"github.com/grasp-labs/ds-go-iam-middleware/iam"
)

// ResolvePrincipal reads the identity established by authentication for use as
// iam.Config.Principal. It requires a nonempty subject and a nonzero tenant UUID;
// missing or incomplete identities return iam.ErrNoPrincipal. It does not parse
// tokens, read legacy claims, or fetch policies.
func ResolvePrincipal(ctx context.Context) (iam.Principal, error) {
	principal, ok := requestctx.GetPrincipal(ctx)
	if !ok || principal.ID == "" || principal.TenantID == uuid.Nil {
		return iam.Principal{}, iam.ErrNoPrincipal
	}

	p := iam.Principal{
		ID:       principal.ID,
		TenantID: principal.TenantID.String(),
		Kind:     principal.Kind,
	}
	if principal.Run != nil {
		p.Accountable = principal.Run.Accountable
		p.Version = principal.Run.Version
	}
	return p, nil
}
