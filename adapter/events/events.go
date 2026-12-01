// Package events keeps a service's cached policy sets in step with ds-iam, by
// the change events ds-iam publishes.
package events

import (
	"github.com/google/uuid"
	"github.com/grasp-labs/ds-event-stream-go-sdk/models"

	"github.com/grasp-labs/ds-go-iam-middleware/v2/iam"
)

// Apply puts out of date what one ds-iam change may have altered: the
// tenant's policy sets, or every tenant's when the event cannot be confined
// to one. It never narrows further: which principals a group, a binding or an
// agent reaches is ds-iam's to know.
//
// Every process that caches must be given every event, so a service reads
// ds-iam's topic with a consumer group of the process's own.
func Apply(m *iam.Middleware, e models.EventJson) {
	switch e.Metadata["resource_type"] {
	case "action":
		// The action catalogue is part of no policy set.
	case "policy":
		// A policy the platform publishes is held in every tenant, and the
		// event does not say whether this is one.
		m.InvalidateAll()
	default:
		if e.TenantId == uuid.Nil {
			m.InvalidateAll()
			return
		}
		m.Invalidate(e.TenantId.String())
	}
}
