package store

import (
	"context"
	"errors"
	"time"

	"github.com/chainseer-xyz/deckard/internal/model"
)

// ErrResourceDeletionConflict means the finding changed or deletion was not proven.
var ErrResourceDeletionConflict = errors.New("resource deletion not verified or finding changed")

// ResourceDeletion is an explicit operator action, never scanner completeness.
// Verify runs under the inventory identity lock against the current finding.
type ResourceDeletion struct {
	Fingerprint string
	LastSeen    time.Time
	Actor, Note string
	DryRun      bool
	Verify      func(context.Context, model.Finding) (map[string]any, error)
}

// ResourceDeletionStore is optional: stores without the transactional lifecycle
// implementation must refuse the operation rather than resolve unsafely.
type ResourceDeletionStore interface {
	ResolveDeletedResource(context.Context, int64, ResourceDeletion, time.Time) (model.Finding, map[string]any, error)
}
