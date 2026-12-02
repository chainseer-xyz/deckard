package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/chainseer-xyz/deckard/internal/api/auth"
	"github.com/chainseer-xyz/deckard/internal/model"
	"github.com/chainseer-xyz/deckard/internal/source/kubernetes"
	"github.com/chainseer-xyz/deckard/internal/store"
)

func (s *Server) resolveResourceDeleted(w http.ResponseWriter, r *http.Request, id int64, req actionRequest) {
	actor := identityFrom(r.Context())
	if actor == nil || actor.Method == auth.MethodNone || collectorFrom(r.Context()) != nil {
		writeError(w, 403, "forbidden", "operator authentication required")
		return
	}
	if req.Fingerprint == "" || req.LastSeen == nil || req.Until != nil {
		writeError(w, 400, "invalid_body", "fingerprint and expected_last_seen are required; until is not supported")
		return
	}
	st, ok := s.d.Store.(store.ResourceDeletionStore)
	if !ok {
		writeError(w, 501, "unsupported", "resource deletion resolution is unavailable")
		return
	}
	dry := req.DryRun == nil || *req.DryRun
	f, proof, err := st.ResolveDeletedResource(r.Context(), id, store.ResourceDeletion{Fingerprint: req.Fingerprint, LastSeen: *req.LastSeen, Actor: actor.Actor(), Note: req.Note, DryRun: dry, Verify: func(ctx context.Context, f model.Finding) (map[string]any, error) {
		return kubernetes.VerifyResourceDeleted(ctx, s.d.Sources, f)
	}}, s.clock.Now())
	if err != nil {
		if errors.Is(err, store.ErrResourceDeletionConflict) {
			writeError(w, 409, "conflict", err.Error())
		} else {
			s.storeError(w, r, err)
		}
		return
	}
	writeJSON(w, 200, map[string]any{"dry_run": dry, "reason": "resource_deleted", "finding": f, "proof": proof})
}
