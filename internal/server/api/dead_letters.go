package api

import (
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/server/ingest"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Dead-letter store (0414): events the control plane refused.
//
//	GET    /api/v1/dead-letters?reason=       newest first, counts by reason (admin)
//	GET    /api/v1/dead-letters/{id}           one, with the event as sent
//	POST   /api/v1/dead-letters/{id}/replay    send it through ingest again
//	DELETE /api/v1/dead-letters/{id}           drop it

var (
	replayIngestOnce sync.Once
	replayIngest     *ingest.Service
)

// replayService is the ingest pipeline replays go through: the same one
// agents' uploads use, built once, with this server's notifier and webhooks
// so a replayed event that opens an incident is announced like any other.
func (s *Server) replayService() *ingest.Service {
	replayIngestOnce.Do(func() {
		svc := ingest.New(s.db, time.Now, metrics.New()).WithNotifier(s.notify)
		svc.SetWebhooks(s.webhooks)
		replayIngest = svc
	})
	return replayIngest
}

func (s *Server) handleListDeadLetters(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	rows, counts, err := s.db.ListDeadLetters(r.Context(), p.TenantID, r.URL.Query().Get("reason"), 200)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rows == nil {
		rows = []store.DeadLetter{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"dead_letters": rows, "by_reason": counts,
		"retention_days": int(store.DeadLetterRetention / (24 * time.Hour))})
}

func (s *Server) deadLetterID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed id")
		return id, false
	}
	return id, true
}

func (s *Server) handleGetDeadLetter(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, ok := s.deadLetterID(w, r)
	if !ok {
		return
	}
	d, err := s.db.GetDeadLetter(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrDeadLetterNotFound) {
		writeError(w, r, http.StatusNotFound, "no such refused event")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, d)
}

func (s *Server) handleReplayDeadLetter(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, ok := s.deadLetterID(w, r)
	if !ok {
		return
	}
	out, err := s.replayService().ReplayDeadLetter(r.Context(), p.TenantID, id)
	switch {
	case errors.Is(err, store.ErrDeadLetterNotFound):
		writeError(w, r, http.StatusNotFound, "no such refused event")
		return
	case errors.Is(err, ingest.ErrNotReplayable):
		writeError(w, r, http.StatusConflict, err.Error())
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "dead_letter.replay", "dead_letter", id.String(), map[string]any{"outcome": out.Outcome})
	writeJSON(w, r, http.StatusOK, out)
}

func (s *Server) handleDeleteDeadLetter(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, ok := s.deadLetterID(w, r)
	if !ok {
		return
	}
	if err := s.db.DeleteDeadLetter(r.Context(), p.TenantID, id); errors.Is(err, store.ErrDeadLetterNotFound) {
		writeError(w, r, http.StatusNotFound, "no such refused event")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "dead_letter.delete", "dead_letter", id.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": true})
}
