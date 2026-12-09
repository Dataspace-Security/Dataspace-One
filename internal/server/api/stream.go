package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Event streaming beyond SIEM forwarding (PRD 20, 0536).
//
//	GET    /api/v1/stream/consumers                     (owner, admin, auditor)
//	POST   /api/v1/stream/consumers                     {name, kinds, mode: pull|push, push_url} (owner, admin)
//	PUT    /api/v1/stream/consumers/{id}/enabled        {enabled}
//	DELETE /api/v1/stream/consumers/{id}
//	GET    /api/v1/stream/consumers/{id}/sse            Server-Sent Events from the consumer's cursor
//	GET    /api/v1/stream/consumers/{id}/events         one JSON page from the cursor (?after=, ?limit=)
//	POST   /api/v1/stream/consumers/{id}/ack            {cursor, count}: everything up to cursor is processed
//
// Delivery is at least once. A pull consumer's cursor moves only when it
// acknowledges; anything sent and not acknowledged is sent again on the
// next connection (an SSE client may also resume past what it acknowledged
// with Last-Event-ID, its own choice). A push consumer is sent signed
// batches by the server (RunPlatformSweeps) and its cursor moves only on a
// 2xx; a failure is retried with backoff, from the same cursor. A receiver
// must therefore tolerate duplicates: every record carries its outbox
// cursor and the id of what it describes.
//
// Reading a stream is an owner's, admin's or auditor's -- or a token's with
// the stream:read scope, whose account is Admin-level (apiKeyRole) -- because
// a stream can carry the audit log.

const (
	streamSSEDefaultWait = 5 * time.Minute
	streamPollInterval   = 2 * time.Second
	streamKeepalive      = 15 * time.Second
	streamPushBatch      = 500
	streamPushInterval   = 5 * time.Second
	streamPushTimeout    = 15 * time.Second
)

var streamNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,62}$`)

func streamReader(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return p, false
	}
	if !p.IsAdmin() && p.Role != "auditor" {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return p, false
	}
	return p, true
}

func (s *Server) streamConsumerOf(w http.ResponseWriter, r *http.Request, p tenancy.Principal) (store.StreamConsumer, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed consumer id")
		return store.StreamConsumer{}, false
	}
	c, err := s.db.GetStreamConsumer(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrStreamConsumerNotFound) {
		writeError(w, r, http.StatusNotFound, "no such stream consumer")
		return c, false
	}
	if err != nil {
		s.fail(w, r, err)
		return c, false
	}
	return c, true
}

func (s *Server) handleListStreamConsumers(w http.ResponseWriter, r *http.Request) {
	p, ok := streamReader(w, r)
	if !ok {
		return
	}
	cs, err := s.db.ListStreamConsumers(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"consumers": cs, "kinds": store.StreamKinds, "retention_days": int(store.StreamRetention.Hours() / 24),
	})
}

type createStreamBody struct {
	Name    string   `json:"name"`
	Kinds   []string `json:"kinds"`
	Mode    string   `json:"mode"`
	PushURL string   `json:"push_url"`
}

func (s *Server) handleCreateStreamConsumer(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var b createStreamBody
	if err := decodeJSON(w, r, &b); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	b.Name = strings.TrimSpace(b.Name)
	if !streamNameRE.MatchString(b.Name) {
		writeError(w, r, http.StatusBadRequest, "name: 2-63 lower-case letters, digits, - or _")
		return
	}
	var kinds []string
	for _, k := range b.Kinds {
		if !slices.Contains(store.StreamKinds, k) {
			writeError(w, r, http.StatusBadRequest, "kinds are event, incident and audit")
			return
		}
		if !slices.Contains(kinds, k) {
			kinds = append(kinds, k)
		}
	}
	if len(kinds) == 0 {
		writeError(w, r, http.StatusBadRequest, "choose at least one of event, incident, audit")
		return
	}
	c := store.StreamConsumer{TenantID: p.TenantID, Name: b.Name, Kinds: kinds, Mode: b.Mode}
	var secret string
	switch b.Mode {
	case "pull":
	case "push":
		u, err := url.Parse(strings.TrimSpace(b.PushURL))
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(b.PushURL) > 500 {
			writeError(w, r, http.StatusBadRequest, "push_url must be an https:// address without credentials in it")
			return
		}
		if s.sealer == nil {
			writeError(w, r, http.StatusServiceUnavailable, "this deployment has no key to seal the signing secret with")
			return
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			s.fail(w, r, err)
			return
		}
		secret = hex.EncodeToString(raw)
		sealed, err := s.sealer.Seal(r.Context(), []byte(secret))
		if err != nil {
			s.fail(w, r, err)
			return
		}
		c.PushURL, c.SecretSealed = u.String(), sealed
	default:
		writeError(w, r, http.StatusBadRequest, "mode must be pull or push")
		return
	}
	err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		if c, err = s.db.CreateStreamConsumerTx(ctx, tx, c, p.UserID); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "stream.consumer.create", "stream_consumer", c.ID.String(), map[string]any{
			"name": c.Name, "kinds": c.Kinds, "mode": c.Mode, "push_url": c.PushURL,
		})
	})
	if errors.Is(err, store.ErrStreamConsumerExists) {
		writeError(w, r, http.StatusConflict, "a stream consumer with that name already exists")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := map[string]any{"consumer": c}
	if secret != "" {
		// Shown once: the receiver checks X-DSS-Signature with it.
		out["signing_secret"] = secret
	}
	writeJSON(w, r, http.StatusCreated, out)
}

func (s *Server) handleSetStreamConsumerEnabled(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	c, ok := s.streamConsumerOf(w, r, p)
	if !ok {
		return
	}
	var b struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &b); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.db.SetStreamConsumerEnabledTx(ctx, tx, c.ID, b.Enabled); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "stream.consumer.enabled", "stream_consumer", c.ID.String(), map[string]any{
			"name": c.Name, "enabled": b.Enabled,
		})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c.Enabled = b.Enabled
	writeJSON(w, r, http.StatusOK, c)
}

func (s *Server) handleDeleteStreamConsumer(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	c, ok := s.streamConsumerOf(w, r, p)
	if !ok {
		return
	}
	err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := s.db.DeleteStreamConsumerTx(ctx, tx, c.ID); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "stream.consumer.delete", "stream_consumer", c.ID.String(), map[string]any{"name": c.Name})
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// pullConsumer resolves a consumer a reader may pull from.
func (s *Server) pullConsumer(w http.ResponseWriter, r *http.Request) (tenancy.Principal, store.StreamConsumer, bool) {
	p, ok := streamReader(w, r)
	if !ok {
		return p, store.StreamConsumer{}, false
	}
	c, ok := s.streamConsumerOf(w, r, p)
	if !ok {
		return p, c, false
	}
	if c.Mode != "pull" {
		writeError(w, r, http.StatusConflict, "this consumer is pushed to; it cannot be pulled from")
		return p, c, false
	}
	if !c.Enabled {
		writeError(w, r, http.StatusConflict, "this consumer is paused")
		return p, c, false
	}
	return p, c, true
}

// startCursor is where a read begins: the consumer's acknowledged cursor,
// or a later one the reader names (after=, Last-Event-ID). A reader can
// never go back past what it acknowledged.
func startCursor(c store.StreamConsumer, named string) (store.StreamCursor, error) {
	cur, err := store.ParseStreamCursor(c.Cursor)
	if err != nil {
		return cur, err
	}
	if named == "" {
		return cur, nil
	}
	n, err := store.ParseStreamCursor(named)
	if err != nil {
		return cur, err
	}
	if cur.Less(n) {
		return n, nil
	}
	return cur, nil
}

func (s *Server) handleStreamEvents(w http.ResponseWriter, r *http.Request) {
	p, c, ok := s.pullConsumer(w, r)
	if !ok {
		return
	}
	from, err := startCursor(c, r.URL.Query().Get("after"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed cursor")
		return
	}
	limit := 500
	if v := r.URL.Query().Get("limit"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil || limit < 1 || limit > 1000 {
			writeError(w, r, http.StatusBadRequest, "limit must be 1-1000")
			return
		}
	}
	recs, err := s.db.ReadStream(r.Context(), p.TenantID, c.Kinds, from, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	next := from.String()
	if len(recs) > 0 {
		next = recs[len(recs)-1].Cursor
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"records": recs, "next_cursor": next, "acknowledged": c.Cursor})
}

func (s *Server) handleStreamSSE(w http.ResponseWriter, r *http.Request) {
	p, c, ok := s.pullConsumer(w, r)
	if !ok {
		return
	}
	from, err := startCursor(c, firstNonEmptyString(r.Header.Get("Last-Event-ID"), r.URL.Query().Get("after")))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed cursor")
		return
	}
	wait := streamSSEDefaultWait
	if v := r.URL.Query().Get("wait"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 300 {
			writeError(w, r, http.StatusBadRequest, "wait must be 0-300 seconds")
			return
		}
		wait = time.Duration(n) * time.Second
	}
	flusher, _ := w.(http.Flusher)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, "retry: 5000\n: acknowledged %s\n\n", c.Cursor)
	if flusher != nil {
		flusher.Flush()
	}
	deadline := time.Now().Add(wait)
	lastWrite := time.Now()
	for {
		recs, err := s.db.ReadStream(r.Context(), p.TenantID, c.Kinds, from, 200)
		if err != nil {
			if r.Context().Err() == nil {
				s.log.Warn("stream sse read", "err", err)
			}
			return
		}
		for _, rec := range recs {
			b, _ := json.Marshal(rec)
			if _, err := fmt.Fprintf(w, "id: %s\nevent: %s\ndata: %s\n\n", rec.Cursor, rec.Kind, b); err != nil {
				return
			}
			from, _ = store.ParseStreamCursor(rec.Cursor)
		}
		if len(recs) > 0 {
			lastWrite = time.Now()
			if flusher != nil {
				flusher.Flush()
			}
			if len(recs) == 200 {
				continue // more is waiting; no pause
			}
		}
		if !time.Now().Before(deadline) {
			return
		}
		if time.Since(lastWrite) >= streamKeepalive {
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			lastWrite = time.Now()
			if flusher != nil {
				flusher.Flush()
			}
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(streamPollInterval):
		}
	}
}

func (s *Server) handleStreamAck(w http.ResponseWriter, r *http.Request) {
	p, c, ok := s.pullConsumer(w, r)
	if !ok {
		return
	}
	var b struct {
		Cursor string `json:"cursor"`
		Count  int    `json:"count"`
	}
	if err := decodeJSON(w, r, &b); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	to, err := store.ParseStreamCursor(b.Cursor)
	if err != nil || b.Count < 0 {
		writeError(w, r, http.StatusBadRequest, "cursor must be one a read returned")
		return
	}
	cur, err := s.db.AckStream(r.Context(), p.TenantID, c.ID, to, b.Count, time.Now())
	if errors.Is(err, store.ErrStreamCursorAhead) {
		writeError(w, r, http.StatusBadRequest, "that cursor is past anything delivered")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"cursor": cur})
}

// --- Push ----------------------------------------------------------------------

// signStream is the X-DSS-Signature value for a body sent at t: HMAC-SHA256
// over "<unix seconds>.<body>", the same construction as the webhook
// signatures, so a receiver can refuse a replayed or altered batch.
func signStream(secret []byte, t time.Time, body []byte) string {
	m := hmac.New(sha256.New, secret)
	ts := strconv.FormatInt(t.Unix(), 10)
	m.Write([]byte(ts + "."))
	m.Write(body)
	return "t=" + ts + ",v1=" + hex.EncodeToString(m.Sum(nil))
}

// streamPushPass sends one batch to every push consumer that is due.
func (s *Server) streamPushPass(ctx context.Context, now time.Time) {
	due, err := s.db.DuePushConsumers(ctx, now, 50)
	if err != nil {
		s.log.Warn("stream push: list consumers", "err", err)
		return
	}
	if len(due) == 0 || s.sealer == nil {
		return
	}
	client := s.streamClient
	if client == nil {
		client = &http.Client{
			Timeout:   streamPushTimeout,
			Transport: &http.Transport{DialContext: s.siemReach.DialContext(10 * time.Second), TLSHandshakeTimeout: 10 * time.Second},
			// A redirect could lead anywhere the reach policy did not check.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	for _, c := range due {
		s.pushOne(ctx, client, c, now)
	}
}

func (s *Server) pushOne(ctx context.Context, client *http.Client, c store.StreamConsumer, now time.Time) {
	from, err := store.ParseStreamCursor(c.Cursor)
	if err != nil {
		return
	}
	recs, err := s.db.ReadStream(ctx, c.TenantID, c.Kinds, from, streamPushBatch)
	if err != nil || len(recs) == 0 {
		return
	}
	secret, err := s.sealer.Open(ctx, c.SecretSealed)
	if err != nil {
		s.log.Warn("stream push: open secret", "err", err, "consumer", c.ID)
		return
	}
	last := recs[len(recs)-1].Cursor
	body, _ := json.Marshal(map[string]any{"consumer": c.Name, "cursor": last, "records": recs})
	fail := func(msg string) {
		backoff := time.Duration(1<<min(c.Failures, 8)) * 10 * time.Second
		if backoff > time.Hour {
			backoff = time.Hour
		}
		if err := s.db.NoteStreamPushFailure(ctx, c.TenantID, c.ID, msg, now.Add(backoff), now); err != nil {
			s.log.Warn("stream push: record failure", "err", err)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.PushURL, bytes.NewReader(body))
	if err != nil {
		fail("the push address is not usable")
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "dssone-stream/1")
	req.Header.Set("X-DSS-Consumer", c.Name)
	req.Header.Set("X-DSS-Signature", signStream(secret, now, body))
	resp, err := client.Do(req)
	if err != nil {
		fail("could not deliver: " + scrubErr(err))
		return
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		fail(fmt.Sprintf("the receiver answered %d", resp.StatusCode))
		return
	}
	to, _ := store.ParseStreamCursor(last)
	if _, err := s.db.AckStream(ctx, c.TenantID, c.ID, to, len(recs), now); err != nil {
		s.log.Warn("stream push: move cursor", "err", err, "consumer", c.ID)
	}
}

func scrubErr(err error) string {
	msg := err.Error()
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return msg
}

// RunPlatformSweeps runs this file's and jit.go's background work until ctx
// ends: stream pushes every few seconds, the JIT expiry audit every minute,
// and outbox pruning every hour. Each is safe on every replica (rows are
// claimed under locks, and a duplicate push is within at-least-once).
func (s *Server) RunPlatformSweeps(ctx context.Context) {
	push := time.NewTicker(streamPushInterval)
	jit := time.NewTicker(jitSweepInterval)
	prune := time.NewTicker(time.Hour)
	defer push.Stop()
	defer jit.Stop()
	defer prune.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-push.C:
			s.streamPushPass(ctx, now)
		case now := <-jit.C:
			s.jitExpiryPass(ctx, now)
		case now := <-prune.C:
			if n, err := s.db.PruneStream(ctx, now); err != nil {
				s.log.Warn("stream prune", "err", err)
			} else if n > 0 {
				s.log.Info("stream outbox pruned", "rows", n)
			}
		}
	}
}

// StreamPushPass and JITExpiryPass expose one pass each, for tests and
// operators' one-off runs.
func (s *Server) StreamPushPass(ctx context.Context, now time.Time) { s.streamPushPass(ctx, now) }

// JITExpiryPass is one pass of the JIT expiry audit.
func (s *Server) JITExpiryPass(ctx context.Context, now time.Time) { s.jitExpiryPass(ctx, now) }
