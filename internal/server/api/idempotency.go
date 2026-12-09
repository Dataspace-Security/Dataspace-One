package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Idempotency-Key support (PRD 23).
//
// A script that POSTs, times out and retries cannot know whether its first
// attempt created the thing. Sending an Idempotency-Key header makes the
// retry safe: the first request with a key runs and its response is stored
// for 24 hours; a retry with the same key and the same request gets the
// stored response back, marked Idempotent-Replayed: true, and the handler
// does not run again.
//
// The rules, which follow the IETF draft and Stripe's long-standing
// behaviour so a client library written for either works unchanged:
//
//   - Only state-changing methods (POST, PUT, PATCH, DELETE) take part. A key
//     on a GET is ignored.
//   - The key is per caller: a user's keys and an API token's keys are
//     separate, so two integrations choosing the same key cannot collide.
//   - The same key with a different request (method, path, query or body) is
//     a client bug and is refused with 422, not answered with the response to
//     the other request.
//   - A retry while the first request is still running gets 409 and should
//     retry later.
//   - A 5xx is not stored: the client's retry runs again. Everything else,
//     including a 4xx, is stored and replayed -- a validation error does not
//     turn into success because it was sent twice.
//
// The middleware runs after authentication, the account gate and the rate
// limit, and before the handler, so a replay is still authenticated and
// still counted -- it just does not repeat the work.

const (
	idempotencyHeader   = "Idempotency-Key"
	idempotencyReplayed = "Idempotent-Replayed"
	idempotencyTTL      = 24 * time.Hour
	// idempotencyMaxBody bounds the request bodies a key can cover. The
	// fingerprint needs the whole body; anything larger is an upload, which
	// has its own content hash to deduplicate on.
	idempotencyMaxBody = 8 << 20
	// idempotencyMaxStored bounds the stored response. Larger responses are
	// replayed as their status with an explanatory body.
	idempotencyMaxStored = 1 << 20
)

func idempotentMethod(m string) bool {
	switch m {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// validIdempotencyKey: 1 to 255 printable ASCII characters, no spaces.
func validIdempotencyKey(k string) bool {
	if len(k) == 0 || len(k) > 255 {
		return false
	}
	for i := 0; i < len(k); i++ {
		if k[i] < 0x21 || k[i] > 0x7e {
			return false
		}
	}
	return true
}

func idempotencyPrincipal(p tenancy.Principal) string {
	if p.ServiceAccountTokenID.String() != "00000000-0000-0000-0000-000000000000" {
		return "token:" + p.ServiceAccountTokenID.String()
	}
	return "user:" + p.UserID.String()
}

// serveIdempotent runs next, honouring an Idempotency-Key when the request
// carries one. Called by serveAuthenticated with the principal in hand.
func (s *Server) serveIdempotent(w http.ResponseWriter, r *http.Request, p tenancy.Principal, next http.HandlerFunc) {
	key := r.Header.Get(idempotencyHeader)
	if key == "" || !idempotentMethod(r.Method) {
		next(w, r)
		return
	}
	if !validIdempotencyKey(key) {
		writeErrorCode(w, r, http.StatusBadRequest, "idempotency_key_invalid",
			"Idempotency-Key must be 1 to 255 printable characters without spaces.", nil)
		return
	}
	if r.ContentLength > idempotencyMaxBody {
		writeErrorCode(w, r, http.StatusRequestEntityTooLarge, "idempotency_body_too_large",
			"Idempotency-Key is not supported on request bodies over 8 MiB; send the request without it.", nil)
		return
	}
	var body []byte
	if r.Body != nil {
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, idempotencyMaxBody+1))
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "could not read the request body")
			return
		}
		if len(body) > idempotencyMaxBody {
			writeErrorCode(w, r, http.StatusRequestEntityTooLarge, "idempotency_body_too_large",
				"Idempotency-Key is not supported on request bodies over 8 MiB; send the request without it.", nil)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	h := sha256.New()
	h.Write([]byte(r.Method + "\n" + r.URL.Path + "\n" + r.URL.RawQuery + "\n"))
	h.Write(body)
	hash := h.Sum(nil)

	who := idempotencyPrincipal(p)
	ctx := r.Context()
	claimed, rec, err := s.db.ClaimIdempotencyKey(ctx, p.TenantID, who, key, hash, r.Method, r.URL.Path, idempotencyTTL)
	if err != nil {
		// The key store being unavailable must not turn every keyed write
		// into a failure; but running without the guarantee the client asked
		// for silently would be worse than refusing. Refuse with 503 so the
		// client retries -- with the same key, which is the point.
		s.log.Warn("idempotency key store unavailable", "err", err, "request_id", RequestIDFrom(ctx))
		writeError(w, r, http.StatusServiceUnavailable, "could not record the Idempotency-Key; retry the request")
		return
	}
	if !claimed {
		switch {
		case !bytes.Equal(rec.RequestHash, hash):
			writeErrorCode(w, r, http.StatusUnprocessableEntity, "idempotency_key_reused",
				"This Idempotency-Key was already used for a different request. Use a new key for a new request.", nil)
		case rec.State != "completed":
			w.Header().Set("Retry-After", "1")
			writeErrorCode(w, r, http.StatusConflict, "idempotency_in_progress",
				"A request with this Idempotency-Key is still being processed. Retry shortly.", nil)
		default:
			s.metricsReg.Counter(metrics.IdempotentReplays, "Requests answered from a stored Idempotency-Key response.", nil, 1)
			replayIdempotent(w, rec.StatusCode, rec.ContentType, rec.Location, rec.Body, rec.BodyOmitted)
		}
		return
	}

	cw := &idemWriter{ResponseWriter: w, status: http.StatusOK}
	completed := false
	defer func() {
		if completed {
			return
		}
		// The handler panicked or never finished: let the retry run again.
		_ = s.db.ReleaseIdempotencyKey(context.WithoutCancel(r.Context()), p.TenantID, who, key)
	}()
	next(cw, r)
	completed = true

	bg := context.WithoutCancel(r.Context())
	if cw.status >= 500 {
		if err := s.db.ReleaseIdempotencyKey(bg, p.TenantID, who, key); err != nil {
			s.log.Warn("could not release idempotency key", "err", err)
		}
		return
	}
	stored, omitted := cw.buf.Bytes(), cw.overflow
	if omitted {
		stored = nil
	}
	if err := s.db.CompleteIdempotencyKey(bg, p.TenantID, who, key, cw.status,
		cw.Header().Get("Content-Type"), cw.Header().Get("Location"), stored, omitted); err != nil {
		s.log.Warn("could not store idempotent response", "err", err)
	}
}

func replayIdempotent(w http.ResponseWriter, status int, contentType, location string, body []byte, omitted bool) {
	h := w.Header()
	h.Set(idempotencyReplayed, "true")
	h.Set("Cache-Control", "no-store")
	if location != "" {
		h.Set("Location", location)
	}
	if omitted {
		h.Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"replayed":true,"note":"The original response was larger than 1 MiB and is not stored; the request was not run again."}`))
		return
	}
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// idemWriter passes the response through and keeps a copy of it, up to
// idempotencyMaxStored bytes.
type idemWriter struct {
	http.ResponseWriter
	status   int
	wrote    bool
	buf      bytes.Buffer
	overflow bool
}

func (c *idemWriter) WriteHeader(code int) {
	if !c.wrote {
		c.status, c.wrote = code, true
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *idemWriter) Write(p []byte) (int, error) {
	c.wrote = true
	if !c.overflow {
		if c.buf.Len()+len(p) > idempotencyMaxStored {
			c.overflow = true
			c.buf.Reset()
		} else {
			c.buf.Write(p)
		}
	}
	return c.ResponseWriter.Write(p)
}

func (c *idemWriter) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (c *idemWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }
