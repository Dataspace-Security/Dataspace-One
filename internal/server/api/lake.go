package api

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/lake"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// The log-lake query and export API.
//
//	GET /api/v1/lake/events   one JSON page of records plus next_cursor
//	GET /api/v1/lake/export   the whole range as NDJSON, optionally gzipped
//
// Both are for owner, admin and auditor. Raw event telemetry across a whole
// range is a governance and forensics surface, not part of triaging one
// incident, so an analyst is deliberately outside it -- the same line the audit
// log draws (requireAuditor), widened to name the roles exactly because
// requireAuditor's own rule is "admin or auditor" and admin here means owner too.
//
// The tenant is read from the Principal and from nowhere else. There is no
// tenant parameter and none is looked at, so a crafted query string has nothing
// to bind to; lake.Source.Query additionally drops any record whose tenant_id
// differs. Records carry no evidence bytes by construction (lake.Record).
//
// When the lake is disabled both answer 404, before the role check, so a
// deployment without a lake does not reveal anything about the caller's role.

// The lake is gated on export.read (owner, admin, auditor in the built-in
// matrix; see internal/server/rbac), via lakeGuard.

// parseLakeQuery reads from, to, limit, cursor and the optional filters.
// to defaults to now and from to to minus 24 hours.
func parseLakeQuery(r *http.Request, now time.Time) (lake.Query, error) {
	v := r.URL.Query()
	q := lake.Query{
		To:      now.UTC(),
		Cursor:  v.Get("cursor"),
		Channel: strings.ToLower(strings.TrimSpace(v.Get("channel"))),
		Verdict: strings.ToLower(strings.TrimSpace(v.Get("verdict"))),
	}
	if s := v.Get("to"); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return q, errors.New("'to' must be an RFC 3339 timestamp")
		}
		q.To = t.UTC()
	}
	q.From = q.To.Add(-24 * time.Hour)
	if s := v.Get("from"); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return q, errors.New("'from' must be an RFC 3339 timestamp")
		}
		q.From = t.UTC()
	}
	if s := v.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			return q, errors.New("'limit' must be an integer")
		}
		q.Limit = n
	}
	if s := v.Get("device_id"); s != "" {
		id, err := uuid.Parse(s)
		if err != nil {
			return q, errors.New("'device_id' must be a UUID")
		}
		q.DeviceID = id
	}
	if _, err := q.Validate(); err != nil {
		return q, err
	}
	return q, nil
}

// lakeClientError reports whether err is the caller's mistake (a 400) rather
// than a failure of ours.
func lakeClientError(err error) bool {
	return errors.Is(err, lake.ErrBadRange) || errors.Is(err, lake.ErrRangeTooLarge) ||
		errors.Is(err, lake.ErrLimitTooLarge) || errors.Is(err, lake.ErrBadCursor)
}

// lakeGuard answers the 404 and the role check. ok is false when it has
// already written the response.
func (s *Server) lakeGuard(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	if !s.lakeEnabled || s.lake == nil {
		writeError(w, r, http.StatusNotFound, "the log lake is not enabled on this deployment")
		return tenancy.Principal{}, false
	}
	return s.require(w, r, rbac.ExportRead)
}

// handleLakeEvents returns one page of the caller's lake records.
func (s *Server) handleLakeEvents(w http.ResponseWriter, r *http.Request) {
	p, ok := s.lakeGuard(w, r)
	if !ok {
		return
	}
	tenantID := p.TenantID
	q, err := parseLakeQuery(r, time.Now())
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	// An export follows the pseudonym setting: a record shows the user the
	// way the caller sees users in lists. Cases opened since are not
	// consulted; the export is a bulk feed, not a case file.
	view := s.peopleView(r)
	records := []lake.Record{}
	next, err := s.lake.Query(r.Context(), tenantID, q, func(rec lake.Record) error {
		rec = showLakeRecord(view, rec)
		records = append(records, rec)
		return nil
	})
	if err != nil {
		if lakeClientError(err) {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		s.fail(w, r, err)
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"records":     records,
		"next_cursor": next,
	})
}

// handleLakeExport streams the whole requested range as NDJSON.
//
// Paged internally at lake.MaxLimit so memory stays flat however large the
// range. Once the first byte is written the status is committed, so a failure
// mid-stream can only truncate the body; it is logged and the export is still
// audited with the count actually written.
func (s *Server) handleLakeExport(w http.ResponseWriter, r *http.Request) {
	p, ok := s.lakeGuard(w, r)
	if !ok {
		return
	}
	tenantID := p.TenantID
	q, err := parseLakeQuery(r, time.Now())
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	q.Cursor = "" // an export is always the whole range
	q.Limit = lake.MaxLimit

	gz := strings.Contains(strings.ToLower(r.Header.Get("Accept-Encoding")), "gzip")
	name := "lake-" + q.From.Format("20060102T150405Z") + "-" + q.To.Format("20060102T150405Z") + ".ndjson"
	w.Header().Set("Content-Type", lake.ContentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Add("Vary", "Accept-Encoding")
	if gz {
		w.Header().Set("Content-Encoding", "gzip")
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.WriteHeader(http.StatusOK)

	var out io.Writer = w
	var zw *gzip.Writer
	if gz {
		zw = gzip.NewWriter(w)
		out = zw
	}
	enc := json.NewEncoder(out)
	view := s.peopleView(r)

	var count int64
	var exportErr error
	for {
		next, err := s.lake.Query(r.Context(), tenantID, q, func(rec lake.Record) error {
			rec = showLakeRecord(view, rec)
			if err := enc.Encode(rec); err != nil {
				return err
			}
			count++
			return nil
		})
		if err != nil {
			exportErr = err
			break
		}
		if next == "" {
			break
		}
		q.Cursor = next
	}
	if zw != nil {
		if err := zw.Close(); err != nil && exportErr == nil {
			exportErr = err
		}
	}
	if exportErr != nil {
		s.log.Warn("lake export ended early", "tenant", tenantID, "records", count, "err", exportErr)
	}

	// Audited whether or not it completed: the records that left are what the
	// log must show. Query parameters other than the range are not recorded
	// beyond the filters, which are not sensitive.
	s.auditOn(r, p, "lake.exported", "tenant", tenantID.String(), map[string]any{
		"from":     q.From.Format(time.RFC3339),
		"to":       q.To.Format(time.RFC3339),
		"records":  count,
		"gzip":     gz,
		"channel":  q.Channel,
		"verdict":  q.Verdict,
		"complete": exportErr == nil,
	})
}
