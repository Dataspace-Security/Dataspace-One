package api_test

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// Evidence sealed at ingest is opened for a grant holder and reads exactly as
// the unsealed form did; the stored bytes do not contain the masked values.
func TestSealedEvidenceOpensForAGrantHolder(t *testing.T) {
	f := newFixture(t)
	plain := []byte(`[{"detector":"aadhaar","redacted":"XXXXXXXX9012","count":3}]`)
	sealed, err := f.sealer.Seal(context.Background(), plain)
	if err != nil {
		t.Fatal(err)
	}
	stored := append(append([]byte{}, store.SealedEvidencePrefix...), sealed...)
	if bytes.Contains(stored, []byte("9012")) {
		t.Fatal("the sealed form carries the masked value")
	}
	_, eventID := seedIncident(t, f, f.tenantA, stored)
	rec := f.do(t, http.MethodGet, "/api/v1/events/"+eventID.String()+"/evidence", "token-a-evidence")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "XXXXXXXX9012") {
		t.Fatalf("sealed evidence = %d %s", rec.Code, rec.Body)
	}
}
