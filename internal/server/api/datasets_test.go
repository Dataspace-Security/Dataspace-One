package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/dataset"
)

// customerCSV builds an export of a tenant's customers.
func customerCSV(rows int) (string, []string) {
	var b strings.Builder
	b.WriteString("name,email,mobile,account\n")
	sample := make([]string, 0, rows*4)
	for i := 0; i < rows; i++ {
		name := fmt.Sprintf("Priya Sharma %d", i)
		email := fmt.Sprintf("priya.sharma%d@acme-retail.in", i)
		mobile := fmt.Sprintf("98765%05d", i)
		account := fmt.Sprintf("5010023456%04d", i)
		fmt.Fprintf(&b, "%s,%s,%s,%s\n", name, email, mobile, account)
		sample = append(sample, name, email, mobile, account)
	}
	return b.String(), sample
}

// upload posts a CSV to the dataset endpoint.
func (f *fixture) upload(t *testing.T, token, name string, rows int, csv string) *httptest.ResponseRecorder {
	t.Helper()
	// Escaped, because a browser would escape it and httptest.NewRequest panics
	// on a target it cannot parse -- which would turn a test of the name check
	// into a test of the helper.
	target := fmt.Sprintf("/api/v1/datasets?name=%s&rows=%d", url.QueryEscape(name), rows)
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(csv))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

// --- The privacy property, end to end -------------------------------------

// TestTheUploadedDataNeverReachesTheDatabase is the claim the whole feature
// depends on, checked where a breach would actually happen rather than in the
// package that promises it.
//
// A tenant's customer list is the most valuable thing they will ever hand us. If
// a single value survives into a column, one leaked backup is the end of the
// company -- so this test reads the raw table bytes back and looks for them.
func TestTheUploadedDataNeverReachesTheDatabase(t *testing.T) {
	f := newFixture(t)
	csv, values := customerCSV(200)

	rec := f.upload(t, "token-a", "customers", 200, csv)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d, body %s", rec.Code, rec.Body)
	}

	conn := f.env.AdminConn(t)
	var bits []byte
	var fields string
	if err := conn.QueryRow(context.Background(), `
		select bits, fields::text from edm_datasets where tenant_id = $1 and name = 'customers'`,
		f.tenantA.ID).Scan(&bits, &fields); err != nil {
		t.Fatalf("read the stored dataset: %v", err)
	}

	for _, value := range values[:40] {
		if bytes.Contains(bits, []byte(value)) {
			t.Fatalf("the value %q is present in the stored index", value)
		}
		if strings.Contains(fields, value) {
			t.Fatalf("the value %q leaked into the fields column", value)
		}
	}

	// And nowhere else in the database either. A future column that quietly
	// held a row would be invisible to the check above.
	for _, value := range values[:10] {
		var found int
		if err := conn.QueryRow(context.Background(), `
			select count(*) from edm_datasets
			where tenant_id = $1 and (name like '%' || $2 || '%' or fields::text like '%' || $2 || '%')`,
			f.tenantA.ID, value).Scan(&found); err != nil {
			t.Fatal(err)
		}
		if found != 0 {
			t.Fatalf("the value %q was found in a text column", value)
		}
	}
}

// TestTheResponseCarriesCountsNotContent. An upload summary that echoed a row
// would put the data in a log, a browser history, and a proxy cache.
func TestTheResponseCarriesCountsNotContent(t *testing.T) {
	f := newFixture(t)
	csv, values := customerCSV(50)

	rec := f.upload(t, "token-a", "customers", 50, csv)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d", rec.Code)
	}

	body := rec.Body.String()
	for _, value := range values[:20] {
		if strings.Contains(body, value) {
			t.Fatalf("the response echoed %q", value)
		}
	}

	var summary dataset.Summary
	if err := json.Unmarshal(rec.Body.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Rows != 50 || summary.Indexed != 50 {
		t.Errorf("summary = %+v, want 50 rows indexed", summary)
	}
	// Column names are not data, and the console needs them.
	if len(summary.Fields) != 4 {
		t.Errorf("fields = %v, want the four column names", summary.Fields)
	}
}

// TestTheAuditEntryCarriesCountsNotContent. The audit log is hash-chained and
// retained differently from everything else; a customer row written into it is
// a row that cannot be deleted without breaking the chain.
func TestTheAuditEntryCarriesCountsNotContent(t *testing.T) {
	f := newFixture(t)
	csv, values := customerCSV(30)

	if rec := f.upload(t, "token-a", "customers", 30, csv); rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d", rec.Code)
	}

	conn := f.env.AdminConn(t)
	var detail string
	if err := conn.QueryRow(context.Background(), `
		select detail from audit_log where tenant_id = $1 and action = 'dataset.upload'`,
		f.tenantA.ID).Scan(&detail); err != nil {
		t.Fatalf("read the audit entry: %v", err)
	}
	for _, value := range values[:15] {
		if strings.Contains(detail, value) {
			t.Fatalf("the audit entry contains %q", value)
		}
	}
	if !strings.Contains(detail, "30") {
		t.Errorf("audit detail %q does not record the row count", detail)
	}
}

// --- Access -----------------------------------------------------------------

func TestUploadingADatasetRequiresAdmin(t *testing.T) {
	f := newFixture(t)
	csv, _ := customerCSV(10)

	if rec := f.upload(t, "", "customers", 10, csv); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous upload = %d, want 401", rec.Code)
	}
	if rec := f.upload(t, "token-a-analyst", "customers", 10, csv); rec.Code != http.StatusForbidden {
		t.Errorf("analyst upload = %d, want 403", rec.Code)
	}
}

func TestDatasetsDoNotCrossTenants(t *testing.T) {
	f := newFixture(t)
	csv, _ := customerCSV(20)

	if rec := f.upload(t, "token-a", "customers", 20, csv); rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d", rec.Code)
	}

	rec := f.do(t, http.MethodGet, "/api/v1/datasets", "token-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("tenant B list = %d", rec.Code)
	}
	var body struct {
		Datasets []json.RawMessage `json:"datasets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Datasets) != 0 {
		t.Errorf("tenant B sees %d of tenant A's datasets", len(body.Datasets))
	}
}

// --- Upload handling --------------------------------------------------------

func TestBadDatasetNamesAreRejected(t *testing.T) {
	f := newFixture(t)
	csv, _ := customerCSV(5)

	for _, name := range []string{"", "A", "has space", "../escape", strings.Repeat("x", 80)} {
		if rec := f.upload(t, "token-a", name, 5, csv); rec.Code != http.StatusBadRequest {
			t.Errorf("name %q = %d, want 400", name, rec.Code)
		}
	}
}

// TestAnExportWithTheWrongDelimiterIsReported rather than silently succeeding.
// "50000 rows, 0 indexed" is what tells a tenant their export is semicolon
// separated; a silent success gives them a policy that matches nothing.
// Excel writes semicolon-separated CSV wherever the decimal separator is a
// comma, and tabs and pipes are common database exports. Read as one column,
// such a file indexes every row as a single value -- which the two-field
// record rule can never match, so the dataset silently never fires. The
// delimiter is read off the header line instead.
func TestTheDelimiterIsDetectedFromTheHeader(t *testing.T) {
	for name, body := range map[string]string{
		"semicolon": "name;email;mobile\nPriya Sharma;priya@acme-retail.in;9876543210\n",
		"tab":       "name\temail\tmobile\nPriya Sharma\tpriya@acme-retail.in\t9876543210\n",
		"pipe":      "name|email|mobile\nPriya Sharma|priya@acme-retail.in|9876543210\n",
		"comma":     "name,email,mobile\nPriya Sharma,priya@acme-retail.in,9876543210\n",
	} {
		f := newFixture(t)
		rec := f.upload(t, "token-a", "customers", 1, body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s: upload = %d, body %s", name, rec.Code, rec.Body)
		}
		var summary dataset.Summary
		if err := json.Unmarshal(rec.Body.Bytes(), &summary); err != nil {
			t.Fatal(err)
		}
		if len(summary.Fields) != 3 || summary.Fields[0] != "name" || summary.Fields[2] != "mobile" {
			t.Errorf("%s: fields = %q, want [name email mobile]", name, summary.Fields)
		}
	}
}

// "CSV UTF-8" in Excel starts the file with a byte-order mark, which used to
// end up glued to the first column's name.
func TestAByteOrderMarkIsNotPartOfTheFirstColumn(t *testing.T) {
	f := newFixture(t)
	rec := f.upload(t, "token-a", "customers", 1, "\ufeffname,pan\nRavi Kumar,ABCPE1234F\n")
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d, body %s", rec.Code, rec.Body)
	}
	var summary dataset.Summary
	if err := json.Unmarshal(rec.Body.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if len(summary.Fields) == 0 || summary.Fields[0] != "name" {
		t.Errorf("fields = %q, want the first to be \"name\"", summary.Fields)
	}
}

// An export without a header row used to have its first customer read as the
// column names -- and that customer was then not in the index at all, with
// nothing to say so. A header cell that looks like data is refused instead.
func TestAFirstRowThatIsDataNotColumnNamesIsRefused(t *testing.T) {
	for name, body := range map[string]string{
		"a PAN":    "Ravi Kumar,ABCPE1234F\nNeha Shah,BCDPS5678K\n",
		"an email": "Ravi Kumar,ravi@acme.in\nNeha Shah,neha@acme.in\n",
		"a phone":  "Ravi Kumar,9876543210\nNeha Shah,9123456780\n",
	} {
		f := newFixture(t)
		rec := f.upload(t, "token-a", "customers", 2, body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s in the first row: upload = %d, want 400 (body %s)", name, rec.Code, rec.Body)
			continue
		}
		if !strings.Contains(rec.Body.String(), "header") {
			t.Errorf("%s: the refusal should say a header row is needed: %s", name, rec.Body)
		}
	}
	// Column names with a digit in them are still column names.
	f := newFixture(t)
	if rec := f.upload(t, "token-a", "customers", 1, "address_line_1,pan\n12 MG Road,ABCPE1234F\n"); rec.Code != http.StatusCreated {
		t.Errorf("a header with address_line_1 was refused: %d %s", rec.Code, rec.Body)
	}
}

func TestAnEmptyUploadIsRejected(t *testing.T) {
	f := newFixture(t)

	if rec := f.upload(t, "token-a", "customers", 10, ""); rec.Code != http.StatusBadRequest {
		t.Errorf("empty body = %d, want 400", rec.Code)
	}
	if rec := f.upload(t, "token-a", "customers", 10, "name,email\n"); rec.Code != http.StatusBadRequest {
		t.Errorf("header only = %d, want 400", rec.Code)
	}
}

// TestReuploadingReplacesTheIndex. A dataset is a mirror of a system of record
// the tenant re-exports nightly; keeping yesterday's filter would mean keeping a
// record of who was a customer yesterday.
func TestReuploadingReplacesTheIndex(t *testing.T) {
	f := newFixture(t)

	first, _ := customerCSV(20)
	second, _ := customerCSV(60)
	f.upload(t, "token-a", "customers", 20, first)
	if rec := f.upload(t, "token-a", "customers", 60, second); rec.Code != http.StatusCreated {
		t.Fatalf("second upload = %d", rec.Code)
	}

	stored, err := f.env.DB.ListDatasets(context.Background(), f.tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 {
		t.Fatalf("got %d datasets, want 1 -- re-upload must replace, not accumulate", len(stored))
	}
	if stored[0].Records != 60 {
		t.Errorf("records = %d, want 60 from the second upload", stored[0].Records)
	}
}

// --- Bundle distribution ----------------------------------------------------

// TestOnlyReferencedDatasetsReachTheBundle. The bundle is capped at 5 MB and an
// index is a megabyte; shipping one no policy names would be the most expensive
// thing in the payload and would buy nothing.
func TestOnlyReferencedDatasetsReachTheBundle(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	used, _ := customerCSV(50)
	unused, _ := customerCSV(50)
	f.upload(t, "token-a", "customers", 50, used)
	f.upload(t, "token-a", "suppliers", 50, unused)

	// One policy, naming one of them.
	rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name":     "customer records to usb",
		"severity": "high",
		"enabled":  true,
		"document": map[string]any{
			"match": map[string]any{
				"all": []any{
					map[string]any{"channel": []string{"usb"}},
					map[string]any{"data": map[string]any{"dataset": "customers"}},
				},
			},
			"action": map[string]any{"verdict": "block"},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create policy = %d, body %s", rec.Code, rec.Body)
	}

	if rec := f.postJSON(t, "/api/v1/bundles/publish", "token-a", map[string]any{}); rec.Code != http.StatusCreated {
		t.Fatalf("publish = %d, body %s", rec.Code, rec.Body)
	}

	stored, err := f.env.DB.LatestBundle(ctx, f.tenantA.ID, nil)
	if err != nil {
		t.Fatalf("latest bundle: %v", err)
	}
	var b policy.Bundle
	if err := json.Unmarshal(stored.Payload, &b); err != nil {
		t.Fatal(err)
	}

	if len(b.Datasets) != 1 {
		t.Fatalf("bundle carries %d indexes, want only the one a policy names", len(b.Datasets))
	}
	if b.Datasets[0].Dataset != "customers" {
		t.Errorf("bundle carries %q, want customers", b.Datasets[0].Dataset)
	}
	if len(b.Datasets[0].Salt) == 0 {
		t.Error("the index reached the bundle without its salt, so no endpoint can use it")
	}
	if b.Datasets[0].Records != 50 {
		t.Errorf("records = %d, want 50", b.Datasets[0].Records)
	}
}
