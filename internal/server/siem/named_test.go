package siem_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// --- QRadar (LEEF) --------------------------------------------------------

func TestLEEFHeaderAndStandardAttributes(t *testing.T) {
	line := siem.FormatLEEF("edge-01", event(`C:\finance\q3.xlsx`))
	if !strings.HasPrefix(line, "LEEF:2.0|Dataspace|DLP|edge-01|dlp:usb:block|x09|") {
		t.Fatalf("header: %q", line)
	}
	_, attrs, _ := strings.Cut(line, "|x09|")
	got := map[string]string{}
	for _, kv := range strings.Split(attrs, "\t") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			t.Fatalf("attribute without =: %q", kv)
		}
		got[k] = v
	}
	for k, want := range map[string]string{
		"usrName": `BANK\priya`, "sev": "10", "cat": "usb", "resource": `C:\finance\q3.xlsx`,
		"devTimeFormat": "epoch", "dsDetectors": "aadhaar=412 pan=3", "action": "block",
	} {
		if got[k] != want {
			t.Errorf("%s = %q, want %q", k, got[k], want)
		}
	}
}

// A tab or newline in a path would end the attribute or the event; neither
// may survive into the line.
func TestLEEFValuesCannotBreakTheEvent(t *testing.T) {
	line := siem.FormatLEEF("edge-01", event("C:\\a\tb\nc.csv"))
	if strings.Contains(line, "\n") {
		t.Fatalf("newline in LEEF line: %q", line)
	}
	if !strings.Contains(line, "resource=C:\\a b c.csv") {
		t.Errorf("path not flattened: %q", line)
	}
}

func TestQRadarSinkSendsNewlineFramedLEEF(t *testing.T) {
	ln, addr := listen(t)
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		b, _ := io.ReadAll(io.LimitReader(conn, 16<<10))
		got <- string(b)
	}()
	sink, err := siem.NewSink(siem.Destination{Kind: siem.KindQRadar, URL: addr, Reach: siem.ReachPrivate})
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Send(context.Background(), "edge-01", []store.Event{event("a"), event("b")}); err != nil {
		t.Fatal(err)
	}
	body := <-got
	lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 lines, got %d: %q", len(lines), body)
	}
	for _, l := range lines {
		if !strings.HasPrefix(l, "<") || !strings.Contains(l, "LEEF:2.0|Dataspace|DLP|") {
			t.Errorf("not a syslog LEEF line: %q", l)
		}
	}
}

func TestQRadarRefusesAURL(t *testing.T) {
	if _, err := siem.NewSink(siem.Destination{Kind: siem.KindQRadar, URL: "https://qradar.example"}); err == nil {
		t.Fatal("a URL was accepted as a QRadar syslog address")
	}
}

// --- Wazuh ----------------------------------------------------------------

func TestWazuhLineIsProgramTaggedJSON(t *testing.T) {
	line := siem.FormatWazuh("edge-01", event("C:\\a\nb.csv"))
	if !strings.HasSuffix(line, "\n") || strings.Count(line, "\n") != 1 {
		t.Fatalf("want exactly one terminating newline: %q", line)
	}
	_, body, ok := strings.Cut(line, " edge-01 dssone: ")
	if !ok {
		t.Fatalf("no program tag: %q", line)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("body is not JSON: %v: %q", err, body)
	}
	if doc["verdict"] != "block" || doc["risk_score"].(float64) != 88 || doc["product"] != "DLP" {
		t.Errorf("fields: %v", doc)
	}
	if doc["path"] != "C:\\a\nb.csv" {
		t.Errorf("path round trip: %q", doc["path"])
	}
	det := doc["detectors"].(map[string]any)
	if det["aadhaar"].(float64) != 412 {
		t.Errorf("detectors: %v", det)
	}
}

func TestWazuhSinkDelivers(t *testing.T) {
	ln, addr := listen(t)
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		line, _ := bufio.NewReader(conn).ReadString('\n')
		got <- line
	}()
	sink, err := siem.NewSink(siem.Destination{Kind: siem.KindWazuh, URL: addr, Reach: siem.ReachPrivate})
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Send(context.Background(), "edge-01", []store.Event{event("x")}); err != nil {
		t.Fatal(err)
	}
	if l := <-got; !strings.Contains(l, "dssone: {") {
		t.Errorf("line: %q", l)
	}
}

// --- Elastic --------------------------------------------------------------

func TestElasticBulkDelivery(t *testing.T) {
	var auth, ctype, path string
	var lines []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ctype, path = r.Header.Get("Authorization"), r.Header.Get("Content-Type"), r.URL.Path
		b, _ := io.ReadAll(r.Body)
		lines = strings.Split(strings.TrimSpace(string(b)), "\n")
		_, _ = w.Write([]byte(`{"took":3,"errors":false,"items":[{"create":{"status":201}}]}`))
	}))
	defer srv.Close()

	sink, err := siem.NewSink(siem.Destination{Kind: siem.KindElastic, URL: srv.URL + "/", Secret: []byte("aWQ6a2V5"),
		Reach: siem.ReachPrivate, Config: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	e := event(`C:\x.csv`)
	if err := sink.Send(context.Background(), "edge-01", []store.Event{e}); err != nil {
		t.Fatal(err)
	}
	if auth != "ApiKey aWQ6a2V5" || ctype != "application/x-ndjson" || path != "/_bulk" {
		t.Errorf("auth %q type %q path %q", auth, ctype, path)
	}
	if len(lines) != 2 {
		t.Fatalf("want action + document, got %d lines", len(lines))
	}
	var action map[string]map[string]string
	_ = json.Unmarshal([]byte(lines[0]), &action)
	if action["create"]["_index"] != siem.DefaultElasticIndex || action["create"]["_id"] != e.ID.String() {
		t.Errorf("action line: %s", lines[0])
	}
	var doc map[string]any
	_ = json.Unmarshal([]byte(lines[1]), &doc)
	if doc["@timestamp"] == nil || doc["user"].(map[string]any)["name"] != `BANK\priya` {
		t.Errorf("document: %s", lines[1])
	}
	ds := doc["data_stream"].(map[string]any)
	if ds["dataset"] != "dssone.events" || ds["namespace"] != "default" {
		t.Errorf("data_stream: %v", ds)
	}
	if strings.Contains(lines[1], "evidence") {
		t.Error("the document mentions evidence")
	}
}

func TestElasticReportsPerDocumentFailuresButNotDuplicates(t *testing.T) {
	reply := `{"errors":true,"items":[{"create":{"status":409,"error":{"type":"version_conflict_engine_exception","reason":"exists"}}},{"create":{"status":400,"error":{"type":"mapper_parsing_exception","reason":"bad field"}}}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(reply))
	}))
	defer srv.Close()
	sink, err := siem.NewSink(siem.Destination{Kind: siem.KindElastic, URL: srv.URL, Secret: []byte("k"), Reach: siem.ReachPrivate})
	if err != nil {
		t.Fatal(err)
	}
	err = sink.Send(context.Background(), "h", []store.Event{event("a"), event("b")})
	if err == nil || !strings.Contains(err.Error(), "refused 1 of 2") || !strings.Contains(err.Error(), "mapper_parsing_exception") {
		t.Fatalf("err = %v", err)
	}

	reply = `{"errors":true,"items":[{"create":{"status":409,"error":{"type":"version_conflict_engine_exception","reason":"exists"}}}]}`
	if err := sink.Send(context.Background(), "h", []store.Event{event("a")}); err != nil {
		t.Fatalf("a duplicate is delivered, got %v", err)
	}
}

func TestElasticNeedsAKeyAndAValidIndex(t *testing.T) {
	if _, err := siem.NewSink(siem.Destination{Kind: siem.KindElastic, URL: "https://es.example"}); err == nil {
		t.Error("no API key accepted")
	}
	if _, err := siem.ParseElasticConfig(json.RawMessage(`{"index":"Logs/../x"}`)); err == nil {
		t.Error("bad index accepted")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"type":"security_exception","reason":"unable to authenticate with provided credentials"},"status":401}`))
	}))
	defer srv.Close()
	sink, _ := siem.NewSink(siem.Destination{Kind: siem.KindElastic, URL: srv.URL, Secret: []byte("k"), Reach: siem.ReachPrivate})
	err := sink.Send(context.Background(), "h", []store.Event{event("a")})
	if err == nil || !strings.Contains(err.Error(), "unable to authenticate") {
		t.Fatalf("err = %v", err)
	}
}
