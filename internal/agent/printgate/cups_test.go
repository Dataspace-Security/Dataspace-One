package printgate

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// ippResponse builds a response the way cupsd does.
type respAttr struct {
	tag   byte
	name  string
	value any // string or int
}

func ippResponse(groups [][]respAttr, groupTags []byte) []byte {
	var b bytes.Buffer
	b.Write([]byte{2, 0, 0, 0, 0, 0, 0, 1})
	b.WriteByte(tagOperation)
	for i, g := range groups {
		b.WriteByte(groupTags[i])
		for _, a := range g {
			b.WriteByte(a.tag)
			_ = binary.Write(&b, binary.BigEndian, uint16(len(a.name)))
			b.WriteString(a.name)
			switch v := a.value.(type) {
			case int:
				_ = binary.Write(&b, binary.BigEndian, uint16(4))
				_ = binary.Write(&b, binary.BigEndian, int32(v))
			case string:
				_ = binary.Write(&b, binary.BigEndian, uint16(len(v)))
				b.WriteString(v)
			}
		}
	}
	b.WriteByte(tagEnd)
	return b.Bytes()
}

type fakeCupsd struct {
	mu  sync.Mutex
	ops []string
}

func (f *fakeCupsd) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	op := binary.BigEndian.Uint16(body[2:4])
	_, groups, _ := decodeIPP(append([]byte{2, 0, 0, 0}, body[4:]...))
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []byte
	switch op {
	case opCUPSGetPrinters:
		out = ippResponse([][]respAttr{
			{{tagName, "printer-name", "HP-1"}, {tagURI, "device-uri", "ipp://hp.local/ipp/print"},
				{tagName, "job-hold-until-default", "no-hold"}},
			{{tagName, "printer-name", "PDF"}, {tagURI, "device-uri", "cups-pdf:/"},
				{tagName, "job-hold-until-default", "no-hold"}},
		}, []byte{tagPrinter, tagPrinter})
	case opGetJobs:
		out = ippResponse([][]respAttr{
			{{tagInteger, "job-id", 12}, {tagName, "job-name", "payroll.xlsx"},
				{tagName, "job-originating-user-name", "priya"},
				{tagURI, "job-printer-uri", "ipp://localhost/printers/PDF"},
				{tagEnum, "job-state", jobHeld}, {tagInteger, "job-impressions", 4},
				{tagInteger, "copies", 2}, {tagKeyword, "document-format-supplied", "application/pdf"}},
			{{tagInteger, "job-id", 13}, {tagEnum, "job-state", 9}}, // completed: not ours
		}, []byte{tagJob, tagJob})
	default:
		uri := ""
		if len(groups) > 0 {
			uri = groups[0].str("job-uri")
		}
		f.ops = append(f.ops, map[uint16]string{opReleaseJob: "release", opCancelJob: "cancel", opHoldJob: "hold"}[op]+" "+uri)
		out = ippResponse(nil, nil)
	}
	w.Header().Set("Content-Type", "application/ipp")
	_, _ = w.Write(out)
}

// The CUPS side lists held jobs with what a policy needs, sets every
// queue to hold new jobs while it runs, releases and cancels over IPP, and
// puts the queues back when it stops -- also after a crash, from its state
// file.
func TestCUPSHoldsReleasesAndRestores(t *testing.T) {
	cupsd := &fakeCupsd{}
	srv := httptest.NewServer(cupsd)
	defer srv.Close()
	dir := t.TempDir()
	c := NewCUPS("", "/var/spool/cups", filepath.Join(dir, "holds.json"))
	c.ipp.base = srv.URL + "/"
	var lp []string
	c.Lpadmin = func(_ context.Context, args ...string) error {
		lp = append(lp, strings.Join(args, " "))
		return nil
	}
	ctx := context.Background()
	jobs, err := c.Pending(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 {
		t.Fatalf("%+v", jobs)
	}
	j := jobs[0]
	if j.ID != "12" || j.Queue != "PDF" || !j.Virtual || !j.Held || j.Pages != 8 || j.User != "priya" ||
		j.Document != "payroll.xlsx" || j.Format != "application/pdf" || j.SpoolPath != "/var/spool/cups/d00012-001" {
		t.Fatalf("%+v", j)
	}
	if len(lp) != 2 || !strings.Contains(strings.Join(lp, ";"), "-p HP-1 -o job-hold-until-default=indefinite") {
		t.Fatalf("lpadmin: %v", lp)
	}
	if err := c.Release(ctx, j); err != nil {
		t.Fatal(err)
	}
	if err := c.Cancel(ctx, Job{ID: "14"}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(cupsd.ops, ";") != "release ipp://localhost/jobs/12;cancel ipp://localhost/jobs/14" {
		t.Fatalf("ops: %v", cupsd.ops)
	}

	// A crash: a new CUPS reads the state file and puts the queues back.
	lp = nil
	again := NewCUPS("", "", filepath.Join(dir, "holds.json"))
	again.Lpadmin = c.Lpadmin
	if err := again.Restore(); err != nil {
		t.Fatal(err)
	}
	if len(lp) != 2 || !strings.Contains(strings.Join(lp, ";"), "-p PDF -o job-hold-until-default=no-hold") {
		t.Fatalf("restore: %v", lp)
	}
	lp = nil
	if err := again.Restore(); err != nil || len(lp) != 0 {
		t.Fatalf("a second restore did something: %v %v", lp, err)
	}
}

func TestIPPDecodeRefusesTruncation(t *testing.T) {
	full := ippResponse([][]respAttr{{{tagName, "printer-name", "HP-1"}}}, []byte{tagPrinter})
	for n := 9; n < len(full)-1; n++ {
		_, _, _ = decodeIPP(full[:n]) // must not panic
	}
	if _, g, err := decodeIPP(full); err != nil || len(g) != 2 || g[1].str("printer-name") != "HP-1" {
		t.Fatalf("%v %+v", err, g)
	}
}

// A machine with no printer: cupsd answers client-error-not-found. That is an
// empty queue, not a failure to log every second.
func TestCUPSWithNoPrinterIsAnEmptyQueue(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		b := ippResponse(nil, nil)
		b[2], b[3] = 0x04, 0x06 // status-code client-error-not-found
		w.Header().Set("Content-Type", "application/ipp")
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	c := NewCUPS("", "/var/spool/cups", filepath.Join(t.TempDir(), "holds.json"))
	c.ipp.base = srv.URL + "/"
	c.Lpadmin = func(context.Context, ...string) error { t.Fatal("lpadmin with no printer"); return nil }
	for i := 0; i < 2; i++ {
		jobs, err := c.Pending(context.Background())
		if err != nil || len(jobs) != 0 {
			t.Fatalf("pending = %v, %v; want no jobs and no error", jobs, err)
		}
	}
}
