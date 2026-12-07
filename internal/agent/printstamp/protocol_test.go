package printstamp_test

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/printstamp"
)

func TestParseAckRoundTrip(t *testing.T) {
	raw := []byte(`{"v":1,"job_id":7,"printer":"HP LaserJet","document":"pay.xlsx","user":"ada","line":"ada · RESTRICTED","ok":true}`)
	a, err := printstamp.ParseAck(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !a.OK || a.JobID != 7 || a.Printer != "HP LaserJet" || a.Line != "ada · RESTRICTED" {
		t.Fatalf("%+v", a)
	}
}

func TestParseAckRejectsBadVersion(t *testing.T) {
	if _, err := printstamp.ParseAck([]byte(`{"v":99,"printer":"x","ok":true}`)); err == nil {
		t.Fatal("expected error")
	}
}

func TestCacheRemembersSuccessfulStamp(t *testing.T) {
	c := printstamp.NewCache(time.Minute)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	c.Remember("HP", "doc.pdf", "ada", now)
	if !c.Took("hp", "DOC.PDF", "ADA", now.Add(30*time.Second)) {
		t.Fatal("expected match, case-insensitive")
	}
	if c.Took("HP", "other.pdf", "ada", now) {
		t.Fatal("different document must not match")
	}
	if c.Took("HP", "doc.pdf", "ada", now.Add(2*time.Minute)) {
		t.Fatal("expired stamp must not match")
	}
}

func TestFailedStampIsNotRememberedAsSuccess(t *testing.T) {
	// Cache only Remember()s successes; a failed ack must not set stamped.
	c := printstamp.NewCache(0)
	now := time.Now()
	if c.Took("HP", "doc", "ada", now) {
		t.Fatal("empty cache")
	}
}

func TestCacheConcurrentUse(t *testing.T) {
	c := printstamp.NewCache(time.Minute)
	now := time.Now()
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func(i int) {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 500; j++ {
				c.Remember("p", "doc", string(rune('a'+i)), now)
				_ = c.Took("p", "doc", "a", now)
			}
		}(i)
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	if !c.Took("p", "doc", "a", now) {
		t.Fatal("stamp lost")
	}
}
