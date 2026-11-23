package browser_test

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browser"
)

type fakeDesk struct {
	codes   []string
	notices []browser.ExceptionNotice
}

func (d *fakeDesk) RedeemCode(code string) (string, bool) {
	d.codes = append(d.codes, code)
	if code == "ABCD-EFGH-JKMN" {
		return "Your exception for “P” is approved until 17:00 on Tue 24 Nov.", true
	}
	return "That code is not valid on this computer.", false
}

func (d *fakeDesk) TakeNotices() []browser.ExceptionNotice {
	out := d.notices
	d.notices = nil
	return out
}

func serverWithDesk(d *stubDecider, desk browser.ExceptionDesk) *browser.Server {
	return browser.New(browser.Options{
		Decider: d, Log: slog.New(slog.DiscardHandler), Exceptions: desk,
		Now: func() time.Time { return time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC) },
	})
}

func TestAnExceptionCodeIsCheckedWithoutEvaluatingAnything(t *testing.T) {
	d := explainingBlock()
	desk := &fakeDesk{}
	s := serverWithDesk(d, desk)

	resp := s.Handle(context.Background(), browser.Request{ID: 1, Kind: browser.KindExceptionCode, ExceptionCode: "ABCD-EFGH-JKMN"})
	if resp.Reason != browser.ReasonExceptionGranted || !resp.Allow || !strings.Contains(resp.Message, "approved until") {
		t.Errorf("good code: %+v", resp)
	}
	resp = s.Handle(context.Background(), browser.Request{ID: 2, Kind: browser.KindExceptionCode, ExceptionCode: "WRONG-CODE"})
	if resp.Reason != browser.ReasonExceptionCodeRefused || resp.Message == "" {
		t.Errorf("bad code: %+v", resp)
	}
	resp = s.Handle(context.Background(), browser.Request{ID: 3, Kind: browser.KindExceptionCode,
		ExceptionCode: strings.Repeat("A", browser.MaxExceptionCodeBytes+1)})
	if resp.Reason != browser.ReasonExceptionCodeRefused || len(desk.codes) != 2 {
		t.Errorf("an oversized code reached the desk: %+v, %d", resp, len(desk.codes))
	}
	if n := d.count(); n != 0 {
		t.Errorf("a code request was evaluated as an operation %d times", n)
	}
}

func TestNoticesAreHandedOverOnce(t *testing.T) {
	desk := &fakeDesk{notices: []browser.ExceptionNotice{{Status: "approved", Message: "Your exception for “P” is approved until 17:00."}}}
	s := serverWithDesk(explainingBlock(), desk)
	resp := s.Handle(context.Background(), browser.Request{ID: 1, Kind: browser.KindNotices})
	if resp.Reason != browser.ReasonNotices || len(resp.Notices) != 1 {
		t.Fatalf("resp = %+v", resp)
	}
	if again := s.Handle(context.Background(), browser.Request{ID: 2, Kind: browser.KindNotices}); len(again.Notices) != 0 {
		t.Errorf("told twice: %+v", again)
	}
}

func TestWithoutADeskNothingIsAvailable(t *testing.T) {
	s := newServer(explainingBlock())
	if resp := s.Handle(context.Background(), browser.Request{ID: 1, Kind: browser.KindExceptionCode, ExceptionCode: "ABCD-EFGH-JKMN"}); resp.Reason != browser.ReasonExceptionCodeRefused || !resp.Allow {
		t.Errorf("code without a desk: %+v", resp)
	}
	if resp := s.Handle(context.Background(), browser.Request{ID: 2, Kind: browser.KindNotices}); len(resp.Notices) != 0 {
		t.Errorf("notices without a desk: %+v", resp)
	}
}
