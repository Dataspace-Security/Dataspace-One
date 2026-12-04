package webhooks_test

import (
	"strconv"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/webhooks"
)

func TestVerifyAcceptsTheSignatureThisProcessSends(t *testing.T) {
	now := time.Now()
	secret := []byte("whsec_test")
	body := []byte(`{"event":"incident.created"}`)
	ts := strconv.FormatInt(now.Unix(), 10)
	sig := webhooks.Sign(secret, ts, body)
	if err := webhooks.Verify(secret, ts, body, sig, now); err != nil {
		t.Fatal(err)
	}
	if err := webhooks.Verify(secret, ts, body, sig, now.Add(webhooks.MaxSignatureAge+time.Second)); err == nil {
		t.Fatal("an old timestamp was accepted")
	}
	if err := webhooks.Verify([]byte("other"), ts, body, sig, now); err == nil {
		t.Fatal("the wrong secret was accepted")
	}
	previous := webhooks.Sign([]byte("old"), ts, body)
	if err := webhooks.Verify([]byte("old"), ts, body, previous, now); err != nil {
		t.Fatal(err)
	}
	if err := webhooks.Verify(secret, ts, body, sig, now); err == nil {
		t.Fatal("the same signature was accepted twice")
	}
	if err := webhooks.Verify(nil, ts, body, sig, now); err == nil {
		t.Fatal("an empty secret was accepted")
	}
}
