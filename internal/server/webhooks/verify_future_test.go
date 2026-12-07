package webhooks

import (
	"strconv"
	"testing"
	"time"
)

// N12: a delivery stamped in the future cannot be replayed after the first
// copy's replay record would have expired.
func TestVerifyFutureTimestampNotReplayable(t *testing.T) {
	secret := []byte("s3cret-for-test")
	now := time.Unix(1_900_000_000, 0)
	ts := strconv.FormatInt(now.Add(4*time.Minute).Unix(), 10)
	body := []byte(`{"x":1}`)
	sig := Sign(secret, ts, body)
	if err := Verify(secret, ts, body, sig, now); err != nil {
		t.Fatalf("first delivery: %v", err)
	}
	if err := Verify(secret, ts, body, sig, now.Add(6*time.Minute)); err == nil {
		t.Fatal("replay of a future-stamped delivery accepted after 6 minutes")
	}
}
