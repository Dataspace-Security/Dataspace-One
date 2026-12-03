package maintenance

import (
	"testing"
	"time"
)

func TestTrialNoticeIsTheWindowTheTrialHasEntered(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		ends string
		want string
	}{
		{"2026-12-20T12:00:00Z", ""},
		{"2026-12-10T12:00:00Z", "trial_7"},
		{"2026-12-06T12:00:00Z", "trial_3"},
		{"2026-12-04T11:00:00Z", "trial_1"},
		{"2026-12-03T12:00:00Z", ""},
	}
	for _, c := range cases {
		ends, err := time.Parse(time.RFC3339, c.ends)
		if err != nil {
			t.Fatal(err)
		}
		if got := accountNoticeKind(ends, now); got != c.want {
			t.Errorf("%s: kind %q, want %q", c.ends, got, c.want)
		}
	}
	for _, kind := range []string{"trial_7", "trial_3", "trial_1", "dunning_1", "dunning_5"} {
		if _, _, ok := accountNotice(kind); !ok {
			t.Errorf("%s has no message", kind)
		}
	}
	if _, _, ok := accountNotice("dunning_9"); ok {
		t.Fatal("an unknown step has a message")
	}
}
