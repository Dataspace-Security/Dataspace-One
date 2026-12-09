package detection

import (
	"regexp"
	"testing"
)

func TestRequiredLiteralIsOnlyWhatEveryMatchMustContain(t *testing.T) {
	for re, want := range map[string]string{
		`[a-z]+@[a-z]+\.com`: ".com",
		`[a-z]+@[a-z]+`:      "@",
		`(?:sk|rk)_live_\w+`: "_live_",
		`a?bc`:               "bc",
		`(?i)mrn\s*\d+`:      "",
		`(?:x@|y#)\d`:        "",
		`\d{4}[ -]?\d{4}`:    "",
		`(?:abc){2,}`:        "abc",
		`(?:abc)*d`:          "d",
		`postgres(?:ql)?://`: "postgres",
		`(?:ql)?://`:         "://",
	} {
		if got := requiredLiteral(regexp.MustCompile(re)); got != want {
			t.Errorf("%s: %q, want %q", re, got, want)
		}
	}
	// Every built-in's literal really is in each of its matches on a corpus.
	for _, d := range Default().all {
		p, ok := d.(*pattern)
		if !ok {
			continue
		}
		lit := requiredLiteral(p.candidate)
		for _, s := range []string{"mail a.b@corp.example now", "sk_live_abcdefghijklmnopqrstu", "postgres://u:p@h/db"} {
			for _, m := range p.candidate.FindAllString(s, -1) {
				if lit != "" && !regexp.MustCompile(regexp.QuoteMeta(lit)).MatchString(m) {
					t.Errorf("%s: match %q lacks required %q", p.id, m, lit)
				}
			}
		}
	}
}
