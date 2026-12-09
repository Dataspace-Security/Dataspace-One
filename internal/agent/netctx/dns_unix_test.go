//go:build !windows

package netctx

import (
	"slices"
	"testing"
)

func TestParseResolvConf(t *testing.T) {
	got := parseResolvConf("# generated\nnameserver 10.0.0.2\ndomain corp.example\nsearch eng.corp.example lab.example\n; search ignored.example\n")
	want := []string{"corp.example", "eng.corp.example", "lab.example"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v want %v", got, want)
	}
}
