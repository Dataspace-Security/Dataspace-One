package agentapi

import (
	"reflect"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// The browser setup is stored as the agent sent it, so it is bounded: a
// handful of short browser names and a known management answer.
func TestBrowserInstallIsBoundedBeforeItIsStored(t *testing.T) {
	if browserInstall(nil) != nil {
		t.Error("an agent that reports nothing stores something")
	}
	got := browserInstall(&protocol.BrowserInstall{
		Policy:     []string{"chrome", strings.Repeat("x", 200), "edge"},
		NativeHost: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"},
		Managed:    "<script>",
		UserScope:  true,
	})
	want := &store.BrowserInstall{
		Policy:     []string{"chrome", "edge"},
		NativeHost: []string{"a", "b", "c", "d", "e", "f", "g", "h"},
		UserScope:  true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("stored %+v, want %+v", got, want)
	}
	if got := browserInstall(&protocol.BrowserInstall{Managed: "no"}); got.Managed != "no" {
		t.Errorf("managed = %q", got.Managed)
	}
}
