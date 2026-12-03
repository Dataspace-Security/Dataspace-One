package aigov_test

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/server/aigov"
	"github.com/dataspace-security/dssone/internal/server/store"
)

func TestASeenHostKeepsItsTierAndAnUnlabelledHostStaysBlank(t *testing.T) {
	got := aigov.Join(
		[]store.SeenAIHost{{Host: "chatgpt.com", Prompts: 4}, {Host: "claude.ai", Prompts: 1}},
		[]store.AIHostTier{{Host: "chatgpt.com", Tier: "consumer"}},
	)
	if len(got) != 2 || got[0].Tier != "consumer" || got[0].Prompts != 4 || got[1].Tier != "" {
		t.Fatalf("rows = %+v", got)
	}
}
