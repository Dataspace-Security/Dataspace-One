package decision

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

func TestTranscriptIsSentOnlyWhenTheBundleAllowsIt(t *testing.T) {
	obs := collector.Observation{Channel: collector.ChannelAIPrompt, Inline: []byte("the prompt")}
	if transcriptText(nil, obs) != "" {
		t.Fatal("a missing bundle sent the prompt")
	}
	off := &policy.Bundle{}
	if transcriptText(off, obs) != "" {
		t.Fatal("a bundle that does not allow transcripts sent the prompt")
	}
	on := &policy.Bundle{AITranscript: true}
	if transcriptText(on, obs) != "the prompt" {
		t.Fatal("an allowed prompt was not sent")
	}
	obs.Channel = collector.ChannelFile
	if transcriptText(on, obs) != "" {
		t.Fatal("a file was sent as a transcript")
	}
	obs.Channel = collector.ChannelAIResponse
	obs.Inline = []byte(strings.Repeat("a", MaxTranscript+1))
	if transcriptText(on, obs) != "" {
		t.Fatal("text over the cap was sent")
	}
}
