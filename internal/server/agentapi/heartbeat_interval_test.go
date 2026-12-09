package agentapi

import (
	"testing"
	"time"
)

func TestHeartbeatIntervalSentToAgents(t *testing.T) {
	var s Server
	if got := s.heartbeatSeconds(); got != 300 {
		t.Fatalf("default: %d", got)
	}
	s.SetHeartbeatInterval(2 * time.Minute)
	if got := s.heartbeatSeconds(); got != 120 {
		t.Fatalf("set: %d", got)
	}
	s.SetHeartbeatInterval(-1)
	if got := s.heartbeatSeconds(); got != 0 {
		t.Fatalf("off: %d", got)
	}
}
