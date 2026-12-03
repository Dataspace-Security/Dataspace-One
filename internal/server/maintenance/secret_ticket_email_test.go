package maintenance

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func TestSecretTicketEmailLeavesOutTheMatchedText(t *testing.T) {
	id := uuid.MustParse("11111111-1111-1111-1111-111111111111")
	subject, body := secretTicketEmail(store.Incident{
		ID: id, Severity: "high", Channel: "file", UserRef: "priya", RiskScore: 40,
	}, "https://console.example")
	if subject == "" || !strings.Contains(body, id.String()) || !strings.Contains(body, "unknown") {
		t.Fatalf("subject %q body %q", subject, body)
	}
	if strings.Contains(body, "AKIA") || strings.Contains(strings.ToLower(body), "overdue") {
		t.Fatalf("body carried a secret or called the incident overdue: %s", body)
	}
}
