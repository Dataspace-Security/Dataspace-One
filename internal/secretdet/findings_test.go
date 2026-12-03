package secretdet_test

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/secretdet"
)

func TestASecretFindingDropsAnythingThatIsNotASecretDetector(t *testing.T) {
	got := secretdet.Keep([]secretdet.Finding{
		{Detector: "aws_access_key", Events: 2},
		{Detector: "aadhaar", Events: 9},
		{Detector: "private_key", Events: 0},
	})
	if len(got) != 1 || got[0].Detector != "aws_access_key" || got[0].Events != 2 {
		t.Fatalf("findings = %+v", got)
	}
	if secretdet.LivenessUnknown != "unknown" {
		t.Fatal("liveness was stated as something other than unknown")
	}
	if !secretdet.Present("aws_access_key", 1) || secretdet.Present("aadhaar", 4) || secretdet.Present("aws_access_key", 0) {
		t.Fatal("presence did not follow the secret list and a positive count")
	}
}
