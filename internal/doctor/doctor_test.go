package doctor

import (
	"crypto/x509"
	"errors"
	"testing"
	"time"
)

func TestClockWithinAMinuteIsFine(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	got := Assess(Facts{Now: now, Reference: now.Add(20 * time.Second), ReferenceName: "cdn.winget.microsoft.com"})
	if len(got) != 1 || got[0].State != StateOK || got[0].Repair != "" {
		t.Fatalf("clock = %+v", got)
	}
}

func TestAClockFiveHoursBehindAsksForAutomaticTime(t *testing.T) {
	now := time.Date(2026, 12, 2, 6, 30, 0, 0, time.UTC)
	ref := now.Add(5*time.Hour + 30*time.Minute)
	got := Assess(Facts{Now: now, Reference: ref, ReferenceName: "the control plane"})
	if got[0].Repair != RepairTime || got[0].State != StateAttention {
		t.Fatalf("clock = %+v", got[0])
	}
	if got[0].Detail != "this machine is about 5 h 30 min behind the control plane. Turn on automatic time and let it catch up." {
		t.Fatalf("detail = %q", got[0].Detail)
	}
}

func TestAFutureCertificateIsAClockProblemWhenTheReferenceAgrees(t *testing.T) {
	now := time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)
	ref := now.Add(6 * time.Hour)
	leaf := &x509.Certificate{NotBefore: now.Add(5 * time.Hour), NotAfter: now.Add(24 * time.Hour)}
	got := certificateFinding(Facts{Now: now, Reference: ref, Leaf: leaf, HasIdentity: true})
	if got.Repair != RepairTime {
		t.Fatalf("certificate = %+v, want a time repair", got)
	}
}

func TestAFutureCertificateStaysWithTheControlPlaneWhenTheClockAgrees(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	leaf := &x509.Certificate{NotBefore: now.Add(48 * time.Hour), NotAfter: now.Add(96 * time.Hour)}
	got := certificateFinding(Facts{Now: now, Reference: now, Leaf: leaf, HasIdentity: true})
	if got.Repair != "" {
		t.Fatalf("certificate = %+v, want no local repair", got)
	}
	if got.State != StateAttention {
		t.Fatalf("state = %s", got.State)
	}
}

func TestADisabledServiceIsTheRepair(t *testing.T) {
	got := serviceFinding(Facts{Service: &ServiceFact{Installed: true, Enabled: false}})
	if got.Repair != RepairService || got.State != StateAttention {
		t.Fatalf("service = %+v", got)
	}
}

func TestAServiceThatStartsIsFixed(t *testing.T) {
	got := serviceFinding(Facts{
		Service: &ServiceFact{Installed: true, Enabled: true, Active: true, Detail: "running"},
		Repairs: map[string]error{RepairService: nil},
	})
	if got.State != StateFixed {
		t.Fatalf("service = %+v", got)
	}
}

func TestAnUntrustedSiteCertificateNamesInspection(t *testing.T) {
	got := siteFinding(SiteFact{Host: "cdn.winget.microsoft.com", TLS: UnknownAuthorityError{Err: errors.New("x509: certificate signed by unknown authority")}})
	if got.State != StateAttention {
		t.Fatalf("site = %+v", got)
	}
	if got.Detail != "the TLS certificate is not trusted. A proxy may be inspecting this connection." {
		t.Fatalf("detail = %q", got.Detail)
	}
}

func TestARateLimitIsNamed(t *testing.T) {
	got := siteFinding(SiteFact{Host: "raw.githubusercontent.com", Status: 429})
	if got.State != StateAttention || got.Repair != "" {
		t.Fatalf("site = %+v", got)
	}
}

func TestNoAgentOnThisMachineSkipsTheDeviceChecks(t *testing.T) {
	got := Assess(Facts{Now: time.Now(), Reference: time.Now()})
	if len(got) != 1 || got[0].Name != "clock" {
		t.Fatalf("findings = %+v", got)
	}
}
