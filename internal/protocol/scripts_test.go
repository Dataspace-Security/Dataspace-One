package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

func scriptJob(now time.Time) ScriptJob {
	return ScriptJob{
		TenantID: "t1", DeviceID: "D1", RunID: "run-1", ScriptID: "s1", Version: 1,
		Name: "Disk space", Shell: ShellBash, Tier: ScriptTierReadOnly, Mode: ScriptModeRun,
		Body: "df -h /", TimeoutSeconds: 60, IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}
}

func TestScriptJobRoundTripsOnlyForItsDeviceAndLifetime(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sign := func(b []byte) []byte { return ed25519.Sign(priv, b) }
	now := time.Now()

	signed, err := SignScriptJob(scriptJob(now), sign)
	if err != nil {
		t.Fatal(err)
	}
	got, err := signed.Open(pub, "d1", now)
	if err != nil || got.Body != "df -h /" {
		t.Fatalf("open = %+v, %v", got, err)
	}
	if _, err := signed.Open(pub, "d2", now); err == nil {
		t.Error("a job for another device opened")
	}
	if _, err := signed.Open(pub, "d1", now.Add(2*time.Hour)); !errors.Is(err, ErrScriptExpired) {
		t.Errorf("expired job = %v", err)
	}
	if _, err := signed.Open(pub, "d1", now.Add(-time.Hour)); !errors.Is(err, ErrScriptExpired) {
		t.Errorf("job from the future = %v", err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := signed.Open(other, "d1", now); !errors.Is(err, ErrScriptSignature) {
		t.Errorf("wrong key = %v", err)
	}
	tampered := signed
	tampered.Payload = append([]byte{}, signed.Payload...)
	tampered.Payload[len(tampered.Payload)-2] ^= 1
	if _, err := tampered.Open(pub, "d1", now); !errors.Is(err, ErrScriptSignature) {
		t.Errorf("tampered payload = %v", err)
	}
}

// A signature made for another document kind with the same key is not a
// script job's.
func TestScriptSignatureIsDomainSeparated(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	signed, err := SignScriptJob(scriptJob(now), func(b []byte) []byte { return ed25519.Sign(priv, b) })
	if err != nil {
		t.Fatal(err)
	}
	asSettings := ed25519.Sign(priv, SettingsSigningBytes(signed.Payload))
	asBundle := ed25519.Sign(priv, signed.Payload)
	for _, sig := range [][]byte{asSettings, asBundle} {
		if _, err := (SignedScriptJob{Payload: signed.Payload, Signature: sig}).Open(pub, "d1", now); err == nil {
			t.Error("a signature over another context opened as a script job")
		}
	}
}

func TestScriptJobShapeIsChecked(t *testing.T) {
	now := time.Now()
	sign := func(b []byte) []byte { return b }
	for name, mut := range map[string]func(*ScriptJob){
		"dry run with fix":  func(j *ScriptJob) { j.Mode = ScriptModeDryRun; j.FixBody = "fix" },
		"detect_fix no fix": func(j *ScriptJob) { j.Mode = ScriptModeDetectFix },
		"run with fix":      func(j *ScriptJob) { j.FixBody = "fix" },
		"unknown shell":     func(j *ScriptJob) { j.Shell = "cmd" },
		"unknown tier":      func(j *ScriptJob) { j.Tier = "low" },
		"empty body":        func(j *ScriptJob) { j.Body = "  " },
		"no lifetime":       func(j *ScriptJob) { j.ExpiresAt = j.IssuedAt },
		"too long lifetime": func(j *ScriptJob) { j.ExpiresAt = j.IssuedAt.Add(ScriptMaxJobLifetime + time.Second) },
		"unknown mode":      func(j *ScriptJob) { j.Mode = "maybe" },
		"oversized fix body": func(j *ScriptJob) {
			j.Mode = ScriptModeDetectFix
			j.FixBody = string(make([]byte, ScriptMaxBodyBytes+1))
		},
	} {
		j := scriptJob(now)
		mut(&j)
		if _, err := SignScriptJob(j, sign); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}

func TestScriptTimeoutIsClamped(t *testing.T) {
	j := ScriptJob{TimeoutSeconds: 1}
	if j.Timeout() != ScriptMinTimeout {
		t.Errorf("min clamp = %v", j.Timeout())
	}
	j.TimeoutSeconds = 99999
	if j.Timeout() != ScriptMaxTimeout {
		t.Errorf("max clamp = %v", j.Timeout())
	}
}
