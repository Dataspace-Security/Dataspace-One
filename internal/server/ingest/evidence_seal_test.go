package ingest

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
)

type failingSealer struct{}

func (failingSealer) Seal(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("kms down")
}
func (failingSealer) Open(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("kms down")
}

func TestEvidenceIsSealedOrDroppedNeverStoredInTheClear(t *testing.T) {
	kek := bytes.Repeat([]byte{7}, 32)
	sealer, err := pki.NewAESSealer(kek)
	if err != nil {
		t.Fatal(err)
	}
	s := New(nil, time.Now, metrics.New())
	plain := []byte(`[{"detector":"pan","redacted":"XXXXX1234F","count":1}]`)

	ev := store.IncomingEvent{Evidence: append([]byte{}, plain...)}
	s.sealEvidence(context.Background(), &ev)
	if !bytes.Equal(ev.Evidence, plain) {
		t.Fatal("evidence changed with no sealer configured")
	}

	s.SetEvidenceSealer(sealer)
	s.sealEvidence(context.Background(), &ev)
	if !store.IsSealedEvidence(ev.Evidence) || bytes.Contains(ev.Evidence, []byte("1234F")) {
		t.Fatalf("not sealed: %q", ev.Evidence)
	}
	opened, err := sealer.Open(context.Background(), ev.Evidence[len(store.SealedEvidencePrefix):])
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatalf("open = %q %v", opened, err)
	}

	s.SetEvidenceSealer(failingSealer{})
	ev = store.IncomingEvent{Evidence: append([]byte{}, plain...)}
	s.sealEvidence(context.Background(), &ev)
	if ev.Evidence != nil {
		t.Fatal("evidence kept in the clear when sealing failed")
	}
}
