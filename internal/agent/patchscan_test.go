package agent

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/software"
	"github.com/dataspace-security/dssone/internal/protocol"
)

type nopLister struct{}

func (nopLister) List() ([]software.Item, error) { return nil, nil }

type nopPublisher struct{}

func (nopPublisher) PublishSoftware(context.Context, protocol.SoftwareReport) error { return nil }

// Low 13: "Scan now" does not claim the software list will report when
// inventory is switched off and the reporter is not running.
func TestPatchScanDoesNotPromiseADisabledSoftwareInventory(t *testing.T) {
	a := &Agent{software: software.New(software.Options{Lister: nopLister{}, Publisher: nopPublisher{}})}
	if res := a.answerPatchScan(); res.Error != "" {
		t.Fatalf("enabled: %+v", res)
	}
	a.cfg.SoftwareInventoryDisabled = true
	if res := a.answerPatchScan(); res.Error == "" {
		t.Errorf("disabled inventory still answered %s", res.Result)
	}
}
