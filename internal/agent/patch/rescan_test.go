package agent

import (
	"context"
	"errors"
	"testing"
)

// Low 13: a "Scan now" whose sync failed is not lost: the next sync carries
// the fresh inventory instead of waiting out the inventory TTL.
func TestARescanSurvivesAFailedSync(t *testing.T) {
	e := newTPEnv(t, func(o *ManagerOptions) { o.Prompter = nil })
	ctx := context.Background()
	good := e.api
	e.m.sync(ctx, e.clk.Now()) // inventory sent; within its TTL from here
	if log := good.syncLog(); len(log) != 1 || len(log[0].Inventory) == 0 {
		t.Fatalf("first sync = %+v", log)
	}

	e.m.Rescan()
	e.m.opt.API = &tpFailAPI{err: errors.New("network down")}
	e.m.sync(ctx, e.clk.Now())

	e.m.opt.API = good
	e.m.sync(ctx, e.clk.Now())
	log := good.syncLog()
	if len(log) != 2 || len(log[1].Inventory) == 0 {
		t.Fatalf("after a failed rescan sync, the next one carried no inventory: %+v", log)
	}
}
