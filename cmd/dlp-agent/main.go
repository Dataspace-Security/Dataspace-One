// Command dlp-agent is the endpoint agent.
//
// M1 target: user-mode, monitor-only, Windows. No kernel component until the
// detection engine's false-positive rate has been measured against real traffic;
// see docs/adr/0002-monitor-before-block.md.
//
// Not implemented yet. The structure below is the shape the agent core takes:
//
//	collectors → decision loop → verdict → spool → sync
//
// The decision loop returns a verdict from day one. In monitor mode the verdict
// is recorded rather than applied, so enforcement is wiring a shim to a decision
// that already exists rather than retrofitting decisions later.
package main

import (
	"flag"
	"fmt"
	"os"
)

var version = "0.0.0-dev"

func main() {
	var (
		mode   = flag.String("mode", "monitor", "monitor | enforce")
		server = flag.String("server", "", "control plane base URL")
	)
	flag.Parse()

	fmt.Printf("dlp-agent %s (mode=%s server=%q)\n", version, *mode, *server)
	fmt.Fprintln(os.Stderr, "not implemented: see docs/ROADMAP.md milestone M1")
	os.Exit(1)
}
