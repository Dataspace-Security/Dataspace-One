// Command dssone-remote-helper is remote connect's part in the person's own
// desktop session: the consent card, the always-visible banner and screen
// frame, screen capture, input, and the WebRTC peer the technician's browser
// connects to. See internal/remotehelper and docs/deploy/remote-connect.md.
//
// It is started per user at sign-in (XDG autostart on Linux) and connects to
// the agent's helper channel, reconnecting whenever the agent restarts. It
// does nothing until the agent hands it a verified session grant, and then
// nothing until the person says yes.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"os/user"
	"syscall"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/remotehelper"
	"github.com/dataspace-security/dssone/internal/remoteipc"
)

// Stamped at link time by scripts/build-release.sh.
var version = "0.0.0-dev"

func main() {
	var dataDir string
	var check, verbose, showVersion bool
	flag.StringVar(&dataDir, "data-dir", "", "the agent's data directory, when it is not the system or per-user default")
	flag.BoolVar(&check, "check", false, "say what this desktop supports and exit")
	flag.BoolVar(&verbose, "v", false, "log at debug level")
	flag.BoolVar(&showVersion, "version", false, "print the version and exit")
	flag.Parse()
	if showVersion {
		fmt.Println(version)
		return
	}
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	plat := remotehelper.Open()
	defer plat.Close()
	if check {
		fmt.Printf("platform: %s\ndisplay: %s\nconsent card and banner: %v\ncapture: %v\ninput: %v\n",
			plat.Name, plat.Display, plat.UI != nil, plat.Screen != nil, plat.Input != nil)
		if plat.Why != "" {
			fmt.Printf("missing: %s\n", plat.Why)
		}
		if plat.UI == nil || plat.Screen == nil {
			os.Exit(1)
		}
		return
	}
	if plat.Why != "" {
		log.Warn("remote connect is limited on this desktop", "why", plat.Why)
	}

	// The account this helper runs as, told to the agent in its hello: on
	// Windows the pipe does not name its peer, so the agent checks it against
	// the active desktop session user. Where the channel names its peer (a
	// unix socket), the kernel's word is what the agent uses and this is
	// ignored.
	localUser := ""
	if u, err := user.Current(); err == nil {
		localUser = u.Username
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	endpoints := browser.NamedEndpoints(dataDir, remoteipc.SocketName)
	dial := func() (net.Conn, error) {
		var errs []error
		for _, e := range endpoints {
			c, err := browser.DialEndpoint(e, 2*time.Second)
			if err == nil {
				return c, nil
			}
			errs = append(errs, err)
		}
		return nil, errors.Join(errs...)
	}
	if err := remotehelper.Run(ctx, remotehelper.Options{
		Version: version, Log: log, Platform: plat, Dial: dial, LocalUser: localUser,
	}); err != nil {
		log.Error("remote helper stopped", "err", err)
		os.Exit(1)
	}
}
