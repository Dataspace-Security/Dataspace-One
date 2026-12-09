package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/dataspace-security/dssone/internal/sessionhelper"
)

// runSession is the session helper on Linux and macOS: started in each
// person's desktop session at sign-in (XDG autostart, a LaunchAgent), it
// watches their clipboard and asks the agent about each copy
// (internal/sessionhelper; Windows has dssone-session.exe for the same).
func runSession(args []string, log *slog.Logger) error {
	if runtime.GOOS == "windows" {
		return errors.New("on Windows the session helper is dssone-session.exe")
	}
	h := sessionhelper.New(log)
	if h == nil {
		// Not an error the desktop should keep restarting for: say why once.
		log.Warn("clipboard is not watched in this session", "reason", sessionhelper.ErrUnsupportedText)
		return nil
	}
	if !sessionhelper.Claim() {
		return nil // another helper runs in this session
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("watching this session's clipboard")
	return h.Run(ctx)
}
