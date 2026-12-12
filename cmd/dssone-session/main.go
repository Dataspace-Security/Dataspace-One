// Command dssone-session runs in each signed-in person's own Windows session.
//
//	dssone-session              watch this session's clipboard for the agent, and draw
//	                            the screen watermark when a policy asks
//	dssone-session open FILE    open an encrypted (.dssenc) file and show it
//
// The MSI starts the first form for every person at sign-in (HKLM Run) and
// registers the second as the .dssenc double-click handler. It is built as a
// Windows GUI program (-H windowsgui), so neither form opens a console
// window; it logs to %LOCALAPPDATA%\DSSONE\session.log.
//
// The agent, a service in session 0, cannot see or clear a person's
// clipboard: see internal/sessionipc and internal/sessionhelper.
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"

	"github.com/dataspace-security/dssone/internal/agent"
	"github.com/dataspace-security/dssone/internal/openfile"
	"github.com/dataspace-security/dssone/internal/sessionhelper"
)

// Stamped at link time by scripts/build-release.sh.
var version = "0.0.0-dev"

func main() {
	log := slog.New(slog.NewTextHandler(logFile(), nil))
	args := os.Args[1:]
	switch {
	case len(args) == 1 && (args[0] == "-version" || args[0] == "--version"):
		fmt.Println(version)
		return
	case len(args) >= 1 && args[0] == "open":
		if len(args) != 2 {
			openfile.ShowError(fmt.Errorf("usage: dssone-session open <file.dssenc>"))
			os.Exit(2)
		}
		dest, err := openfile.OpenFile(args[1:], "", agent.OpenSocketPath, true)
		if err != nil {
			log.Warn("could not open an encrypted file", "file", args[1], "err", err)
			openfile.ShowError(err)
			os.Exit(1)
		}
		log.Info("opened an encrypted file", "file", args[1], "to", dest)
		if err := openfile.Launch(dest); err != nil {
			openfile.ShowError(fmt.Errorf("the file was opened to %s, but could not be shown: %w", dest, err))
		}
		return
	case len(args) > 0:
		fmt.Fprintln(os.Stderr, "usage: dssone-session [open <file.dssenc>]")
		os.Exit(2)
	}

	h := sessionhelper.New(log)
	if h == nil {
		fmt.Fprintln(os.Stderr, sessionhelper.ErrUnsupportedText)
		os.Exit(1)
	}
	if !sessionhelper.Claim() {
		log.Info("another dssone-session already runs in this session")
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	log.Info("watching this session's clipboard", "version", version)
	_ = h.Run(ctx)
}

// logFile is %LOCALAPPDATA%\DSSONE\session.log, started afresh when
// it passes 1 MB; standard error where there is no such folder.
func logFile() io.Writer {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		return os.Stderr
	}
	dir := filepath.Join(base, "DSSONE")
	if err := os.MkdirAll(dir, 0o700); err != nil { // #nosec G703 -- the per-user log file inside the person's own profile folder
		return os.Stderr
	}
	path := filepath.Join(dir, "session.log")
	flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if fi, err := os.Stat(path); err == nil && fi.Size() > 1<<20 { // #nosec G703 -- the per-user log file inside the person's own profile folder
		flags = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600) // #nosec G703 G304 -- the person's own profile folder
	if err != nil {
		return os.Stderr
	}
	return f
}
