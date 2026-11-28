package main

import (
	"errors"
	"log/slog"
	"runtime"

	"github.com/dataspace-security/dssone/internal/agent/browserinstall"
	"github.com/dataspace-security/dssone/internal/agent/githook"
)

// The system-wide git pre-push hook (internal/agent/githook): installed with
// the system service, removed with it, and put back on each start where
// install put it -- so a git installed after the agent is covered, and one
// an administrator removed with `dssone-agent install -no-git-hook` stays
// removed.

func gitHookOptions(exe string) githook.Options {
	return githook.Options{HostPath: browserinstall.HostPathFor(runtime.GOOS, exe)}
}

func installGitHook(exe string, log *slog.Logger) {
	st, err := githook.Install(gitHookOptions(exe))
	switch {
	case errors.Is(err, githook.ErrNoGit):
		log.Info("git pre-push hook: written; git is not installed, so nothing points at it yet", "dir", st.Dir)
	case err != nil:
		log.Warn("git pre-push hook: not installed", "err", err)
	default:
		log.Info("git pre-push hook installed", "dir", st.Dir, "chained_to", st.Previous)
	}
}

func uninstallGitHook(exe string, log *slog.Logger) {
	if err := githook.Uninstall(gitHookOptions(exe)); err != nil {
		log.Warn("git pre-push hook: not everything was removed", "err", err)
		return
	}
	log.Info("git pre-push hook removed")
}

// ensureGitHook keeps the hook configured on a start, only where install
// put it there. Errors are logged and nothing else: a developer's git is not
// worth an agent that will not start.
func ensureGitHook(exe string, log *slog.Logger) {
	if !githook.Installed("") {
		return
	}
	if _, err := githook.Install(gitHookOptions(exe)); err != nil && !errors.Is(err, githook.ErrNoGit) {
		log.Warn("git pre-push hook: could not be kept in place", "err", err)
	}
}
