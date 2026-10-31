package agent

// This file records the Phase 2 re-homing of the absorbed offline patcher
// (offpatch) OS install engine. The package doc comment lives on package agent
// in agent.go; the note below is deliberately detached from the package clause
// so it is an ordinary comment, not a second package-doc.
//
// Phase 2 formally confirms package agent (internal/agent/patch) as the single,
// kept implementation of the per-OS install/detect/rollback engine: MSI/MSU,
// EXE, portable apps and MSIX on Windows, and deb/rpm/pkg on their respective
// platforms, together with self-upgrade, reboot-health, application-quiesce and
// the per-OS platform_* back ends.
//
// Phase 2 changed packaging and placement only; no runtime behaviour, exit
// codes, wire protocol, config contract or on-disk layout was altered. Phase 6
// then folded this engine into cmd/dssone-agent and REMOVED the Phase 1
// dssone_patch_legacy build tag from every file in this package, so the engine
// is now part of the default build. Windows-specific files keep their platform
// constraints (//go:build windows, and likewise linux/darwin/unix for the other
// back ends) and remain the only ones that reference Win32 APIs, so the package
// continues to compile for windows/amd64 and windows/386 as well as the
// non-Windows platform_* back ends.
//
// Phase 6 also re-homed the engine's data types: the Phase 3 retire commit
// deleted the SQLite domain package internal/patch/store that this engine
// imported purely for value types, so those types were recovered (minus any
// persistence) into the self-contained internal/agent/patch/patchtypes package,
// and the engine now imports patchtypes instead of store.
//
// Low-level primitives are not duplicated here. The engine hashes files through
// the one canonical helper manifest.HashFile, extracts verified archives
// through internal/patch/safezip, and reads the signed .pmb manifest and its
// Ed25519 signatures through internal/patch/manifest. See
// .agents/tasks/phase2-shared-primitives/report.md for the primitive audit and
// the reasons the host DLP and patch primitives were kept separate where they
// are not equivalent.
